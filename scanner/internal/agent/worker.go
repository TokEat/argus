package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/mem"

	"github.com/TokEat/argus/scanner/internal/arsenal"
	"github.com/TokEat/argus/scanner/internal/engine"
	"github.com/TokEat/argus/scanner/internal/scanner/portscan"
	"github.com/TokEat/argus/scanner/structs"
	pb "github.com/TokEat/argus/shared/proto/go/scan"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
)

// perRPCPSK 实现 gRPC PerRPCCredentials，在每个 RPC 调用中自动附加 x-agent-psk metadata
type perRPCPSK struct {
	psk string
}

func (p *perRPCPSK) GetRequestMetadata(ctx context.Context, uri ...string) (map[string]string, error) {
	return map[string]string{"x-agent-psk": p.psk}, nil
}

func (p *perRPCPSK) RequireTransportSecurity() bool {
	// Asset-only legacy Agents still use the upgrade-window plaintext listener.
	// Credential validation is independently gated on a CA-verified transport.
	return false
}

var (
	newScanContext = engine.NewScanContext
	runScanTask    = engine.RunTask
)

const agentVersion = "v2.8.0"

// Worker 是扫描节点的核心
type Worker struct {
	agentID                  string
	serverAddr               string
	apiURL                   string
	psk                      string // 预共享密钥，空则不发送鉴权信息
	sessionToken             string
	client                   pb.AgentServiceClient
	apiGetFn                 func(string) (*http.Response, error)
	conn                     *grpc.ClientConn
	transportCredentials     credentials.TransportCredentials
	transportTLS             bool
	credentialBundleProvider func(context.Context, string, string) ([]structs.UserPasswd, error)
	wg                       sync.WaitGroup
	mu                       sync.Mutex
	runningTasks             map[string]context.CancelFunc
	maxWorkers               int
	ruleVersion              string
	tags                     map[string]string
	rulesMu                  sync.Mutex
	pendingRules             *arsenal.PreparedRulePackage
	// activePackageSHA256 is the verified byte identity of the SQLite package
	// that produced the currently materialized config directory. It is guarded
	// by rulesMu and is never supplied by a dispatched task.
	activePackageSHA256 string
	// initializingRules covers the interval after a task has verified the
	// materialized rule package and before it is visible in runningTasks.
	// Keeping that interval counted prevents activation from replacing files
	// while NewScanContext is still reading them.
	initializingRules int

	// sem 并发控制信号量
	sem chan struct{}
	// freeSlots 当前空闲 worker 数（原子操作）
	freeSlots atomic.Int32
	// draining prevents new claims after a Spot termination notice.
	draining atomic.Bool
	// memGuard 内存准入护栏：软限拒领新任务，硬限拒绝启动新扫描。
	memGuard *memGuard

	logTee   *grpcTeeWriter
	stopCh   chan struct{}
	stopOnce sync.Once

	// reconnectCh 用于心跳连续失败时通知主循环重建 Subscribe 流
	reconnectCh chan struct{}

	debugMu      sync.Mutex
	debugCancel  context.CancelFunc
	debugSession string
}

func (w *Worker) requestStop() {
	w.stopOnce.Do(func() { close(w.stopCh) })
}

func NewWorker(agentID, serverAddr, apiURL string, maxWorkers int, tags map[string]string) *Worker {
	if maxWorkers <= 0 {
		maxWorkers = 1
	}
	cleanTags := make(map[string]string, len(tags)+6)
	for key, value := range tags {
		if key != "transport_tls" {
			cleanTags[key] = value
		}
	}
	tags = cleanTags
	// target_type 是任务属性（url/ip/domain/osint），不是 agent capability。但
	// server 的 dispatch controller 用 NodeMatchesSelectorRules 对 tagMap 做精确匹配，
	// 且 `tagValueMatches` 把 "all"/"any"/"*" 视为通配通过。因此 agent 必须至少
	// 宣告一个 target_type tag，否则默认 url/ip/domain 任务的 selector
	// {"target_type":"url"} 会永远找不匹配节点，导致任务永久卡在 Dispatching。
	// 如果用户启动时显式指定过 target_type，则保留其值（用于运维把节点限制为只跑某类任务）。
	if _, ok := tags["target_type"]; !ok {
		tags["target_type"] = "all"
	}
	tags["native_egress"] = "v1"
	tags["scan_tcp"] = "v1"
	tags["risk_validation"] = "v1"
	tags["credential_validation"] = "v1"
	tags["gopoc_scoped"] = "v1"
	tags["subdomain_dictionary"] = "v1"
	tags["subdomain_depth"] = "v1"
	tags["passive_server"] = "v1"
	tags["behavior_probe"] = "v1"
	if portscan.CanSYNScan() {
		tags["scan_syn"] = "v1"
	}
	return &Worker{
		agentID:      agentID,
		serverAddr:   serverAddr,
		apiURL:       apiURL,
		runningTasks: make(map[string]context.CancelFunc),
		maxWorkers:   maxWorkers,
		tags:         tags,
		stopCh:       make(chan struct{}),
		reconnectCh:  make(chan struct{}, 1),
		memGuard:     newMemGuard(),
	}
}

// SetPSK 设置 Agent 预共享密钥
func (w *Worker) SetPSK(psk string) {
	w.psk = psk
}

// SetTLS configures a CA-pinned TLS 1.3 transport for Agent gRPC. Credential
// validation is rejected locally unless this transport is active.
func (w *Worker) SetTLS(caFile, serverName string) error {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("read Agent gRPC CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return errors.New("Agent gRPC CA file contains no valid certificates")
	}
	serverName = strings.TrimSpace(serverName)
	if serverName == "" {
		host, _, splitErr := net.SplitHostPort(w.serverAddr)
		if splitErr != nil {
			return fmt.Errorf("derive Agent gRPC TLS server name from %q: %w", w.serverAddr, splitErr)
		}
		serverName = strings.Trim(host, "[]")
	}
	if serverName == "" {
		return errors.New("Agent gRPC TLS server name is required")
	}
	w.transportCredentials = credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		ServerName: serverName,
	})
	w.transportTLS = true
	return nil
}

// apiGet 统一执行 Agent -> Server 的内部 HTTP GET，并附加注册会话头。
func (w *Worker) apiGet(url string) (*http.Response, error) {
	if w.apiGetFn != nil {
		return w.apiGetFn(url)
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if w.sessionToken != "" {
		req.Header.Set("x-agent-id", w.agentID)
		req.Header.Set("x-agent-token", w.sessionToken)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s returned status %d: %s", url, resp.StatusCode, string(body))
	}
	return resp, nil
}

func (w *Worker) Start() error {
	transport := w.transportCredentials
	if transport == nil {
		transport = insecure.NewCredentials()
	}
	dialOpts := []grpc.DialOption{
		grpc.WithTransportCredentials(transport),
		// TCP Keepalive：防止空闲连接被 NAT/防火墙/LB 静默丢弃
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second, // 每 30 秒发送一次 keepalive ping
			Timeout:             10 * time.Second, // 10 秒无响应判定连接死亡
			PermitWithoutStream: true,             // 即使没有活跃 RPC 流也发送 ping
		}),
	}
	if w.psk != "" {
		dialOpts = append(dialOpts, grpc.WithPerRPCCredentials(&perRPCPSK{psk: w.psk}))
		log.Printf("[Auth] PSK authentication enabled")
	}

	conn, err := grpc.NewClient(w.serverAddr, dialOpts...)
	if err != nil {
		return err
	}
	w.conn = conn
	w.client = pb.NewAgentServiceClient(conn)

	// 1. 注册
	effectiveWorkers := w.effectiveWorkerCount()
	resp, err := w.client.Register(context.Background(), &pb.RegisterReq{
		AgentId:  w.agentID,
		Version:  agentVersion,
		Tags:     w.tags,
		Os:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Capacity: int32(effectiveWorkers),
	})
	if err != nil {
		return err
	}
	w.sessionToken = strings.TrimSpace(resp.GetToken())
	if w.sessionToken == "" {
		return fmt.Errorf("server returned empty agent session token")
	}
	w.credentialBundleProvider = w.fetchCredentialBundle
	log.Printf("Agent %s successfully registered to %s (tls=%t)", w.agentID, w.serverAddr, w.transportTLS)
	w.wg.Add(1)
	go w.runEgressTunnel()

	w.logTee = w.installGlobalLogTeeWriter()
	defer func() {
		if w.logTee != nil {
			w.logTee.Close()
		}
	}()

	// 开机同步热更新规则库 (Arsenal)
	w.syncRules()

	// 初始化并发控制
	w.sem = make(chan struct{}, effectiveWorkers)
	w.freeSlots.Store(int32(effectiveWorkers))

	// 后台心跳维持
	go w.heartbeatLoop()
	// 获取动态指令
	go w.commandLoop()

	// Spot 竞价实例回收监听：当 Agent 运行在云实例上时自动启用
	if os.Getenv("ARGUS_SPOT") == "1" || w.tags["cloud"] != "" {
		log.Println("[Spot] Spot termination listener enabled")
		w.StartSpotTerminationListener()
	}

	// 清理历史崩溃残留的结果流 WAL（保留近期文件，避免误删在跑任务的缓冲）。
	if resultReplayEnabled() {
		cleanupOrphanWALs(resultSpoolDir(), time.Now())
	}

	log.Printf("Agent started with worker pool size: %d", effectiveWorkers)

	// 信号劫持
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	quit := make(chan struct{})

	go func() {
		<-sigCh
		log.Println("Received termination signal, waiting for running tasks to drain...")
		w.requestStop()
		close(quit)
	}()

	// ★ 核心调度循环：Subscribe 通知 + ClaimTask 认领
	// 持续尝试建立 Subscribe 流，断开后自动重连
	for {
		select {
		case <-quit:
			w.wg.Wait()
			log.Println("All tasks finished. Shutting down agent.")
			return nil
		default:
		}
		if w.draining.Load() {
			w.wg.Wait()
			log.Println("Spot drain completed. Shutting down agent scheduler.")
			return nil
		}

		// 清空重连信号（防止残留信号导致立即退出）
		select {
		case <-w.reconnectCh:
		default:
		}

		w.subscribeAndClaim(quit)

		// Subscribe 断开后，等待 2 秒重连
		select {
		case <-quit:
			w.wg.Wait()
			return nil
		case <-time.After(2 * time.Second):
			log.Println("[Subscribe] Reconnecting to server...")
		}
	}
}

// claimAvailableTasks 在收到通知后，尽可能多地认领任务（填满空闲 worker）
func (w *Worker) claimAvailableTasks() {
	for {
		if w.draining.Load() {
			return
		}
		// 内存软限：拒领新任务，任务留在队列稍后或其他 agent 执行，避免推高内存。
		if w.memGuard != nil && w.memGuard.overSoft() {
			log.Printf("[memguard] host memory over soft limit (%.0f%%), stop claiming new tasks", w.memGuard.softPct)
			return
		}
		// 检查是否有空闲 worker
		free := w.freeSlots.Load()
		if free <= 0 {
			return // 满载，等下次通知
		}

		// 尝试获取一个 worker 额度
		select {
		case w.sem <- struct{}{}:
		default:
			return // 信号量满
		}
		if w.draining.Load() {
			<-w.sem
			return
		}

		// 向 Server 认领任务
		claimCtx := context.Background()
		if w.sessionToken != "" {
			claimCtx = metadata.AppendToOutgoingContext(claimCtx, "x-agent-token", w.sessionToken)
		}
		task, err := w.client.ClaimTask(claimCtx, &pb.ClaimTaskReq{
			AgentId:   w.agentID,
			FreeSlots: w.freeSlots.Load(),
			Tags:      w.tags,
		})

		if err != nil {
			log.Printf("[ClaimTask] Error: %v", err)
			<-w.sem // 释放
			return
		}

		if task.TaskId == "" {
			// 队列已空
			<-w.sem // 释放
			return
		}
		if w.draining.Load() {
			// EmergencyDump owns lease release once draining starts. Do not begin
			// executing a task returned by an in-flight ClaimTask call.
			<-w.sem
			return
		}

		// 认领成功，启动协程执行任务
		w.freeSlots.Add(-1)
		w.wg.Add(1)
		go func(t *pb.Task) {
			defer w.wg.Done()
			defer func() {
				<-w.sem
				w.freeSlots.Add(1)
				// 通知 Server 容量变化，让 Server 知道可以继续派发
				// （Server 在 TaskComplete 时也会检查队列并主动通知）
			}()
			w.executeTask(t)
		}(task)
	}
}

func (w *Worker) heartbeatLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	consecutiveFailures := 0
	const maxConsecutiveFailures = 3

	for range ticker.C {
		if w.draining.Load() {
			return
		}
		if w.client != nil {
			w.mu.Lock()
			runningCount := int32(len(w.runningTasks) + w.initializingRules)
			taskIDs := make([]string, 0, len(w.runningTasks))
			for tid := range w.runningTasks {
				taskIDs = append(taskIDs, tid)
			}
			w.mu.Unlock()

			var cpuUsage float64
			var memUsage float64
			if p, err := cpu.Percent(0, false); err == nil && len(p) > 0 {
				cpuUsage = p[0]
			}
			if v, err := mem.VirtualMemory(); err == nil {
				memUsage = v.UsedPercent
			}

			// 给心跳 RPC 加超时，避免在死连接上无限阻塞
			hbCtx, hbCancel := context.WithTimeout(context.Background(), 10*time.Second)
			resp, err := w.client.Heartbeat(hbCtx, &pb.HeartbeatReq{
				AgentId:        w.agentID,
				Status:         "Alive",
				RuleVersion:    w.currentRuleVersion(),
				RunningTasks:   runningCount,
				RunningTaskIds: taskIDs,
				CpuUsage:       float32(cpuUsage),
				MemUsage:       float32(memUsage),
			})
			hbCancel()

			if err != nil {
				consecutiveFailures++
				log.Printf("[Heartbeat] Failure (%d/%d): %v", consecutiveFailures, maxConsecutiveFailures, err)

				if consecutiveFailures >= maxConsecutiveFailures {
					log.Printf("[Heartbeat] %d consecutive failures detected, triggering Subscribe reconnect...", consecutiveFailures)
					consecutiveFailures = 0
					// 非阻塞发送重连信号
					select {
					case w.reconnectCh <- struct{}{}:
					default:
					}
				}
				continue
			}

			// 心跳成功，重置失败计数
			consecutiveFailures = 0
			if resp.ShouldTerminate {
				log.Printf("[Heartbeat] Server requested Agent termination")
				w.draining.Store(true)
				w.cancelActiveExecutions()
				w.requestStop()
				return
			}

			if resp.ShouldSyncRules {
				log.Println("[Heartbeat] Server signaled rule sync needed via gRPC!")
				w.syncRules()
			}

			// 防饥饿兜底：心跳响应中如果 Server 告知有任务但我们有空闲，就主动认领
			if resp.TasksAvailable > 0 && w.freeSlots.Load() > 0 {
				log.Printf("[Heartbeat] Server reports %d tasks available, attempting claim...", resp.TasksAvailable)
				w.claimAvailableTasks()
			}
		}
	}
}

func (w *Worker) commandLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if w.draining.Load() {
			return
		}
		cmdURL := fmt.Sprintf("%s/api/v1/agents/%s/commands", w.apiURL, w.agentID)
		resp, err := w.apiGet(cmdURL)
		if err != nil {
			log.Printf("[Command] Poll failed: %v", err)
			continue
		}

		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		w.handleAgentCommandResponse(body)
	}
}

func (w *Worker) handleAgentCommandResponse(body []byte) {
	var result struct {
		CancelTasks []string `json:"cancel_tasks"`
		ReloadRules bool     `json:"reload_rules"`
		RuleVersion string   `json:"rule_version"`
	}
	if json.Unmarshal(body, &result) != nil {
		return
	}
	if result.ReloadRules && result.RuleVersion != "" && result.RuleVersion != "unknown" && result.RuleVersion != w.currentRuleVersion() {
		log.Println("[Command] Received dynamic rule hot-reload signal from Control Plane!")
		w.syncRules()
	}
	w.mu.Lock()
	for _, tid := range result.CancelTasks {
		if cancel, ok := w.runningTasks[tid]; ok {
			log.Printf("[Cancel] Received kill instruction for subtask %s from Control Plane!", tid)
			cancel()
		}
	}
	w.mu.Unlock()
}

func (w *Worker) runningTaskCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.runningTasks) + w.initializingRules
}

func (w *Worker) effectiveWorkerCount() int {
	engineLimit := engine.MaxConcurrentTasks()
	if engineLimit <= 0 || w.maxWorkers <= engineLimit {
		return w.maxWorkers
	}
	return engineLimit
}

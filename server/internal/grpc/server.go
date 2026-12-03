package grpc

import (
	"context"
	"crypto/rand"

	"encoding/hex"
	"encoding/json"

	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	egressbroker "github.com/TokEat/argus/server/internal/egress"
	pb "github.com/TokEat/argus/shared/proto/go/scan"

	"github.com/TokEat/argus/shared/proto/go/scanpolicy"

	"gorm.io/gorm"
)

const agentSessionTTL = 7 * 24 * time.Hour
const retryQueuedMarker = "queued"

func agentHasCapabilities(nodeTagsJSON string, capabilities ...string) bool {
	var tags map[string]string
	if json.Unmarshal([]byte(nodeTagsJSON), &tags) != nil {
		return false
	}
	for _, capability := range capabilities {
		expected := "v1"
		if capability == "transport_tls" {
			expected = "verified"
		}
		if tags[capability] != expected {
			return false
		}
	}
	return true
}

func taskRequestsSYN(task *pb.Task) bool {
	if task == nil || len(task.Config) == 0 {
		return false
	}
	var config struct {
		PortScanType string
	}
	return json.Unmarshal(task.Config, &config) == nil && strings.EqualFold(strings.TrimSpace(config.PortScanType), "syn")
}

func taskRequestsUnconfirmedPOC(task *pb.Task) bool {
	if task == nil || len(task.Config) == 0 || isRiskValidationTask(task) {
		return false
	}
	var config struct {
		NoPoc             *bool
		GolangPoc         bool
		DisableGeneralPoc *bool
		PocNameForSearch  string
	}
	if json.Unmarshal(task.Config, &config) != nil {
		return false
	}
	return (config.NoPoc != nil && !*config.NoPoc) || config.GolangPoc ||
		(config.DisableGeneralPoc != nil && !*config.DisableGeneralPoc) || strings.TrimSpace(config.PocNameForSearch) != ""
}

// Server 封装了对 Agent 通信的 gRPC 服务端
type Server struct {
	pb.UnimplementedAgentServiceServer
	pb.UnimplementedAgentEgressServiceServer
	port         int
	psk          string // Agent 预共享密钥；生产必须非空
	allowOpenPSK bool   // --dev 才允许空 PSK 开放模式
	// NotifyHub 管理所有在线 Agent 的 Subscribe 流连接
	Hub    *NotifyHub
	Egress *egressbroker.Broker

	// queue hooks — 通过回调与任务队列解耦（RabbitMQ / Memory）
	claimTaskHook      func(agentID string) (*pb.Task, string, error) // 原子认领
	ackTaskHook        func(msgID string) error                       // ACK 确认
	returnTaskHook     func(task *pb.Task, msgID string) error        // 退回队列
	requeueTaskHook    func(task *pb.Task) error                      // 重新入队（用于重试/拆分）
	queueDepthHook     func() int32                                   // 获取队列深度
	dispatchNotifyHook func()                                         // controller-push 调度信号
	onTaskClaimedHook  func(agentID, taskID string)                   // UI 广播 Hook
	onTaskTerminalHook func(context.Context, db.SubTask) error
}

func heartbeatRunningTasksExpr(reported int) interface{} {
	if db.DB != nil && db.DB.Dialector != nil && db.DB.Dialector.Name() == "sqlite" {
		return gorm.Expr("MAX(running_tasks, ?)", reported)
	}
	return gorm.Expr("GREATEST(running_tasks, ?)", reported)
}

func decrementRunningTasksExpr() interface{} {
	if db.DB != nil && db.DB.Dialector != nil && db.DB.Dialector.Name() == "sqlite" {
		return gorm.Expr("MAX(running_tasks - 1, 0)")
	}
	return gorm.Expr("GREATEST(running_tasks - 1, 0)")
}

var (
	claimableSubTaskStatuses = []string{"Pending", "Recovered", "Dispatching"}
	activeSubTaskStatuses    = []string{"Running", "CancelPending"}
)

// NewServer 初始化 gRPC Server
func NewServer(port int) *Server {
	return &Server{port: port, Hub: NewNotifyHub(), Egress: egressbroker.NewBroker()}
}

// ---- Hook 注入接口 ----

func (s *Server) SetClaimTaskHook(fn func(agentID string) (*pb.Task, string, error)) {
	s.claimTaskHook = fn
}

func (s *Server) SetAckTaskHook(fn func(msgID string) error) {
	s.ackTaskHook = fn
}

func (s *Server) SetReturnTaskHook(fn func(task *pb.Task, msgID string) error) {
	s.returnTaskHook = fn
}

func (s *Server) SetRequeueTaskHook(fn func(task *pb.Task) error) {
	s.requeueTaskHook = fn
}

func (s *Server) SetQueueDepthHook(fn func() int32) {
	s.queueDepthHook = fn
}

// SetDispatchNotifyHook wires the controller-push scheduling signal. Retry /
// replan / emergency-dump paths call it for controller-push sub-tasks instead
// of enqueueing onto a shared queue.
func (s *Server) SetDispatchNotifyHook(fn func()) {
	s.dispatchNotifyHook = fn
}

// routeViaController reports whether the sub-task uses the controller-push
// strategy and, if so, hands it to the dispatch controller (leaving it
// Dispatching) rather than the shared queue. It returns false for the legacy
// agent-claim path so callers fall through to the normal enqueue.
func (s *Server) routeViaController(sub db.SubTask) bool {
	if scanpolicy.NormalizeDispatchStrategy(scanpolicy.DispatchStrategy(sub.DispatchStrategy), scanpolicy.DefaultDispatchStrategy()) != scanpolicy.DispatchStrategyControllerPush {
		return false
	}
	if s.dispatchNotifyHook != nil {
		s.dispatchNotifyHook()
	}
	return true
}

func (s *Server) SetOnTaskClaimedHook(fn func(agentID, taskID string)) {
	s.onTaskClaimedHook = fn
}

func (s *Server) SetOnTaskTerminalHook(fn func(context.Context, db.SubTask) error) {
	s.onTaskTerminalHook = fn
}

// SetPSK 设置 Agent 预共享密钥（为空则跳过鉴权，仅允许开发环境）
func (s *Server) SetPSK(psk string) {
	s.psk = psk
}

// SetAllowOpenPSK 允许空 PSK 开放接入。仅 --dev 可打开。
func (s *Server) SetAllowOpenPSK(allow bool) {
	s.allowOpenPSK = allow
}

func (s *Server) agentPSKMissing() bool {
	return strings.TrimSpace(s.psk) == "" && !s.allowOpenPSK
}

// generateSessionToken 生成随机 session token
func generateSessionToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ============================================================================
// Register 节点上线注册
// ============================================================================

func (s *Server) Register(ctx context.Context, req *pb.RegisterReq) (*pb.RegisterResp, error) {
	log.Printf("[Register] Agent %s connected, version: %s", req.AgentId, req.Version)

	tags := attestedAgentTags(ctx, req.Tags)
	delete(tags, "tenant_id")
	tenantID := resolveRegisterTenantID(strings.TrimSpace(req.AgentId))
	if tags == nil {
		tags = map[string]string{}
	}
	tags["tenant_id"] = tenantID
	tagsJSON := "{}"
	if data, err := json.Marshal(tags); err == nil {
		tagsJSON = string(data)
	}

	token := generateSessionToken()
	now := time.Now()
	expiresAt := now.Add(agentSessionTTL)
	db.DB.Save(&db.Node{
		TenantID:           tenantID,
		AgentID:            req.AgentId,
		Status:             "Alive",
		Token:              token,
		TokenExpiresAt:     &expiresAt,
		TokenRevokedAt:     nil,
		LastTokenRotatedAt: &now,
		Version:            req.Version,
		Tags:               tagsJSON,
		Capacity:           int(req.Capacity),
		RunningTasks:       0,
		LastBeat:           now.UnixMilli(),
		OS:                 req.Os,
		Arch:               req.Arch,
	})
	_ = db.DB.Create(&db.AgentSessionAudit{
		TenantID:  tenantID,
		AgentID:   req.AgentId,
		Action:    "register_rotate",
		Reason:    "agent register issued new session token",
		CreatedAt: now,
	}).Error

	db.DB.Model(&db.CloudInstance{}).
		Where("agent_id = ? AND status IN ?", req.AgentId, []string{
			db.CloudStatusProvisioning,
			db.CloudStatusWaitingReady,
			db.CloudStatusRebooting,
			db.CloudStatusRunning,
		}).
		Updates(map[string]interface{}{
			"status":   db.CloudStatusRunning,
			"ready_at": &now,
		})

	return &pb.RegisterResp{
		Success: true,
		Token:   token,
	}, nil
}

// ============================================================================
// Subscribe — Server→Agent 的任务通知双向流
//
// Agent 连接后持续监听 TaskNotify；
// Server 有新任务时通过 NotifyHub 广播到所有在线 Agent。
// ============================================================================

func (s *Server) Subscribe(stream pb.AgentService_SubscribeServer) error {
	// 第一条消息必须携带 agent_id 用于注册
	firstMsg, err := stream.Recv()
	if err != nil {
		return fmt.Errorf("subscribe: failed to receive initial signal: %w", err)
	}

	agentID := firstMsg.AgentId
	if agentID == "" {
		return fmt.Errorf("subscribe: agent_id is required in first AgentSignal")
	}

	tenantID := tenantIDForAgent(agentID)
	// 注册到 NotifyHub
	s.Hub.Register(agentID, stream, firstMsg.FreeSlots, map[string]string{"tenant_id": tenantID})
	defer s.Hub.Unregister(agentID, stream)
	s.markSubscribedAgentAlive(agentID, firstMsg.FreeSlots)

	log.Printf("[Subscribe] Agent %s stream established (tenant=%s free_slots=%d)", agentID, tenantID, firstMsg.FreeSlots)

	// 注册成功后，立即检查队列是否有积压任务并通知
	if depth := s.getQueueDepth(); depth > 0 {
		s.Hub.NotifyAgent(agentID, depth, "backlog")
	}

	// 持续监听 Agent 上行信号（容量变化、ping 等）
	for {
		signal, err := stream.Recv()
		if err == io.EOF {
			log.Printf("[Subscribe] Agent %s stream closed (EOF)", agentID)
			return nil
		}
		if err != nil {
			log.Printf("[Subscribe] Agent %s stream error: %v", agentID, err)
			return err
		}

		switch signal.SignalType {
		case "capacity_update":
			s.Hub.UpdateFreeSlots(agentID, signal.FreeSlots)
			// 如果有空闲且队列有任务，立即通知
			if signal.FreeSlots > 0 {
				if depth := s.getQueueDepth(); depth > 0 {
					s.Hub.NotifyAgent(agentID, depth, "capacity_available")
				}
			}
		case "ping":
			// keep-alive，无需处理
		}
	}
}

// ============================================================================
// Heartbeat — 节点心跳保活
// ============================================================================

func (s *Server) Heartbeat(ctx context.Context, req *pb.HeartbeatReq) (*pb.HeartbeatResp, error) {
	var sessionNode db.Node
	resolvedTenantID := ""
	if err := db.DB.Select("agent_id", "tenant_id", "status", "token_expires_at", "token_revoked_at").Where("agent_id = ?", req.AgentId).First(&sessionNode).Error; err == nil {
		resolvedTenantID = strings.TrimSpace(sessionNode.TenantID)
		if sessionNode.TokenRevokedAt != nil || (sessionNode.TokenExpiresAt != nil && time.Now().After(*sessionNode.TokenExpiresAt)) {
			return &pb.HeartbeatResp{
				Ack:             true,
				ShouldTerminate: true,
				ShouldSyncRules: false,
				TasksAvailable:  0,
			}, nil
		}
	}
	if resolvedTenantID == "" {
		resolvedTenantID = resolveRegisterTenantID(req.AgentId)
	}
	if isTerminatingSpotAgent(req.AgentId, resolvedTenantID) {
		s.Hub.UpdateFreeSlots(req.AgentId, 0)
		return &pb.HeartbeatResp{
			Ack:             true,
			ShouldTerminate: true,
			ShouldSyncRules: false,
			TasksAvailable:  0,
		}, nil
	}

	taskIDsJSON := "[]"
	if len(req.RunningTaskIds) > 0 {
		b, _ := json.Marshal(req.RunningTaskIds)
		taskIDsJSON = string(b)
	}

	updates := map[string]interface{}{
		"status":        "Alive",
		"last_beat":     time.Now().UnixMilli(),
		"running_tasks": heartbeatRunningTasksExpr(int(req.RunningTasks)),
		"cpu_usage":     req.CpuUsage,
		"mem_usage":     req.MemUsage,
	}
	if len(req.RunningTaskIds) > 0 {
		updates["running_task_ids"] = taskIDsJSON
	}
	if req.RuleVersion != "" {
		updates["rule_version"] = req.RuleVersion
	}

	// Upsert 语义：如果节点记录被自动清理协程删除了（10 分钟离线 → DELETE），
	// 心跳应该重新创建记录，避免 Agent 在运行但 UI 不可见的"幽灵节点"问题。
	res := db.DB.Model(&db.Node{}).Where("agent_id = ?", req.AgentId).Updates(updates)
	if res.Error == nil && res.RowsAffected == 0 {
		// 节点记录不存在（被清理或从未注册），重新创建
		db.DB.Save(&db.Node{
			TenantID:       resolvedTenantID,
			AgentID:        req.AgentId,
			Status:         "Alive",
			LastBeat:       time.Now().UnixMilli(),
			RunningTasks:   int(req.RunningTasks),
			RunningTaskIDs: taskIDsJSON,
			CPUUsage:       float32(req.CpuUsage),
			MemUsage:       float32(req.MemUsage),
			RuleVersion:    req.RuleVersion,
		})
		log.Printf("[Heartbeat] Re-created node record for Agent %s (tenant=%s; was previously cleaned up)", req.AgentId, resolvedTenantID)
	}

	// 检查是否需要同步规则
	shouldSync := false
	var cfg db.SystemConfig
	if db.DB.Where("key = ?", "rule_version").First(&cfg).Error == nil {
		if req.RuleVersion != "" && req.RuleVersion != cfg.Value {
			shouldSync = true
		}
	}

	// 返回队列深度，让 Agent 知道是否需要认领任务（防饥饿兜底）
	tasksAvailable := s.getQueueDepth()

	return &pb.HeartbeatResp{
		Ack:             true,
		ShouldTerminate: false,
		ShouldSyncRules: shouldSync,
		TasksAvailable:  tasksAvailable,
	}, nil
}

func isTerminatingSpotAgent(agentID, tenantID string) bool {
	var count int64
	err := db.DB.Model(&db.CloudInstance{}).
		Where("agent_id = ? AND tenant_id = ? AND spot = ? AND status = ?", agentID, tenantID, true, db.CloudStatusTerminating).
		Count(&count).Error
	return err == nil && count > 0
}

// ============================================================================
// StreamLogs — 遥测日志上传
// ============================================================================

func (s *Server) StreamLogs(stream pb.AgentService_StreamLogsServer) error {
	for {
		payload, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&pb.Ack{Success: true})
		}
		if err != nil {
			return err
		}

		logItem := db.AgentLog{
			TenantID:  tenantIDForAgentLog(payload.AgentId),
			AgentID:   payload.AgentId,
			Level:     payload.Level,
			Message:   payload.Message,
			Timestamp: payload.Timestamp,
		}
		db.DB.Create(&logItem)
		createAgentLogAlerts(logItem)

		log.Printf("[Telemetry][Agent %s][%s] %s", payload.AgentId, payload.Level, payload.Message)
	}
}

// ============================================================================
// StreamDebug — 接收 Agent 侧 POC 调试事件（不入库）
// ============================================================================

func (s *Server) StreamDebug(stream pb.AgentService_StreamDebugServer) error {
	for {
		event, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&pb.Ack{Success: true})
		}
		if err != nil {
			return err
		}
		if event == nil {
			continue
		}
		if db.DebugEventHook != nil {
			db.DebugEventHook(event)
		}
	}
}

// ============================================================================
// 内部辅助方法
// ============================================================================

func (s *Server) matchAgentSelector(taskID string, nodeTags string) bool {
	var sub db.SubTask
	if db.DB.Select("agent_selector", "agent_selector_rules").Where("id = ?", taskID).First(&sub).Error != nil {
		return true
	}

	selector := strings.TrimSpace(sub.AgentSelector)
	var selectorMap map[string]string
	if selector != "" && selector != "{}" {
		_ = json.Unmarshal([]byte(selector), &selectorMap)
	}
	rules := db.ParseSelectorRulesJSON(sub.AgentSelectorRules)
	matched, _ := db.NodeMatchesSelectorRules(selectorMap, rules, nodeTags)
	return matched
}

func (s *Server) getQueueDepth() int32 {
	if s.queueDepthHook != nil {
		return s.queueDepthHook()
	}
	return 0
}

func normalizeSubTaskStatus(status string) string {
	return db.NormalizeSubTaskStatus(status)
}

func canonicalTaskCompleteStatus(status string) string {
	switch normalizeSubTaskStatus(status) {
	case "DONE", "FINISHED", "SUCCESS":
		return "DONE"
	case "FAILED", "FAIL", "ERROR":
		return "FAILED"
	case "CANCELLED", "CANCELED", "CANCEL":
		return "CANCELLED"
	case "TIMEOUT", "TIMEDOUT":
		return "TIMEOUT"
	default:
		return ""
	}
}

func containsStatus(statuses []string, status string) bool {
	for _, s := range statuses {
		if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(status)) {
			return true
		}
	}
	return false
}

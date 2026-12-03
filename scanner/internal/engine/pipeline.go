// Package engine 扫描引擎内核。
//
// Pipeline 是扫描流水线的编排器，从 CLI 入口的 workflow 逻辑提取而来。
// Phase 0.4: import 路径从 common/ 切换到 internal/scanner/
package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TokEat/argus/scanner/ddout"
	"github.com/TokEat/argus/scanner/gopocs"
	"github.com/TokEat/argus/scanner/internal/scanner/cdn"
	"github.com/TokEat/argus/scanner/internal/scanner/discovery"
	"github.com/TokEat/argus/scanner/internal/scanner/portscan"
	"github.com/TokEat/argus/scanner/internal/scanner/protocol"
	"github.com/TokEat/argus/scanner/internal/scanner/subdomain"
	gopoc "github.com/TokEat/argus/scanner/internal/vuln/gopoc"
	"github.com/TokEat/argus/scanner/structs"
	"github.com/TokEat/argus/scanner/utils"
	"github.com/TokEat/argus/shared/proto/go/scanplan"
	"github.com/logrusorgru/aurora"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/httpx"
	"github.com/projectdiscovery/httpx/runner"
)

// Pipeline 扫描流水线编排器。
type Pipeline struct{}

// httpProbeSession keeps all probe passes for a Pipeline HTTP stage in the
// same target-budgeted session.  The narrow interface makes redirect handling
// testable without reaching the network.
type httpProbeSession interface {
	CallHTTPx(urls []string, callback func(runner.Result), proxy string, threads int)
	CallHTTPxFollowHostRedirects(urls []string, callback func(runner.Result), proxy string, threads int)
	Err() error
	Close()
}

var newHTTPProbeSession = func(parent context.Context, timeout int, visits httpx.URLVisitSet) httpProbeSession {
	return httpx.NewProbeSessionWithURLVisits(parent, timeout, visits)
}

func pipelineHTTPProbeContext(ctx *ScanContext) context.Context {
	if ctx != nil && ctx.Ctx != nil {
		return ctx.Ctx
	}
	return context.Background()
}

func pipelineHTTPURLVisits(ctx *ScanContext) httpx.URLVisitSet {
	if ctx == nil {
		return nil
	}
	return ctx
}

// Run 执行完整的扫描流水线。
func (p *Pipeline) Run(ctx *ScanContext) error {
	var domains []string
	ctx.progress = newProgressReporter(ctx)
	emit := func(msg structs.OutputMessage) {
		ctx.progress.tick()
		RecordLineageParent(ctx, msg)
		dispatchPipelineOutput(ctx, msg)
	}
	var urls []string
	var domainPort []string
	var ipPort []string
	var ips []string

	defer gologger.Info().Msg(aurora.BrightGreen("Done!").String())

	if ctx != nil && ctx.Config.TraceOnly {
		return runStandaloneTrace(ctx, ctx.Config, emit)
	}

	// 无锁上下文绑定：仅加载知识库，不写全局变量，不获取互斥锁。
	cleanup, err := bindAgentContext(ctx)
	if err != nil {
		return err
	}
	defer cleanup()

	cfg := currentPipelineConfig(ctx)

	// Agent 模式：大网段启用存活预扫描先发现存活主机。
	// 小网段（<=256 IP）直接端口扫描更高效，也避免无 root 环境 ICMP 慢路径拖累任务。
	if ctx != nil && ctx.OutputHook != nil {
		if !cfg.TCPPing && !cfg.UDPPing && !cfg.SkipHostDiscovery {
			ipCount := estimateIPCount(cfg.Targets)
			if ipCount <= 256 {
				cfg.SkipHostDiscovery = true
				setPipelineConfig(ctx, cfg)
			}
		}
	}
	enableLocalReports := ctx == nil || ctx.OutputHook == nil

	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.ExecutionMode) != "" {
		switch strings.ToLower(strings.TrimSpace(cfg.ExecutionMode)) {
		case "risk_validation":
			_, err := runRiskValidationPhase(ctx, &cfg, enableLocalReports)
			return err
		case "credential_validation":
			return runCredentialValidationPhase(ctx, &cfg)
		default:
			return fmt.Errorf("unsupported internal execution mode %q", cfg.ExecutionMode)
		}
	}

	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}

	for _, input := range cfg.Targets {
		inputType := utils.GetInputType(input)
		if inputType == TypeDomain {
			domains = append(domains, input)
			continue
		} else if inputType == TypeDomainPort {
			domainPort = append(domainPort, input)
			continue
		} else if inputType == TypeCIDR {
			for _, ip := range utils.CIDRToIP(input) {
				ips = append(ips, ip.String())
			}
		} else if inputType == TypeIPRange {
			for _, ip := range utils.RangerToIP(input) {
				ips = append(ips, ip.String())
			}
		} else if inputType == TypeIP {
			ips = append(ips, input)
		} else if inputType == TypeIPPort {
			ipPort = append(ipPort, input)
		} else if inputType == TypeURL {
			urls = append(urls, input)
		}
	}

	// 子域名枚举
	if cfg.Subdomain && len(domains) > 0 && resumeStageEnabled(ctx, scanplan.StageSubdomainDiscovery) {
		emitPhase(ctx, PhaseSubdomain, "start", fmt.Sprintf("%d domains", len(domains)))
		subdomains := subdomain.Enumerate(domains, currentSubdomainConfig(ctx, emit))
		for _, each := range subdomains {
			domains = append(domains, each)
		}
		emitPhase(ctx, PhaseSubdomain, "end", fmt.Sprintf("%d domains found", len(domains)))
	}
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}
	domains = utils.RemoveDuplicateElement(domains)

	// CDN 检测
	var cdnDomains []string
	var normalDomains []string
	var tIPs []string
	if len(domains) > 0 && resumeStageEnabled(ctx, scanplan.StageCDNClassification) {
		emitPhase(ctx, PhaseCDN, "start", fmt.Sprintf("%d domains", len(domains)))
		cdnDomains, normalDomains, tIPs = cdn.CheckCDNs(
			domains,
			cfg.SubdomainBruteForceThreads,
			ctx.IPDomainMap,
			&ctx.IPDomainMapLock,
			func(msg ddout.OutputMessage) {
				emit(msg)
			},
		)
		ips = append(ips, filterDomainIPs(tIPs, cfg)...)
		emitPhase(ctx, PhaseCDN, "end", fmt.Sprintf("%d cdn, %d ips", len(cdnDomains), len(tIPs)))
	}
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}
	ips = utils.RemoveDuplicateElement(ips)

	// 处理带CDN的域名：不扫描其解析 IP（避免触达 CDN 厂商基础设施、
	// 越出授权范围），开启 AllowCDNAssets 后按任务配置的扫描端口
	// （与 IP 目标端口扫描同源）对域名本身做 http(s) 补偿探测。
	if cfg.AllowCDNAssets && len(cdnDomains) > 0 {
		urls = append(urls, buildDomainProbeURLs(cfg, cdnDomains)...)
	}
	// 非 CDN 域名：开启 NoResolvedIPScan 时同样不扫解析 IP，
	// 仅按 域名:端口 形式对域名本身盲探。
	if cfg.NoResolvedIPScan && len(normalDomains) > 0 {
		urls = append(urls, buildDomainProbeURLs(cfg, normalDomains)...)
	}
	urls = utils.RemoveDuplicateElement(urls)

	// 端口扫描
	var confirmedAlive []string
	var udpRecords []structs.ServiceRecord
	udpProbed := false
	if len(ips) > 0 {
		if err := checkPipelineCancelled(ctx); err != nil {
			return err
		}
		if !cfg.SkipHostDiscovery {
			ICMPAlive, TCPAlive := discoverLiveHosts(ctx, cfg, ips, emit)
			// 存活探测命中时只扫描存活主机；无命中时保留原始目标继续扫描，避免误空跑。
			if len(ICMPAlive) > 0 || len(TCPAlive) > 0 {
				ips = discovery.Union(ICMPAlive, TCPAlive)
				confirmedAlive = append([]string(nil), ips...)
			}
		}
		if resumeStageEnabled(ctx, scanplan.StagePortScan) {
			var tmpIPPort []string

			portScanType := cfg.PortScanType
			if portScanType == "syn" && !portscan.CanSYNScan() {
				gologger.Error().Msg("降级TCP扫描")
				portScanType = "tcp"
				cfg.PortScanType = "tcp"
				setPipelineConfig(ctx, cfg)
			}

			emitPhaseProgress(ctx, PhasePortScan, "start", fmt.Sprintf("%d ips, type=%s", len(ips), portScanType), portScanUnitTotal(ips, cfg.Ports, portScanType), true)
			unitHook := func() { ctx.progress.unit(1) }
			if portScanType == "syn" {
				tmpIPPort = portscan.ScanSYN(ips, cfg.Ports, cfg.SYNPortScanThreads, cfg.PortScanScatter, cfg.PortScanProbeInterval, emit)
				if tmpIPPort == nil && len(ips) > 0 && strings.TrimSpace(cfg.Ports) != "" {
					gologger.Error().Msg("SYN扫描失败，降级TCP扫描")
					portScanType = "tcp"
					cfg.PortScanType = "tcp"
					setPipelineConfig(ctx, cfg)
					tmpIPPort = portscan.ScanTCP(ips, cfg.Ports, cfg.TCPPortScanTimeout, cfg.TCPPortScanThreads, cfg.PortsThreshold, true, cfg.PortScanScatter, time.Duration(cfg.PortScanProbeInterval)*time.Millisecond, emit, unitHook)
				}
			} else {
				tmpIPPort = portscan.ScanTCP(ips, cfg.Ports, cfg.TCPPortScanTimeout, cfg.TCPPortScanThreads, cfg.PortsThreshold, true, cfg.PortScanScatter, time.Duration(cfg.PortScanProbeInterval)*time.Millisecond, emit, unitHook)
			}

			tmpIPPort = portscan.RemoveFirewall(tmpIPPort, cfg.PortsThreshold)
			if !cfg.NoUDPIdentify {
				udpHosts := protocol.UDPIdentifyHosts(confirmedAlive, tmpIPPort)
				if len(udpHosts) > 0 {
					udpRecords = portscan.ScanUDP(udpHosts, cfg.GetBannerTimeout, cfg.GetBannerThreads, emit)
					udpProbed = true
				}
			}
			emitPhase(ctx, PhasePortScan, "end", fmt.Sprintf("%d tcp, %d udp", len(tmpIPPort), len(udpRecords)))

			for _, each := range tmpIPPort {
				ipPort = append(ipPort, each)
			}
		} else if checkpoint := resumeCheckpoint(ctx, scanplan.StagePortScan); checkpoint != nil {
			ipPort = append(ipPort, checkpoint.OpenPorts...)
		}
		ipPort = utils.RemoveDuplicateElement(ipPort)
	}
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}

	if cfg.TraceRoute && !cfg.TraceOnly {
		traceHosts := discovery.TraceInputHosts(confirmedAlive, ips, ipPort)
		if len(traceHosts) == 0 {
			gologger.Info().Msg("内网路径探测：没有探活或开放端口作为输入，已跳过")
		} else {
			mapIntranet(traceHosts, emit)
		}
	}

	// 协议识别
	getProtocalInput := ipPort
	for _, each := range domainPort {
		getProtocalInput = append(getProtocalInput, each)
	}
	udpHosts := []string(nil)
	if !cfg.NoUDPIdentify && !udpProbed {
		udpHosts = protocolPhaseUDPHosts(confirmedAlive)
	}
	if resumeStageEnabled(ctx, scanplan.StageProtocolIdentify) && (len(getProtocalInput) > 0 || udpProbed || len(udpHosts) > 0 || ctx.ResumePlan != nil) {
		emitPhaseProgress(ctx, PhaseProtocol, "start", fmt.Sprintf("%d targets", len(getProtocalInput)), len(getProtocalInput), true)
		if len(getProtocalInput) > 0 || ctx.ResumePlan != nil {
			currentProtocolRuntime(ctx, emit).Identify(getProtocalInput, cfg.GetBannerThreads, cfg.GetBannerTimeout, func() { ctx.progress.unit(1) })
		}
		if udpProbed {
			currentProtocolRuntime(ctx, emit).StoreUDP(udpRecords)
		} else if len(udpHosts) > 0 {
			currentProtocolRuntime(ctx, emit).IdentifyUDP(udpHosts, cfg.GetBannerThreads, cfg.GetBannerTimeout)
		}
		if err := runProtocolCheckPhase(ctx, &cfg, currentPipelineIPPortMap(ctx)); err != nil {
			emitPhase(ctx, PhaseProtocol, "failed", "scoped GoPoc protocol checks failed")
			return err
		}
		emitPhase(ctx, PhaseProtocol, "end", "")
	}
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}

	cfg = currentPipelineConfig(ctx)
	if !resumeStageEnabled(ctx, scanplan.StageProtocolIdentify) {
		restoreResumeProtocolServices(ctx)
	}

	// HTTP 探测
	urls = append(urls, buildHTTPProbeURLs(ctx, cfg, currentPipelineIPPortMap(ctx))...)
	urls = utils.RemoveDuplicateElement(urls)
	httpProbeComplete := true

	if resumeStageEnabled(ctx, scanplan.StageHTTPProbe) {
		emitPhase(ctx, PhaseHTTPProbe, "start", fmt.Sprintf("%d urls", len(urls)))
		webRuntime := currentWebRuntime(ctx, emit)
		webRuntime.CDNHosts = cdnHostSet(cdnDomains)
		var err error
		httpProbeComplete, err = completeHTTPProbePhase(ctx, p.runHTTPProbe(ctx, &cfg, urls, webRuntime))
		if err != nil {
			return err
		}
	}
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}

	// 主动页面爬取 + 敏感信息提取（默认关闭，尽力而为，不中断主链路）。
	if (cfg.WebCrawl || cfg.SensitiveInfo) && resumeStageEnabled(ctx, scanplan.StageWebCrawl) {
		emitPhase(ctx, PhaseWebCrawl, "start", fmt.Sprintf("%d seeds", len(currentPipelineURLMap(ctx))))
		if err := runCrawlPhase(ctx, &cfg); err != nil {
			emitPhase(ctx, PhaseWebCrawl, "failed", err.Error())
		} else {
			completeHTTPDependentPhase(ctx, PhaseWebCrawl, httpProbeComplete)
		}
	}
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}

	// 域名绑定资产探测
	if !cfg.NoHostBind && resumeStageEnabled(ctx, scanplan.StageHostBinding) {
		emitPhase(ctx, PhaseHostBind, "start", "")
		if httpProbeComplete || httpProbeHasURLEvidence(ctx) {
			bindRuntime := currentWebRuntime(ctx, emit)
			bindRuntime.CDNHosts = cdnHostSet(cdnDomains)
			bindRuntime.HostBindCheck(cfg.HTTPProxy, cfg.WebThreads, cfg.WebTimeout)
		}
		completeHTTPDependentPhase(ctx, PhaseHostBind, httpProbeComplete)
	}
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}

	var aliveURLs []string
	for rootURL := range currentPipelineURLMap(ctx) {
		aliveURLs = append(aliveURLs, rootURL)
	}

	// 模糊搜索 Poc
	if cfg.PocNameForSearch != "" {
		if !httpProbeComplete {
			gologger.Warning().Msg("HTTP probe incomplete; skipping explicit POC search")
			return nil
		}
		gologger.AuditTimeLogger("模糊搜索Poc: %v", cfg.PocNameForSearch)
		if _, err := runPocSearch(ctx, &cfg, aliveURLs, enableLocalReports); err != nil {
			return err
		}
		if err := checkPipelineCancelled(ctx); err != nil {
			return err
		}
		if err := ddout.FlushWEBBlocks(); err != nil {
			return err
		}
		return nil
	}

	if cfg.BehaviorProbe && resumeStageEnabled(ctx, scanplan.StageBehaviorProbe) {
		emitPhase(ctx, PhaseBehaviorProbe, "start", fmt.Sprintf("%d http services", len(aliveURLs)))
		if httpProbeComplete || httpProbeHasURLEvidence(ctx) {
			if err := runActiveFingerprintPhase(ctx, &cfg, aliveURLs); err != nil {
				emitPhase(ctx, PhaseBehaviorProbe, "failed", err.Error())
				return err
			}
		}
		completeHTTPDependentPhase(ctx, PhaseBehaviorProbe, httpProbeComplete)
	}
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}

	// 目录爆破
	if !cfg.NoDirSearch && resumeStageEnabled(ctx, scanplan.StageDirectoryProbe) {
		checkURLs := buildDirProbeURLs(aliveURLs, currentPipelineDirDB(ctx))
		emitPhase(ctx, PhaseDirBrute, "start", fmt.Sprintf("%d urls", len(checkURLs)))
		if httpProbeComplete || httpProbeHasURLEvidence(ctx) {
			gologger.AuditTimeLogger("开始主动指纹探测")
			httpx.DirBrute(checkURLs,
				currentWebRuntime(ctx, emit).DirBruteCallback,
				cfg.HTTPProxy,
				cfg.WebThreads,
				cfg.WebTimeout)
			gologger.AuditTimeLogger("主动指纹探测结束")
		}
		completeHTTPDependentPhase(ctx, PhaseDirBrute, httpProbeComplete)
	}
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}

	// 指纹识别
	if resumeStageEnabled(ctx, scanplan.StageFingerprint) {
		emitPhase(ctx, PhaseFingerprint, "start", "")
		if httpProbeComplete || httpProbeHasURLEvidence(ctx) {
			currentFingerRuntime(ctx, emit).Identify()
		}
		completeHTTPDependentPhase(ctx, PhaseFingerprint, httpProbeComplete)
	}
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}

	// 合并目录探测中具有独立内容证据的产品。dir-fallback 只作观察，不进入 ResultMap。
	resultMap := mergeProductHits(currentPipelineResultMap(ctx), currentPipelineDirEvidenceResultMap(ctx))
	setPipelineResultMap(ctx, resultMap)
	for target, fingers := range resultMap {
		ddout.MergeWEBFingers(target, fingers)
	}
	if err := ddout.FlushWEBBlocks(); err != nil {
		return err
	}

	// WAF 过滤：Safedog / 安全狗 WAF 标题检测。
	suppressSafedogTargets(ctx, resultMap)

	var nucleiResults []gopocs.NucleiResult
	if cfg.NoPoc {
		gologger.Info().Msg("跳过 Nuclei POC")
	} else if !httpProbeComplete {
		gologger.Warning().Msg("HTTP probe incomplete; skipping Nuclei")
	} else {
		var err error
		nucleiResults, err = runNucleiPhase(ctx, &cfg, resultMap, enableLocalReports, emit)
		if err != nil {
			return err
		}
		if err := checkPipelineCancelled(ctx); err != nil {
			return err
		}
	}

	if !cfg.GolangPoc {
		gologger.Info().Msg("跳过 GoPoc")
		return nil
	}

	ipPortMap := currentPipelineIPPortMap(ctx)
	telnetTargets := 0
	for _, svc := range ipPortMap {
		if svc == "telnet" {
			telnetTargets++
		}
	}
	emitPhase(ctx, PhaseGoPoc, "start", fmt.Sprintf("telnet=%d, total_services=%d", telnetTargets, len(ipPortMap)))
	var goPocResults []structs.GoPocsResultType

	emitPhase(ctx, "gopoc_telnet_cve", "start", fmt.Sprintf("%d targets", telnetTargets))
	telnetResults, telnetErr := gopoc.TelnetCVEOnly(
		ipPortMap,
		cfg.GoPocThreads,
		cfg.Password,
		cfg.PasswordFile,
		cfg.GoPocModules,
		emit,
	)
	goPocResults = append(goPocResults, telnetResults...)
	if telnetErr != nil {
		emitPhase(ctx, "gopoc_telnet_cve", "failed", "GoPoc execution failed")
		emitPhase(ctx, PhaseGoPoc, "failed", "GoPoc execution failed")
		if ctx != nil {
			ctx.GoPocsResults = cloneGoPocResults(goPocResults)
		}
		return fmt.Errorf("run Telnet GoPoc dispatcher: %w", telnetErr)
	}
	emitPhase(ctx, "gopoc_telnet_cve", "end", fmt.Sprintf("%d results", len(goPocResults)))

	emitPhase(ctx, "gopoc_dispatch", "start", fmt.Sprintf("%d services", len(ipPortMap)))
	creds := gopocs.DispatchCreds{
		Password: cfg.Password, PasswordFile: cfg.PasswordFile, DictDir: resolveGoPocDictDir(cfg),
		UserAppend: cfg.UserAppend, PasswordAppend: cfg.PasswordAppend, NoBrute: cfg.NoBrute,
		CredentialPairLimit: cfg.CredentialPairLimit,
		Modules:             cfg.GoPocModules,
	}
	var dispatchResults []structs.GoPocsResultType
	var dispatchErr error
	if cfg.MachineOutput {
		dispatchResults, dispatchErr = gopoc.DispatchMachineWithCreds(ipPortMap, resultMap, cfg.GoPocThreads, creds, nucleiResults, emit)
	} else {
		dispatchResults, dispatchErr = gopoc.DispatchWithCreds(ipPortMap, resultMap, cfg.GoPocThreads, creds, nucleiResults, emit)
	}
	goPocResults = append(goPocResults, dispatchResults...)
	if dispatchErr != nil {
		emitPhase(ctx, "gopoc_dispatch", "failed", "GoPoc execution failed")
		emitPhase(ctx, PhaseGoPoc, "failed", "GoPoc execution failed")
		if ctx != nil {
			ctx.GoPocsResults = cloneGoPocResults(goPocResults)
		}
		return fmt.Errorf("run GoPoc dispatcher: %w", dispatchErr)
	}
	emitPhase(ctx, "gopoc_dispatch", "end", fmt.Sprintf("%d results", len(dispatchResults)))
	emitPhase(ctx, PhaseGoPoc, "end", fmt.Sprintf("%d total results", len(goPocResults)))
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}

	if ctx != nil {
		ctx.GoPocsResults = cloneGoPocResults(goPocResults)
	}

	return nil
}

func checkPipelineCancelled(ctx *ScanContext) error {
	if ctx == nil || ctx.Ctx == nil {
		return nil
	}
	if err := ctx.Ctx.Err(); err != nil {
		if errors.Is(err, context.Canceled) {
			return context.Canceled
		}
		return err
	}
	return nil
}

// emitPhase 安全地触发阶段进度回调。进度用发现模式（done=发现数，总量未知，
// 仅活跃信号）。需要已知总量/占比/ETA 的阶段改用 emitPhaseProgress。
func emitPhase(ctx *ScanContext, phase, status, message string) {
	emitPhaseProgress(ctx, phase, status, message, 0, false)
}

// emitPhaseProgress 在 emitPhase 基础上显式声明该阶段已知的输入总数 total 与
// 计数模式 unitMode：unitMode=true 时进入单元计数（done/total 同口径，UI 显示
// 占比/吞吐/ETA）；total=0 表示总量未知，仅「有活动」。不再从 message 解析总数。
func emitPhaseProgress(ctx *ScanContext, phase, status, message string, total int, unitMode bool) {
	if ctx == nil {
		return
	}
	// 驱动细粒度进度：start 进入新阶段（记录输入总数与计数模式），
	// 其余边界状态 flush 出被最小间隔抑制的最新计数。
	if ctx.progress != nil {
		switch status {
		case "start":
			ctx.progress.enterPhase(phase, total, unitMode)
		default:
			ctx.progress.flush()
		}
	}
	event := PhaseEvent{
		Phase:   phase,
		Status:  status,
		Message: message,
	}
	if ctx.PhaseObserver != nil {
		ctx.PhaseObserver(event)
	}
	if ctx.PhaseHook != nil {
		ctx.PhaseHook(event)
	}
}

// portScanUnitTotal 计算端口扫描单元模式的输入总数（ips × 解析后端口数），供 x/y
// 进度与 ETA。仅 TCP connect 扫描按单元计数（每消费一个 addr 计 1）；SYN 为异步
// 收发、无逐单元挂钩，返回 0 退化为「仅活跃」避免假总量。解析失败/无端口也返回 0。
func portScanUnitTotal(ips []string, ports string, portScanType string) int {
	if len(ips) == 0 || strings.TrimSpace(ports) == "" {
		return 0
	}
	if strings.ToLower(strings.TrimSpace(portScanType)) != "tcp" {
		return 0
	}
	return len(ips) * len(portscan.ParsePort(ports))
}

func currentSubdomainConfig(ctx *ScanContext, emit func(structs.OutputMessage)) subdomain.Config {
	cfg := currentPipelineConfig(ctx)
	return subdomain.Config{
		NoSubdomainBruteForce:      cfg.NoSubdomainBruteForce,
		NoSubFinder:                cfg.NoSubFinder,
		SubdomainBruteForceThreads: cfg.SubdomainBruteForceThreads,
		SubdomainBruteforceDepth:   cfg.SubdomainBruteforceDepth,
		SubdomainWordListFile:      cfg.SubdomainWordListFile,
		SubdomainDictionaryWords:   append([]string(nil), cfg.SubdomainDictionaryWords...),
		Injected:                   cfg.SubdomainPassiveResults,
		EmitFunc: func(msg ddout.OutputMessage) {
			emit(msg)
		},
	}
}

func dispatchPipelineOutput(ctx *ScanContext, msg structs.OutputMessage) {
	converted := cloneOutputMessage(msg)
	if ctx != nil && ctx.OutputObserver != nil {
		ctx.OutputObserver(converted)
	}
	if ctx != nil && ctx.OutputHook != nil {
		ctx.OutputHook(converted)
		return
	}
	ddout.FormatOutput(msg)
}

func currentPipelineConfig(ctx *ScanContext) Config {
	return ctx.Config
}

func setPipelineConfig(ctx *ScanContext, cfg Config) {
	ctx.Config = cfg
}

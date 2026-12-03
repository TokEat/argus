package agent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TokEat/argus/scanner/internal/engine"
	"github.com/TokEat/argus/scanner/internal/timing"
	"github.com/TokEat/argus/scanner/structs"
	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"github.com/TokEat/argus/shared/proto/go/scanplan"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type dispatchedTaskEnvelope struct {
	ResumePlan            *scanplan.ResumePlan
	ResumePlanHash        string
	ObservationConfigHash string
}

func (w *Worker) executeTask(task *pb.Task) {
	log.Printf("Received Task: %s with targets: %v", task.TaskId, task.Targets)

	// 内存硬限：认领后内存已飙高则拒绝启动并上报失败（可重试），而不是硬撑到 OOM。
	if w.memGuard != nil && w.memGuard.overHard() {
		log.Printf("[memguard] host memory over hard limit (%.0f%%), refuse to start task %s", w.memGuard.hardPct, task.TaskId)
		w.reportTaskCompletion(task.TaskId, "FAILED", "agent memory pressure, retry later")
		return
	}

	cfg := engine.Config(structs.DefaultConfig())
	// Server-dispatched asset discovery is always POC-off. Apply the safe
	// baseline before decoding so legacy `{}` configs cannot inherit the CLI's
	// explicit POC defaults.
	cfg.NoPoc = true
	cfg.GolangPoc = false
	cfg.DisableGeneralPoc = true
	cfg.PocNameForSearch = ""
	var envelope dispatchedTaskEnvelope
	if len(task.Config) > 0 {
		if err := json.Unmarshal(task.Config, &cfg); err != nil {
			err = fmt.Errorf("decode task config: %w", err)
			log.Printf("Failed to decode config for task %s: %v", task.TaskId, err)
			w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
			return
		}
		if err := json.Unmarshal(task.Config, &envelope); err != nil {
			err = fmt.Errorf("decode internal task envelope: %w", err)
			log.Printf("Failed to decode task envelope for task %s: %v", task.TaskId, err)
			w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
			return
		}
	}
	if err := engine.ValidateLegacyProviderConfig(cfg); err != nil {
		err = fmt.Errorf("reject legacy provider task: %w", err)
		log.Printf("Rejected legacy provider task %s: %v", task.TaskId, err)
		w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
		return
	}
	if strings.TrimSpace(cfg.ExecutionMode) == "" && (!cfg.NoPoc || cfg.GolangPoc || !cfg.DisableGeneralPoc || strings.TrimSpace(cfg.PocNameForSearch) != "") {
		err := errors.New("ordinary Agent tasks cannot execute POCs; use a confirmed risk-validation batch")
		log.Printf("Rejected unconfirmed POC task %s: %v", task.TaskId, err)
		w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
		return
	}
	if err := w.prepareCredentialValidationConfig(&cfg, task.TaskId); err != nil {
		err = fmt.Errorf("reject credential-validation task: %w", err)
		log.Printf("Rejected credential-validation task %s: %v", task.TaskId, err)
		w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
		return
	}
	cfg.Targets = task.Targets
	cfg.OutputFile = ""
	cfg.ReportName = ""
	applyAgentRuleFileConfig(&cfg)
	if strings.EqualFold(strings.TrimSpace(cfg.ExecutionMode), "risk_validation") && len(normalizedEventTargets(task.Targets)) == 0 {
		// 空指纹风险兄弟批次没有可执行目标。覆盖率契约拒绝空 targets，
		// 这里直接成功完结，避免历史队列里的空批次再次失败关闭。
		log.Printf("Completed empty risk validation %s without execution (no assigned targets)", task.TaskId)
		w.reportTaskCompletion(task.TaskId, "DONE", "")
		return
	}

	timingRecorder := timing.NewRecorder(nil)
	ruleSpan, timingErr := timingRecorder.Begin(scanplan.TimingRulePrepare, "")
	if timingErr != nil {
		log.Printf("Failed to begin rule preparation timing for task %s: %v", task.TaskId, timingErr)
	}
	taskRuleHash, taskRuleVersion, releaseRuleUse, err := w.acquireTaskRuleUse()
	if ruleSpan != nil {
		outcome := scanplan.ObservationSuccess
		if err != nil {
			outcome = scanplan.ObservationFailed
		}
		if finishErr := finishTimingSpan(ruleSpan, outcome); finishErr != nil {
			log.Printf("Failed to finish rule preparation timing for task %s: %v", task.TaskId, finishErr)
		}
	}
	if err != nil {
		err = fmt.Errorf("agent rules not ready: %w", err)
		log.Printf("Failed to prepare rules for task %s: %v", task.TaskId, err)
		w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
		return
	}
	// The Engine cache is keyed by the verified package identity. These fields
	// are deliberately not part of task JSON and cannot be controlled by the
	// dispatcher.
	cfg.KnowledgePackageHash = taskRuleHash
	cfg.KnowledgeRuleVersion = taskRuleVersion
	if strings.EqualFold(strings.TrimSpace(cfg.ExecutionMode), "risk_validation") {
		requiredRuleVersion := strings.TrimSpace(cfg.RequiredRuleVersion)
		if requiredRuleVersion == "" || taskRuleVersion != requiredRuleVersion {
			err := fmt.Errorf("risk validation requires Agent rules %q, current version is %q", requiredRuleVersion, taskRuleVersion)
			log.Printf("Rejected risk validation task %s: %v", task.TaskId, err)
			w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
			releaseRuleUse()
			return
		}
	}
	if cfg.BehaviorProbe && len(cfg.ActiveFingerprintHashes) > 0 {
		requiredRuleVersion := strings.TrimSpace(cfg.RequiredRuleVersion)
		if requiredRuleVersion == "" || taskRuleVersion != requiredRuleVersion {
			err := fmt.Errorf("active fingerprint requires Agent rules %q, current version is %q", requiredRuleVersion, taskRuleVersion)
			log.Printf("Rejected active fingerprint task %s: %v", task.TaskId, err)
			w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
			releaseRuleUse()
			return
		}
	}
	resumeRequested := envelope.ResumePlan != nil || strings.TrimSpace(envelope.ResumePlanHash) != "" || strings.TrimSpace(envelope.ObservationConfigHash) != ""
	if resumeRequested {
		decodedConfigHash, configHashErr := hex.DecodeString(envelope.ObservationConfigHash)
		if envelope.ResumePlan == nil || strings.TrimSpace(envelope.ResumePlanHash) == "" ||
			envelope.ObservationConfigHash != strings.ToLower(strings.TrimSpace(envelope.ObservationConfigHash)) ||
			configHashErr != nil || len(decodedConfigHash) != 32 {
			err := errors.New("incomplete or mismatched resume task envelope")
			log.Printf("Rejected resume task %s: %v", task.TaskId, err)
			w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
			releaseRuleUse()
			return
		}
		if err := engine.ValidateResumePlan(cfg, task.Targets, taskRuleVersion, envelope.ResumePlanHash, envelope.ResumePlan); err != nil {
			err = fmt.Errorf("reject resume task: %w", err)
			log.Printf("Rejected resume task %s: %v", task.TaskId, err)
			w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
			releaseRuleUse()
			return
		}
	}

	contextSpan, timingErr := timingRecorder.Begin(scanplan.TimingContextInit, "")
	if timingErr != nil {
		log.Printf("Failed to begin context initialization timing for task %s: %v", task.TaskId, timingErr)
	}
	ctx, err := newScanContext(cfg)
	if contextSpan != nil {
		outcome := scanplan.ObservationSuccess
		if err != nil {
			outcome = scanplan.ObservationFailed
		}
		if finishErr := finishTimingSpan(contextSpan, outcome); finishErr != nil {
			log.Printf("Failed to finish context initialization timing for task %s: %v", task.TaskId, finishErr)
		}
	}
	if err != nil {
		log.Printf("Failed to initialize scan context for task %s: %v", task.TaskId, err)
		w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
		releaseRuleUse()
		return
	}
	defer ctx.Close()
	ctx.TaskID = task.TaskId
	if resumeRequested {
		ctx.ResumePlan = envelope.ResumePlan
	}

	var cancelRequested atomic.Bool
	cancelTask := func() {
		cancelRequested.Store(true)
		if ctx.Cancel != nil {
			ctx.Cancel()
		}
	}

	w.mu.Lock()
	w.runningTasks[task.TaskId] = cancelTask
	w.mu.Unlock()
	releaseRuleUse()

	defer func() {
		w.mu.Lock()
		delete(w.runningTasks, task.TaskId)
		w.mu.Unlock()
		w.activatePendingRulesIfIdle()
	}()

	// 挂载 OutputHook 进行 gRPC Stream 实时回传
	streamCtx := context.Background()
	if w.sessionToken != "" {
		streamCtx = metadata.AppendToOutgoingContext(streamCtx, "x-agent-token", w.sessionToken)
	}
	openStream := func() (grpc.ClientStreamingClient[pb.ScanResult, pb.Ack], error) {
		return w.client.StreamResult(streamCtx)
	}
	sender, err := w.newResultSender(openStream, task.TaskId)
	if err != nil {
		err = fmt.Errorf("open grpc result stream: %w", err)
		log.Printf("Failed to open grpc stream for task %s: %v", task.TaskId, err)
		w.reportTaskCompletion(task.TaskId, "FAILED", err.Error())
		return
	}

	var streamMu sync.Mutex
	var streamErr error
	sendTimingEventLocked := func(event *scanplan.TimingEvent) {
		if streamErr != nil || event == nil {
			return
		}
		if err := event.Validate(); err != nil {
			streamErr = fmt.Errorf("validate timing event: %w", err)
			if ctx.Cancel != nil {
				ctx.Cancel()
			}
			return
		}
		payload, err := json.Marshal(event)
		if err != nil {
			streamErr = fmt.Errorf("marshal timing event: %w", err)
			if ctx.Cancel != nil {
				ctx.Cancel()
			}
			return
		}
		if err := sender.Send(&pb.ScanResult{TaskId: task.TaskId, PayloadType: scanplan.TimingEventPayloadType, Payload: payload, Timestamp: event.FinishedAt.UnixMilli()}); err != nil {
			streamErr = fmt.Errorf("send timing event: %w", err)
			if ctx.Cancel != nil {
				ctx.Cancel()
			}
		}
	}
	if err := timingRecorder.Bind(task.TaskId, w.agentID); err != nil {
		streamErr = fmt.Errorf("bind timing recorder: %w", err)
		if ctx.Cancel != nil {
			ctx.Cancel()
		}
	} else if events, err := timingRecorder.Snapshot(); err != nil {
		streamErr = fmt.Errorf("snapshot timing events: %w", err)
		if ctx.Cancel != nil {
			ctx.Cancel()
		}
	} else {
		for i := range events {
			sendTimingEventLocked(&events[i])
		}
	}
	reporterPlan := []stageObservationReporterPlan(nil)
	if resumeRequested {
		reporterPlan = append(reporterPlan, stageObservationReporterPlan{
			ConfigHash: envelope.ObservationConfigHash,
			Stages:     envelope.ResumePlan.ExecutionStages,
		})
	}
	coverageReporter := newStageObservationReporter(task.TaskId, w.agentID, task.Targets, task.Config, taskRuleVersion, cfg.ExecutionMode, reporterPlan...)
	stageTimings := newStageTimingTracker(nil)
	sendCoverageEventLocked := func(event *scanplan.StageObservationEvent) {
		if streamErr != nil || event == nil {
			return
		}
		if err := event.Validate(); err != nil {
			streamErr = fmt.Errorf("validate coverage event: %w", err)
			if ctx.Cancel != nil {
				ctx.Cancel()
			}
			return
		}
		payload, err := json.Marshal(event)
		if err != nil {
			streamErr = fmt.Errorf("marshal coverage event: %w", err)
			if ctx.Cancel != nil {
				ctx.Cancel()
			}
			return
		}
		if err := sender.Send(&pb.ScanResult{
			TaskId:      task.TaskId,
			PayloadType: scanplan.StageObservationPayloadType,
			Payload:     payload,
			Timestamp:   event.FinishedAt.UnixMilli(),
		}); err != nil {
			streamErr = fmt.Errorf("send coverage event: %w", err)
			if ctx.Cancel != nil {
				ctx.Cancel()
			}
		}
	}
	ctx.OutputHook = func(msg engine.OutputMessage) {
		mirrorAgentConsoleOutputForMode(msg, cfg.ExecutionMode)

		// 扫描链路溯源：在唯一收口点给每条结果打上父目标引用，
		// 覆盖 emit 路径与 nuclei 直连路径，server 端据此回溯资产来源。
		msg.Source = engine.LineageSourceFor(ctx, msg)

		streamMu.Lock()
		defer streamMu.Unlock()

		if streamErr != nil {
			return
		}

		payload, err := json.Marshal(msg)
		if err != nil {
			streamErr = fmt.Errorf("marshal result payload: %w", err)
			if ctx.Cancel != nil {
				ctx.Cancel()
			}
			return
		}
		coverageReporter.recordOutput(msg.Type, payload)

		if err := sender.Send(&pb.ScanResult{
			TaskId:      task.TaskId,
			PayloadType: msg.Type,
			Payload:     payload,
			Timestamp:   time.Now().UnixMilli(),
		}); err != nil {
			streamErr = fmt.Errorf("send scan result: %w", err)
			if ctx.Cancel != nil {
				ctx.Cancel()
			}
		}
	}

	// 挂载阶段进度回调
	ctx.PhaseHook = func(phase engine.PhaseEvent) {
		streamMu.Lock()
		defer streamMu.Unlock()

		if streamErr != nil {
			return
		}

		payload, err := json.Marshal(phase)
		if err != nil {
			return
		}

		log.Printf("[Phase] Task %s: %s %s %s", task.TaskId, phase.Phase, phase.Status, phase.Message)
		if err := sender.Send(&pb.ScanResult{
			TaskId:      task.TaskId,
			PayloadType: "phase",
			Payload:     payload,
			Timestamp:   time.Now().UnixMilli(),
		}); err != nil {
			streamErr = fmt.Errorf("send phase event: %w", err)
			if ctx.Cancel != nil {
				ctx.Cancel()
			}
			return
		}
		stageTimings.observePhase(phase)
		for _, event := range coverageReporter.observePhase(phase) {
			sendCoverageEventLocked(event)
			timingEvent, err := stageTimings.eventForObservation(event)
			if err != nil {
				streamErr = fmt.Errorf("build stage timing event: %w", err)
				if ctx.Cancel != nil {
					ctx.Cancel()
				}
				return
			}
			sendTimingEventLocked(timingEvent)
		}
	}

	// 细粒度进度回调：阶段 + 活动计数 + 输入总数，server 据此在大批次内持续推进进度条。
	ctx.ProgressHook = func(event engine.ProgressEvent) {
		streamMu.Lock()
		defer streamMu.Unlock()

		if streamErr != nil {
			return
		}

		payload, err := json.Marshal(scanplan.ProgressEvent{
			Phase:     event.Phase,
			Done:      event.Done,
			Total:     event.Total,
			Unit:      event.Unit,
			Rate:      event.Rate,
			EtaMillis: event.EtaMillis,
		})
		if err != nil {
			return
		}

		if err := sender.Send(&pb.ScanResult{
			TaskId:      task.TaskId,
			PayloadType: scanplan.ProgressEventPayloadType,
			Payload:     payload,
			Timestamp:   time.Now().UnixMilli(),
		}); err != nil {
			streamErr = fmt.Errorf("send progress event: %w", err)
			if ctx.Cancel != nil {
				ctx.Cancel()
			}
		}
	}

	// 启动引擎
	log.Printf("Starting Pipeline for Task %s...", task.TaskId)

	runErr := runScanTask(ctx)
	streamMu.Lock()
	if streamErr == nil {
		for _, event := range coverageReporter.finalize(runErr, cancelRequested.Load()) {
			sendCoverageEventLocked(event)
			timingEvent, err := stageTimings.eventForObservation(event)
			if err != nil {
				streamErr = fmt.Errorf("build terminal stage timing event: %w", err)
				if ctx.Cancel != nil {
					ctx.Cancel()
				}
				break
			}
			sendTimingEventLocked(timingEvent)
		}
	}
	streamMu.Unlock()

	if streamErr != nil && (runErr == nil || (!cancelRequested.Load() && errors.Is(runErr, context.Canceled))) {
		runErr = streamErr
	}
	if closeErr := sender.Close(); closeErr != nil && (runErr == nil || (!cancelRequested.Load() && errors.Is(runErr, context.Canceled))) {
		runErr = closeErr
	}

	if runErr != nil {
		// Agent 停机（SIGTERM drain）导致结果流主动放弃：按取消处理，server 可回收重试，不判失败。
		if errors.Is(runErr, errResultStreamStopped) {
			log.Printf("[Drain] Task %s aborted by agent shutdown", task.TaskId)
			w.reportTaskCompletion(task.TaskId, "CANCELLED", "agent shutting down, result stream stopped")
			return
		}
		if cancelRequested.Load() && errors.Is(runErr, context.Canceled) {
			log.Printf("[Cancel] Task %s aborted via control-plane cancellation", task.TaskId)
			w.reportTaskCompletion(task.TaskId, "CANCELLED", "task cancelled by control plane")
			return
		}

		log.Printf("Pipeline execution aborted or failed: %v", runErr)
		w.reportTaskCompletion(task.TaskId, "FAILED", runErr.Error())
		return
	}
	log.Printf("Finished Pipeline for Task %s.", task.TaskId)

	w.reportTaskCompletion(task.TaskId, "DONE", "")
}

func (w *Worker) reportTaskCompletion(taskID, status, errMessage string) {
	req := &pb.TaskCompleteReq{
		AgentId:      w.agentID,
		TaskId:       taskID,
		Status:       status,
		ErrorMessage: errMessage,
	}
	if err := w.sendTaskCompletionWithRetry(req, 5); err != nil {
		log.Printf("[TaskComplete] Failed to persist completion for %s after retries: %v", taskID, err)
		go w.retryTaskCompletionAsync(req)
	}
}

func closeResultStream(stream grpc.ClientStreamingClient[pb.ScanResult, pb.Ack]) error {
	if stream == nil {
		return nil
	}

	ack, err := stream.CloseAndRecv()
	if err != nil {
		return fmt.Errorf("close grpc result stream: %w", err)
	}
	if ack != nil && !ack.Success {
		return fmt.Errorf("result stream rejected by server: %s", ack.Message)
	}
	return nil
}

// resultReplayEnabled 报告是否启用结果流断线重放（磁盘 WAL）。默认开启，
// ARGUS_RESULT_REPLAY=off|false|0 时回退到旧的裸流行为（出错即失败，不重试）。
func resultReplayEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARGUS_RESULT_REPLAY")))
	return v != "off" && v != "false" && v != "0"
}

// resultSpoolDir 返回 WAL 暂存目录，env 可覆盖，默认系统临时目录下的 argus-result-spool。
func resultSpoolDir() string {
	if d := strings.TrimSpace(os.Getenv("ARGUS_RESULT_SPOOL_DIR")); d != "" {
		return d
	}
	return filepath.Join(os.TempDir(), "argus-result-spool")
}

// newResultSender 按配置构造结果发送端。重放开启时用 resilientResultStream（WAL + 断线重连重放），
// 首次建流是惰性的（首个 Send 时才建立），server 短暂不可达不再直接导致任务失败；
// 关闭重放或 WAL 打不开时降级为 plainResultStream（旧行为：开流出错即失败）。
func (w *Worker) newResultSender(open func() (grpc.ClientStreamingClient[pb.ScanResult, pb.Ack], error), taskID string) (resultSender, error) {
	if resultReplayEnabled() {
		if wal, err := OpenWAL(resultSpoolDir(), taskID); err == nil {
			return newResilientResultStream(open, wal, w.stopCh), nil
		} else {
			log.Printf("[ResultWAL] open wal for task %s failed, falling back to plain stream: %v", taskID, err)
		}
	}
	stream, err := open()
	if err != nil {
		return nil, err
	}
	return &plainResultStream{stream: stream}, nil
}

func (w *Worker) sendTaskCompletionWithRetry(req *pb.TaskCompleteReq, attempts int) error {
	if attempts <= 0 {
		attempts = 1
	}

	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		lastErr = w.tryTaskComplete(req)
		if lastErr == nil {
			return nil
		}
		if attempt == attempts {
			break
		}
		select {
		case <-w.stopCh:
			return lastErr
		case <-time.After(taskCompleteBackoff(attempt)):
		}
	}
	return lastErr
}

func (w *Worker) retryTaskCompletionAsync(req *pb.TaskCompleteReq) {
	for attempt := 1; ; attempt++ {
		select {
		case <-w.stopCh:
			return
		default:
		}

		if err := w.tryTaskComplete(req); err == nil {
			log.Printf("[TaskComplete] Eventually persisted completion for %s", req.TaskId)
			return
		}

		select {
		case <-w.stopCh:
			return
		case <-time.After(taskCompleteBackoff(attempt + 5)):
		}
	}
}

func (w *Worker) tryTaskComplete(req *pb.TaskCompleteReq) error {
	if w.client == nil {
		return errors.New("agent client is not initialized")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ack, err := w.client.TaskComplete(ctx, req)
	if err != nil {
		return err
	}
	if ack != nil && !ack.Success {
		return fmt.Errorf("task completion rejected: %s", ack.Message)
	}
	return nil
}

func taskCompleteBackoff(attempt int) time.Duration {
	switch {
	case attempt <= 1:
		return 500 * time.Millisecond
	case attempt == 2:
		return time.Second
	case attempt == 3:
		return 2 * time.Second
	case attempt == 4:
		return 5 * time.Second
	default:
		return 10 * time.Second
	}
}

package grpc

import (
	"context"

	"crypto/subtle"

	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/credentialbundle"
	"github.com/TokEat/argus/server/internal/db"

	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"github.com/TokEat/argus/shared/proto/go/scanplan"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// ============================================================================
// TaskComplete — 任务完成通知
// ============================================================================

func (s *Server) TaskComplete(ctx context.Context, req *pb.TaskCompleteReq) (*pb.Ack, error) {
	status := canonicalTaskCompleteStatus(req.Status)
	if status == "" {
		return &pb.Ack{Success: false, Message: "invalid status"}, nil
	}

	var sub db.SubTask
	if err := db.DB.Where("id = ?", req.TaskId).First(&sub).Error; err != nil {
		return &pb.Ack{Success: false, Message: "subtask not found"}, nil
	}

	// lease 校验：只接受当前持有者的完成回调，拒绝迟到/过期上报。
	if sub.AgentID != "" && req.AgentId != sub.AgentID {
		log.Printf("[TaskComplete] Ignored stale completion for %s from %s (owner=%s)", req.TaskId, req.AgentId, sub.AgentID)
		return &pb.Ack{Success: true, Message: "stale completion ignored"}, nil
	}

	currentStatus := normalizeSubTaskStatus(sub.Status)
	if !containsStatus(activeSubTaskStatuses, sub.Status) {
		log.Printf("[TaskComplete] Ignored duplicate completion for %s (status=%s)", req.TaskId, sub.Status)
		return &pb.Ack{Success: true, Message: "duplicate completion ignored"}, nil
	}

	// A cancellation already accepted by the server wins over a late FAILED/TIMEOUT
	// report from the Agent. This prevents the retry path from resurrecting it.
	if currentStatus == "CANCELPENDING" {
		status = "CANCELLED"
	}
	log.Printf("[TaskComplete] SubTask %s by Agent %s => Status: %s", req.TaskId, req.AgentId, status)

	finishedAt := time.Now()
	failureReason := db.NormalizeAttemptFailureReason(req.ErrorMessage)
	if failureReason == "" {
		switch status {
		case "FAILED":
			failureReason = "Agent reported scan failure"
		case "TIMEOUT":
			failureReason = "Agent reported scan timeout"
		case "CANCELLED":
			failureReason = "scan attempt cancelled"
		}
	}
	updates := map[string]interface{}{
		"status":         status,
		"stream_msg_id":  "",
		"failure_reason": failureReason,
		"finished_at":    finishedAt,
	}
	completion := db.DB.Model(&db.SubTask{}).
		Where("id = ? AND tenant_id = ? AND status = ?", req.TaskId, sub.TenantID, sub.Status)
	if sub.AgentID != "" {
		completion = completion.Where("agent_id = ?", req.AgentId)
	}
	completion = completion.Updates(updates)
	if completion.Error != nil {
		return &pb.Ack{Success: false, Message: "failed to persist completion"}, nil
	}
	if completion.RowsAffected != 1 {
		log.Printf("[TaskComplete] Ignored completion for %s because its lease or status changed", req.TaskId)
		return &pb.Ack{Success: true, Message: "stale completion ignored"}, nil
	}
	sub.Status = status
	sub.FailureReason = failureReason
	sub.FinishedAt = &finishedAt
	if sub.BatchID != "" {
		batchUpdates := map[string]interface{}{"status": status}
		if status == "DONE" {
			batchUpdates["control_state"] = db.BatchControlActive
		}
		if err := db.DB.Model(&db.TaskBatch{}).
			Where("id = ? AND tenant_id = ? AND latest_attempt_id = ?", sub.BatchID, sub.TenantID, sub.ID).
			Updates(batchUpdates).Error; err != nil {
			log.Printf("[TaskComplete] Failed to update batch %s status: %v", sub.BatchID, err)
		}
		if status == "CANCELLED" {
			_ = db.SettleStoppedTaskBatch(db.DB, sub.TenantID, sub.BatchID, sub.ID)
		}
	}

	// 仅在任务处于活跃态时扣减节点并发计数。
	if currentStatus == "RUNNING" || currentStatus == "CANCELPENDING" {
		db.DB.Model(&db.Node{}).Where("agent_id = ?", req.AgentId).Update("running_tasks", decrementRunningTasksExpr())
	}

	// 终态统一 ACK，防止 FAILED/CANCELLED 任务在 MQ 中“复活”。
	if s.ackTaskHook != nil && sub.StreamMsgID != "" {
		_ = s.ackTaskHook(sub.StreamMsgID)
	}

	// 失败批次拆分重试：对多目标失败批次执行二分拆分。
	// 风险验证快照不可走通用拆分/重试：其派生配置（NoPoc=false、
	// RiskValidationTargets、钉住的规则版本）会被任务级资产发现修订覆盖，
	// 导致重试"成功完成"却静默跳过全部 POC。必须经 AppendRetry 保留原配置。
	if (status == "FAILED" || status == "TIMEOUT") && sub.RootTaskID != "" {
		switch {
		case isCredentialValidationConfig(sub.Config):
			// 凭据验证的重发由 sealed-bundle reissue 流程负责，这里不处理。
		case isRiskValidationConfig(sub.Config):
			if isSealedNucleiBudgetExceeded(sub.FailureReason) {
				log.Printf("[Retry] Risk validation attempt %s exhausted its sealed Nuclei budget; skipping automatic retry with the same snapshot", sub.ID)
				break
			}
			terminalStatus := "Failed"
			if status == "TIMEOUT" {
				terminalStatus = "Timeout"
			}
			prepared, appended, appendErr := credentialbundle.AppendRetry(db.DB, &sub, db.AttemptRetryOptions{
				Trigger:              db.AttemptTriggerAutomaticRetry,
				TerminalStatus:       terminalStatus,
				FailureReason:        sub.FailureReason,
				ConsumeRetryBudget:   true,
				UseCurrentTaskConfig: true,
			})
			if appendErr != nil {
				log.Printf("[Retry] Risk validation attempt %s retry preparation failed: %v", sub.ID, appendErr)
			} else if !appended {
				log.Printf("[Retry] Risk validation attempt %s retry blocked by state or budget", sub.ID)
			} else if s.enqueuePreparedRetry(prepared) {
				log.Printf("[Retry] Risk validation attempt %s requeued with preserved stage config (retry %d/%d)", prepared.ID, prepared.RetryCount, prepared.MaxRetry)
			}
		default:
			splitSubs, didSplit, _ := db.SplitFailedSubTask(&sub, false)
			if didSplit && len(splitSubs) > 0 {
				// 拆分成功，将两个子批次推入 urgent 队列优先调度。
				for _, splitSub := range splitSubs {
					s.enqueuePreparedRetry(splitSub)
				}
				log.Printf("[SplitRetry] Task %s split into %d sub-batches and re-enqueued", req.TaskId, len(splitSubs))
			} else if prepared, ok := db.PrepareSubTaskRetry(&sub); ok {
				// 普通重试：单目标批次失败或无法拆分时，走常规重试流程
				log.Printf("[Retry] Task %s failed, regular retry (%d/%d)", req.TaskId, prepared.RetryCount, prepared.MaxRetry)
				s.enqueuePreparedRetry(prepared)
			}
		}
	}

	// Release the source's unique WorkClaims only after its terminal state is
	// durable. Waiters are moved to Dispatching in the same DB transaction and
	// then re-enqueued; a queue failure deliberately leaves them recoverable by
	// the periodic dispatch reconciler.
	readyWaiters, resolveErr := db.ResolveScanWorkClaimsForAttempt(db.DB, sub.ID)
	if resolveErr != nil {
		log.Printf("[WorkClaim] Failed to resolve terminal source %s: %v", sub.ID, resolveErr)
	} else {
		for _, waiter := range readyWaiters {
			s.enqueueWorkClaimReplan(waiter)
		}
		if len(readyWaiters) > 0 {
			log.Printf("[WorkClaim] Replanned %d waiter(s) after source %s became %s", len(readyWaiters), sub.ID, status)
		}
	}

	if status == "DONE" && sub.RootTaskID != "" {
		db.DB.Exec("UPDATE root_tasks SET completed_chunks = completed_chunks + 1 WHERE id = ?", sub.RootTaskID)
	}
	if sub.RootTaskID != "" {
		if s.onTaskTerminalHook != nil {
			if err := s.onTaskTerminalHook(ctx, sub); err != nil {
				log.Printf("[ScanStageOrchestrator] Failed to derive validation stages for %s: %v", sub.RootTaskID, err)
			}
		}
		db.RefreshRootTaskStatus(sub.RootTaskID)
	}

	// ★ 核心：任务完成后，检查队列是否还有任务，主动通知该 Agent 继续认领
	// 这保证了 Agent 完成一个任务后立即知道还有任务可做，杜绝空闲浪费
	if depth := s.getQueueDepth(); depth > 0 {
		s.Hub.NotifyAgent(req.AgentId, depth, "task_completed")
	}

	return &pb.Ack{Success: true}, nil
}

func (s *Server) enqueuePreparedRetry(sub db.SubTask) bool {
	if s.routeViaController(sub) {
		// Controller-push: leave Dispatching; the DispatchController routes it.
		return true
	}
	pbSub, err := db.SubTaskToProto(&sub)
	if err != nil || pbSub == nil {
		log.Printf("[Retry] Failed to encode subtask %s: %v", sub.ID, err)
		return false
	}
	pbSub.Priority = 0
	if s.requeueTaskHook == nil {
		return false
	}
	if err := s.requeueTaskHook(pbSub); err != nil {
		log.Printf("[Retry] Failed to enqueue subtask %s: %v", sub.ID, err)
		return false
	}

	update := db.DB.Model(&db.SubTask{}).
		Where("id = ? AND tenant_id = ? AND status = ?", sub.ID, sub.TenantID, "Dispatching").
		Updates(map[string]interface{}{
			"status":        "Pending",
			"stream_msg_id": retryQueuedMarker,
		})
	if update.Error != nil {
		log.Printf("[Retry] Subtask %s queued but Pending transition failed: %v", sub.ID, update.Error)
		return false
	}
	if update.RowsAffected != 1 {
		return false
	}
	if sub.BatchID != "" {
		if err := db.DB.Model(&db.TaskBatch{}).
			Where("id = ? AND tenant_id = ? AND latest_attempt_id = ?", sub.BatchID, sub.TenantID, sub.ID).
			Update("status", "Pending").Error; err != nil {
			log.Printf("[Retry] Batch %s Pending transition failed: %v", sub.BatchID, err)
			return false
		}
	}
	return true
}

func (s *Server) enqueueWorkClaimReplan(sub db.SubTask) bool {
	if s.routeViaController(sub) {
		// Controller-push: leave Dispatching; the DispatchController routes it.
		return true
	}
	pbSub, err := db.SubTaskToProto(&sub)
	if err != nil || pbSub == nil {
		log.Printf("[WorkClaim] Failed to encode replanned subtask %s: %v", sub.ID, err)
		return false
	}
	if s.requeueTaskHook == nil {
		return false
	}
	if err := s.requeueTaskHook(pbSub); err != nil {
		log.Printf("[WorkClaim] Failed to enqueue replanned subtask %s: %v", sub.ID, err)
		return false
	}

	update := db.DB.Model(&db.SubTask{}).
		Where("id = ? AND tenant_id = ? AND status = ?", sub.ID, sub.TenantID, "Dispatching").
		Updates(map[string]interface{}{
			"status":        "Pending",
			"stream_msg_id": retryQueuedMarker,
		})
	if update.Error != nil {
		log.Printf("[WorkClaim] Replanned subtask %s queued but Pending transition failed: %v", sub.ID, update.Error)
		return false
	}
	if update.RowsAffected != 1 {
		return false
	}
	if sub.BatchID != "" {
		if err := db.DB.Model(&db.TaskBatch{}).
			Where("id = ? AND tenant_id = ? AND latest_attempt_id = ?", sub.BatchID, sub.TenantID, sub.ID).
			Update("status", "Pending").Error; err != nil {
			log.Printf("[WorkClaim] Batch %s Pending transition failed: %v", sub.BatchID, err)
			return false
		}
	}
	return true
}

// ============================================================================
// StreamResult — 流式接收扫描结果
// ============================================================================

func (s *Server) StreamResult(stream pb.AgentService_StreamResultServer) error {
	for {
		res, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&pb.Ack{Success: true, Message: "EOF"})
		}
		if err != nil {
			return err
		}
		if res.PayloadType == scanplan.StageObservationPayloadType {
			event, err := validateStageObservationResult(res)
			if err != nil {
				return status.Error(codes.InvalidArgument, err.Error())
			}
			attempt, err := validateStageObservationOwnership(event)
			if err != nil {
				return status.Error(codes.PermissionDenied, err.Error())
			}
			merged, err := db.MergeStageObservationEvent(db.DB, attempt, event)
			if err != nil {
				return status.Error(codes.Internal, "merge coverage event: "+err.Error())
			}
			if db.WSBroadcastHook != nil {
				db.WSBroadcastHook(attempt.TenantID, map[string]interface{}{
					"type":                  "coverage_event",
					"task_id":               attempt.RootTaskID,
					"attempt_id":            attempt.ID,
					"stage":                 event.Stage,
					"outcome":               event.Outcome,
					"observations_created":  merged.ObservationsCreated,
					"coverages_created":     merged.CoveragesCreated,
					"coverages_updated":     merged.CoveragesUpdated,
					"coverages_invalidated": merged.CoveragesInvalidated,
				})
			}
			continue
		}
		if res.PayloadType == scanplan.TimingEventPayloadType {
			if err := persistTimingEvent(stream.Context(), res); err != nil {
				return err
			}
			continue
		}
		if handled, err := persistCredentialValidationResult(stream.Context(), res); handled {
			if err != nil {
				return status.Error(codes.PermissionDenied, err.Error())
			}
			continue
		}
		if res.PayloadType == scanplan.ProgressEventPayloadType {
			persistScanProgress(res)
			continue
		}
		db.AddResultAsync(res.TaskId, res.PayloadType, string(res.Payload))
	}
}

func validateStageObservationResult(result *pb.ScanResult) (scanplan.StageObservationEvent, error) {
	if result == nil || strings.TrimSpace(result.TaskId) == "" {
		return scanplan.StageObservationEvent{}, errors.New("coverage event requires task_id")
	}
	var event scanplan.StageObservationEvent
	if err := json.Unmarshal(result.Payload, &event); err != nil {
		return scanplan.StageObservationEvent{}, fmt.Errorf("decode coverage event: %w", err)
	}
	if err := event.Validate(); err != nil {
		return scanplan.StageObservationEvent{}, fmt.Errorf("validate coverage event: %w", err)
	}
	if event.AttemptID != strings.TrimSpace(result.TaskId) {
		return scanplan.StageObservationEvent{}, errors.New("coverage event attempt_id does not match stream task_id")
	}
	return event, nil
}

func validateStageObservationOwnership(event scanplan.StageObservationEvent) (db.SubTask, error) {
	var attempt db.SubTask
	if err := db.DB.Where("id = ? AND agent_id = ? AND status IN ?", event.AttemptID, event.AgentID, activeSubTaskStatuses).
		First(&attempt).Error; err != nil {
		return db.SubTask{}, errors.New("coverage event does not belong to an active attempt assigned to this agent")
	}
	var assignedTargets []string
	if err := json.Unmarshal([]byte(attempt.ChunkTargets), &assignedTargets); err != nil {
		return db.SubTask{}, errors.New("assigned attempt targets are invalid")
	}
	allowed := make(map[string]struct{}, len(assignedTargets))
	for _, target := range assignedTargets {
		target = strings.TrimSpace(target)
		if target != "" {
			allowed[target] = struct{}{}
		}
	}
	for _, target := range event.Targets {
		if _, ok := allowed[target]; !ok {
			return db.SubTask{}, fmt.Errorf("coverage target %q is outside the assigned attempt", target)
		}
	}
	return attempt, nil
}

// ============================================================================
// EmergencyDump — 紧急数据下刷
// ============================================================================

func (s *Server) EmergencyDump(ctx context.Context, req *pb.EmergencyReq) (*pb.Ack, error) {
	agentID := strings.TrimSpace(req.AgentId)
	node, err := validateEmergencyAgentSession(ctx, agentID)
	if err != nil {
		return nil, err
	}
	tenantID := strings.TrimSpace(node.TenantID)
	if tenantID == "" {
		tenantID = "default"
	}

	var instance db.CloudInstance
	if err := db.DB.Where(
		"agent_id = ? AND tenant_id = ? AND spot = ? AND status IN ?",
		agentID,
		tenantID,
		true,
		[]string{db.CloudStatusRunning, db.CloudStatusWaitingReady, db.CloudStatusTerminating},
	).First(&instance).Error; err != nil {
		return nil, status.Error(codes.FailedPrecondition, "agent is not attached to a reclaimable Spot instance")
	}
	if strings.EqualFold(node.Status, "Offline") && instance.Status != db.CloudStatusTerminating {
		return nil, status.Error(codes.FailedPrecondition, "offline agent has no in-progress Spot termination")
	}

	log.Printf("[EmergencyDump] Agent %s triggered Spot termination emergency dump!", agentID)

	// Stop new claims before releasing any existing lease. The session token is
	// preserved so a lost RPC response can be retried idempotently.
	db.DB.Model(&db.Node{}).
		Where("agent_id = ? AND tenant_id = ?", agentID, tenantID).
		Update("status", "Draining")
	s.Hub.UpdateFreeSlots(agentID, 0)
	db.DB.Model(&db.CloudInstance{}).
		Where("id = ? AND tenant_id = ? AND status IN ?", instance.ID, tenantID, []string{db.CloudStatusRunning, db.CloudStatusWaitingReady}).
		Updates(map[string]interface{}{
			"status":        db.CloudStatusTerminating,
			"error_message": "Spot instance preempted by cloud provider",
		})

	var orphanTasks []db.SubTask
	if err := db.DB.Where("tenant_id = ? AND agent_id = ? AND status IN ?", tenantID, agentID, []string{"Running", "CancelPending"}).Find(&orphanTasks).Error; err != nil {
		return &pb.Ack{Success: false, Message: "failed to load active Spot leases"}, nil
	}

	released := 0
	requeued := 0
	ackFailures := 0
	for _, sub := range orphanTasks {
		if sub.StreamMsgID != "" {
			if s.ackTaskHook == nil {
				ackFailures++
				log.Printf("[EmergencyDump] Cannot release subtask %s: queue ACK hook is unavailable", sub.ID)
				continue
			}
			if err := s.ackTaskHook(sub.StreamMsgID); err != nil {
				ackFailures++
				log.Printf("[EmergencyDump] Failed to ACK old lease for subtask %s: %v", sub.ID, err)
				continue
			}
		}

		if db.IsStoppingAttemptStatus(sub.Status) {
			finishedAt := time.Now()
			update := db.DB.Model(&db.SubTask{}).
				Where(
					"id = ? AND tenant_id = ? AND status = ? AND agent_id = ? AND stream_msg_id = ?",
					sub.ID, sub.TenantID, sub.Status, sub.AgentID, sub.StreamMsgID,
				).
				Updates(map[string]interface{}{
					"status":         "Cancelled",
					"stream_msg_id":  "",
					"failure_reason": "cancelled during Spot instance termination",
					"finished_at":    finishedAt,
				})
			if update.Error != nil || update.RowsAffected != 1 {
				log.Printf("[EmergencyDump] Failed to settle cancelled attempt %s: %v", sub.ID, update.Error)
				continue
			}
			released++
			_ = db.SettleStoppedTaskBatch(db.DB, sub.TenantID, sub.BatchID, sub.ID)
			_ = db.SyncTaskBatchStatuses(db.DB, sub.TenantID, sub.RootTaskID)
		} else {
			prepared, appended, appendErr := credentialbundle.AppendRetry(db.DB, &sub, db.AttemptRetryOptions{
				Trigger:              db.AttemptTriggerSpotRecovery,
				TerminalStatus:       "Failed",
				FailureReason:        "Agent lease interrupted by Spot instance termination",
				ConsumeRetryBudget:   false,
				UseCurrentTaskConfig: true,
			})
			if appendErr != nil {
				log.Printf("[EmergencyDump] Failed to prepare replacement attempt for %s: %v", sub.ID, appendErr)
				continue
			}
			if !appended {
				if db.SettlePausedTaskBatchAttempt(&sub, "Failed", "Agent lease interrupted while batch was paused") {
					released++
					if sub.RootTaskID != "" {
						db.RefreshRootTaskStatus(sub.RootTaskID)
					}
					continue
				}
				log.Printf("[EmergencyDump] Attempt %s lease already changed; skipping duplicate recovery", sub.ID)
				continue
			}
			released++
			if s.enqueuePreparedRetry(prepared) {
				requeued++
			}
		}

		if sub.RootTaskID != "" {
			db.RefreshRootTaskStatus(sub.RootTaskID)
		}
	}

	if requeued > 0 {
		s.Hub.BroadcastNewTask(int32(requeued), 0)
	}

	var remaining []string
	_ = db.DB.Model(&db.SubTask{}).
		Where("tenant_id = ? AND agent_id = ? AND status IN ?", tenantID, agentID, []string{"Running", "CancelPending"}).
		Pluck("id", &remaining).Error
	remainingJSON, _ := json.Marshal(remaining)
	db.DB.Model(&db.Node{}).
		Where("agent_id = ? AND tenant_id = ?", agentID, tenantID).
		Updates(map[string]interface{}{
			"status":           "Offline",
			"running_tasks":    len(remaining),
			"running_task_ids": string(remainingJSON),
		})

	log.Printf("[EmergencyDump] Agent %s: released=%d requeued=%d ack_failures=%d remaining=%d", agentID, released, requeued, ackFailures, len(remaining))
	if ackFailures > 0 {
		return &pb.Ack{Success: false, Message: fmt.Sprintf("emergency dump incomplete: %d queue acknowledgements failed", ackFailures)}, nil
	}
	return &pb.Ack{Success: true, Message: fmt.Sprintf("emergency dump processed: %d leases released, %d tasks requeued", released, requeued)}, nil
}

func validateEmergencyAgentSession(ctx context.Context, agentID string) (db.Node, error) {
	if agentID == "" {
		return db.Node{}, status.Error(codes.InvalidArgument, "agent_id is required")
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return db.Node{}, status.Error(codes.Unauthenticated, "missing agent session metadata")
	}
	tokens := md.Get("x-agent-token")
	if len(tokens) == 0 || strings.TrimSpace(tokens[0]) == "" {
		return db.Node{}, status.Error(codes.Unauthenticated, "missing agent session token")
	}

	var node db.Node
	if err := db.DB.Select("agent_id", "tenant_id", "status", "token", "token_expires_at", "token_revoked_at").Where("agent_id = ?", agentID).First(&node).Error; err != nil {
		return db.Node{}, status.Error(codes.Unauthenticated, "invalid agent session")
	}
	token := strings.TrimSpace(tokens[0])
	if node.TokenRevokedAt != nil || (node.TokenExpiresAt != nil && time.Now().After(*node.TokenExpiresAt)) || strings.TrimSpace(node.Token) == "" || subtle.ConstantTimeCompare([]byte(token), []byte(node.Token)) != 1 {
		return db.Node{}, status.Error(codes.Unauthenticated, "invalid agent session")
	}
	switch strings.ToUpper(strings.TrimSpace(node.Status)) {
	case "ALIVE", "DRAINING", "OFFLINE":
	default:
		return db.Node{}, status.Error(codes.FailedPrecondition, "agent session is not in a reclaimable state")
	}
	return node, nil
}

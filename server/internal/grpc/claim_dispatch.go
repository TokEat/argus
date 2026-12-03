package grpc

import (
	"context"

	"encoding/json"
	"errors"
	"fmt"

	"log"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"

	pb "github.com/TokEat/argus/shared/proto/go/scan"

	"google.golang.org/grpc/codes"

	"google.golang.org/grpc/status"

	"gorm.io/gorm/clause"
)

// ============================================================================
// ClaimTask — Agent 主动认领任务（原子操作）
//
// 流程：
//   1. Agent 收到 TaskNotify → 调用 ClaimTask
//   2. Server 通过 RabbitMQ basic.get 原子消费一条消息
//   3. 标签路由检查：不匹配则 Nack 退回重试
//   4. 更新 DB 状态，返回任务给 Agent
// ============================================================================

func (s *Server) ClaimTask(ctx context.Context, req *pb.ClaimTaskReq) (*pb.Task, error) {
	var claimCandidate db.Node
	if err := db.DB.Select("status", "version", "rule_version", "tags").Where("agent_id = ?", req.AgentId).First(&claimCandidate).Error; err == nil && claimCandidate.Status != "" && !strings.EqualFold(claimCandidate.Status, "Alive") {
		log.Printf("[ClaimTask] Agent %s is %s; skipping task claim", req.AgentId, claimCandidate.Status)
		return &pb.Task{}, nil
	}

	hook := s.claimTaskHook
	if hook == nil {
		return &pb.Task{}, nil
	}

	// Agent capabilities are read only from the Server-attested registration
	// record. ClaimTask request tags are untrusted routing hints and cannot grant
	// TLS or credential-validation authority.
	nodeTagsJSON := claimCandidate.Tags

	const maxRetries = 3
	for attempt := 0; attempt < maxRetries; attempt++ {
		task, msgID, err := hook(req.AgentId)
		if err != nil || task == nil || task.TaskId == "" {
			return &pb.Task{}, err
		}

		// DB 状态机校验：只允许 Pending / Recovered 任务进入执行态。
		var sub db.SubTask
		if err := db.DB.Where("id = ?", task.TaskId).First(&sub).Error; err != nil {
			// 队列里有脏消息（DB 不存在），直接 ACK 丢弃避免死循环。
			if s.ackTaskHook != nil && msgID != "" {
				_ = s.ackTaskHook(msgID)
			}
			log.Printf("[ClaimTask] Dropped orphan queue message for task %s: %v", task.TaskId, err)
			continue
		}

		// Backoff gate: a retry whose exponential backoff has not yet elapsed is
		// returned to the queue (Nack requeue) and not executed. The controller
		// already filters by next_eligible_at before routing; this is a second
		// layer for tasks already sitting in a queue (legacy agent-claim path).
		if sub.NextEligibleAt != nil && sub.NextEligibleAt.After(time.Now()) {
			if s.returnTaskHook != nil && msgID != "" {
				if err := s.returnTaskHook(task, msgID); err != nil {
					log.Printf("[ClaimTask] Failed to return backed-off task %s: %v", task.TaskId, err)
				}
			}
			log.Printf("[ClaimTask] Task %s backing off until %s", task.TaskId, sub.NextEligibleAt.Format(time.RFC3339))
			return &pb.Task{}, nil
		}

		if sub.RootTaskID != "" {
			var rootStatus string
			_ = db.DB.Model(&db.RootTask{}).Select("status").Where("id = ? AND tenant_id = ?", sub.RootTaskID, sub.TenantID).Scan(&rootStatus).Error
			if normalizeSubTaskStatus(rootStatus) == "PAUSED" {
				if s.ackTaskHook != nil && msgID != "" {
					_ = s.ackTaskHook(msgID)
				}
				_ = db.DB.Model(&db.SubTask{}).
					Where("id = ? AND status IN ?", sub.ID, claimableSubTaskStatuses).
					Updates(map[string]interface{}{
						"status":        "Paused",
						"agent_id":      "",
						"stream_msg_id": "",
					}).Error
				_ = db.SyncTaskBatchStatuses(db.DB, sub.TenantID, sub.RootTaskID)
				log.Printf("[ClaimTask] Dropped paused task message %s under root %s", task.TaskId, sub.RootTaskID)
				continue
			}
		}

		switch normalizeSubTaskStatus(sub.Status) {
		case "PENDING", "RECOVERED", "DISPATCHING":
			// Claimable states continue through selector, quota and CAS checks below.
		case "PAUSED":
			// 任务暂停后队列中可能残留旧消息：消费掉，等待 resume 重新投递。
			if s.ackTaskHook != nil && msgID != "" {
				_ = s.ackTaskHook(msgID)
			}
			_ = db.DB.Model(&db.SubTask{}).Where("id = ?", sub.ID).
				Updates(map[string]interface{}{
					"agent_id":      "",
					"stream_msg_id": "",
				}).Error
			log.Printf("[ClaimTask] Dropped paused task message %s", task.TaskId)
			continue
		case "CANCELPENDING":
			// 用户已取消但消息仍在队列里：消费掉并落库为 Cancelled。
			if s.ackTaskHook != nil && msgID != "" {
				_ = s.ackTaskHook(msgID)
			}
			_ = db.DB.Model(&db.SubTask{}).Where("id = ?", sub.ID).
				Updates(map[string]interface{}{
					"status":         "Cancelled",
					"stream_msg_id":  "",
					"failure_reason": "cancelled before Agent assignment",
					"finished_at":    time.Now(),
				}).Error
			if sub.RootTaskID != "" {
				_ = db.SyncTaskBatchStatuses(db.DB, sub.TenantID, sub.RootTaskID)
				db.RefreshRootTaskStatus(sub.RootTaskID)
			}
			log.Printf("[ClaimTask] Dropped cancelled task %s before assignment", task.TaskId)
			continue
		case "DONE", "FAILED", "CANCELLED", "TIMEOUT":
			// 终态任务残留消息，直接消费掉。
			if s.ackTaskHook != nil && msgID != "" {
				_ = s.ackTaskHook(msgID)
			}
			_ = db.DB.Model(&db.SubTask{}).Where("id = ?", sub.ID).
				Updates(map[string]interface{}{
					"stream_msg_id": "",
				}).Error
			log.Printf("[ClaimTask] Dropped terminal task message %s (status=%s)", task.TaskId, sub.Status)
			continue
		case "RUNNING":
			// A Running task already has an active assignment, so this queue message is a duplicate.
			if s.ackTaskHook == nil {
				return &pb.Task{}, fmt.Errorf("ack duplicate running task %s: queue ACK hook is unavailable", task.TaskId)
			}
			if err := s.ackTaskHook(msgID); err != nil {
				log.Printf("[ClaimTask] Failed to ACK duplicate running task %s: %v", task.TaskId, err)
				return &pb.Task{}, fmt.Errorf("ack duplicate running task %s: %w", task.TaskId, err)
			}
			log.Printf("[ClaimTask] Dropped duplicate running task %s", task.TaskId)
			continue
		default:
			// Unknown states may become claimable in a future state machine revision.
			// Return them conservatively instead of permanently acknowledging the message.
			if s.returnTaskHook == nil {
				return &pb.Task{}, fmt.Errorf("cannot return task %s with unknown status %s: queue return hook is unavailable", task.TaskId, sub.Status)
			}
			if err := s.returnTaskHook(task, msgID); err != nil {
				log.Printf("[ClaimTask] Failed to return task %s with unknown status %s: %v", task.TaskId, sub.Status, err)
				return &pb.Task{}, fmt.Errorf("return task %s with unknown status %s: %w", task.TaskId, sub.Status, err)
			}
			log.Printf("[ClaimTask] Returned task %s with unknown status %s", task.TaskId, sub.Status)
			return &pb.Task{}, nil
		}

		if taskRequestsUnconfirmedPOC(task) {
			if s.ackTaskHook == nil {
				return &pb.Task{}, fmt.Errorf("reject unconfirmed POC task %s: queue ACK hook is unavailable", task.TaskId)
			}
			if err := s.ackTaskHook(msgID); err != nil {
				return &pb.Task{}, fmt.Errorf("reject unconfirmed POC task %s: %w", task.TaskId, err)
			}
			finishedAt := time.Now()
			if err := db.DB.Model(&db.SubTask{}).
				Where("id = ? AND tenant_id = ? AND status IN ?", sub.ID, sub.TenantID, claimableSubTaskStatuses).
				Updates(map[string]interface{}{
					"status": "Failed", "failure_reason": "POC execution requires a confirmed risk-validation batch",
					"finished_at": finishedAt, "agent_id": "", "stream_msg_id": "",
				}).Error; err != nil {
				return &pb.Task{}, fmt.Errorf("record unconfirmed POC rejection for task %s: %w", task.TaskId, err)
			}
			if sub.RootTaskID != "" {
				_ = db.SyncTaskBatchStatuses(db.DB, sub.TenantID, sub.RootTaskID)
				db.RefreshRootTaskStatus(sub.RootTaskID)
			}
			log.Printf("[ClaimTask] Rejected unconfirmed POC execution in ordinary task %s", task.TaskId)
			continue
		}

		if taskRequestsLegacyProviderDiscovery(task) {
			if err := s.rejectLegacyProviderTask(task, msgID, sub); err != nil {
				return &pb.Task{}, err
			}
			continue
		}

		if isRiskValidationTask(task) && (!agentSupportsRiskValidation(claimCandidate.Version) || !agentHasCapabilities(nodeTagsJSON, "risk_validation") || strings.TrimSpace(claimCandidate.RuleVersion) != strings.TrimSpace(sub.RuleVersion)) {
			if s.returnTaskHook == nil {
				return &pb.Task{}, fmt.Errorf("return risk validation task %s for incompatible Agent: queue return hook is unavailable", task.TaskId)
			}
			if err := s.returnTaskHook(task, msgID); err != nil {
				return &pb.Task{}, fmt.Errorf("return risk validation task %s for incompatible Agent: %w", task.TaskId, err)
			}
			log.Printf("[ClaimTask] Returned risk validation task %s: Agent %s version=%q rules=%q requires version>=v2.4.0 rules=%q",
				task.TaskId, req.AgentId, claimCandidate.Version, claimCandidate.RuleVersion, sub.RuleVersion)
			return &pb.Task{}, nil
		}
		if taskRequestsSYN(task) && !agentHasCapabilities(nodeTagsJSON, "scan_syn") {
			if s.returnTaskHook == nil {
				return &pb.Task{}, fmt.Errorf("return SYN task %s for incompatible Agent: queue return hook is unavailable", task.TaskId)
			}
			if err := s.returnTaskHook(task, msgID); err != nil {
				return &pb.Task{}, fmt.Errorf("return SYN task %s for incompatible Agent: %w", task.TaskId, err)
			}
			log.Printf("[ClaimTask] Returned SYN task %s: Agent %s lacks scan_syn=v1", task.TaskId, req.AgentId)
			return &pb.Task{}, nil
		}
		if isCredentialValidationTask(task) {
			credentialErr := error(nil)
			if !agentTransportTLS(ctx) || !agentSupportsCredentialValidation(nodeTagsJSON) {
				credentialErr = status.Error(codes.FailedPrecondition, "credential validation requires a Server-attested TLS Agent session")
			} else if _, sessionErr := validateEmergencyAgentSession(ctx, req.AgentId); sessionErr != nil {
				credentialErr = sessionErr
			}
			if credentialErr != nil {
				if s.returnTaskHook == nil {
					return &pb.Task{}, fmt.Errorf("return credential validation task %s for incompatible Agent: queue return hook is unavailable", task.TaskId)
				}
				if err := s.returnTaskHook(task, msgID); err != nil {
					return &pb.Task{}, fmt.Errorf("return credential validation task %s for incompatible Agent: %w", task.TaskId, err)
				}
				log.Printf("[ClaimTask] Returned credential validation task %s: Agent %s lacks Server-attested TLS credential capability on the current RPC", task.TaskId, req.AgentId)
				return &pb.Task{}, credentialErr
			}
		}
		if !validationAffinityAllows(sub.Config, req.AgentId, nodeTagsJSON, time.Now()) {
			if s.returnTaskHook == nil {
				return &pb.Task{}, fmt.Errorf("return validation task %s for preferred Agent: queue return hook is unavailable", task.TaskId)
			}
			if err := s.returnTaskHook(task, msgID); err != nil {
				return &pb.Task{}, fmt.Errorf("return validation task %s for preferred Agent: %w", task.TaskId, err)
			}
			return &pb.Task{}, nil
		}

		// 标签路由检查
		if !s.matchAgentSelector(task.TaskId, nodeTagsJSON) {
			log.Printf("[ClaimTask] Task %s selector mismatch for Agent %s, returning to queue (attempt %d)",
				task.TaskId, req.AgentId, attempt+1)
			if s.returnTaskHook != nil {
				_ = s.returnTaskHook(task, msgID)
			}
			continue
		}

		// Historical reuse is planned only after the destination Agent is known,
		// because private network zones are derived from that Agent's registered
		// tags. A full reuse completes the Attempt before assignment; partial
		// target reuse sends only the remaining targets to the Agent.
		reuse := db.ScanReuseAtClaimResult{}
		if s.ackTaskHook != nil && msgID != "" {
			plannedReuse, reuseErr := db.ApplyReusableCoverageAtClaim(db.DB, sub.ID, sub.TenantID, req.AgentId)
			if reuseErr != nil {
				if s.returnTaskHook == nil {
					return &pb.Task{}, fmt.Errorf("return task %s after reuse planning failure: queue return hook is unavailable: %w", task.TaskId, reuseErr)
				}
				if err := s.returnTaskHook(task, msgID); err != nil {
					return &pb.Task{}, fmt.Errorf("return task %s after reuse planning failure: %w", task.TaskId, err)
				}
				log.Printf("[ClaimTask] Reuse planning deferred task %s: %v", task.TaskId, reuseErr)
				continue
			}
			reuse = plannedReuse
			if reuse.FullyReused {
				if sub.RootTaskID != "" {
					_ = db.SyncTaskBatchStatuses(db.DB, sub.TenantID, sub.RootTaskID)
					db.RefreshRootTaskStatus(sub.RootTaskID)
				}
				if err := s.ackTaskHook(msgID); err != nil {
					return &pb.Task{}, fmt.Errorf("ack fully reused task %s: %w", task.TaskId, err)
				}
				log.Printf("[ClaimTask] Completed task %s from project coverage (targets=%d stages=%d)", task.TaskId, reuse.ReusedTargets, reuse.ReusedStages)
				continue
			}
		}

		// The Scanner executes one target as a whole pipeline. A fingerprint
		// WorkKey therefore acts as the execution mutex for that target: if an
		// identical pipeline is already active, park this Attempt and ACK its
		// queue message without consuming Agent capacity. Terminal resolution
		// will enqueue it for a fresh coverage decision.
		workClaimPlan := db.ScanWorkClaimPlan{}
		if s.ackTaskHook != nil && msgID != "" {
			claimTargets := task.Targets
			if reuse.ReusedTargets > 0 {
				claimTargets = reuse.RemainingTargets
			}
			plannedClaims, claimErr := db.PlanScanWorkClaimsAtClaim(db.DB, sub.ID, sub.TenantID, req.AgentId, claimTargets)
			if claimErr != nil {
				if s.returnTaskHook == nil {
					return &pb.Task{}, fmt.Errorf("return task %s after work claim planning failure: queue return hook is unavailable: %w", task.TaskId, claimErr)
				}
				if err := s.returnTaskHook(task, msgID); err != nil {
					return &pb.Task{}, fmt.Errorf("return task %s after work claim planning failure: %w", task.TaskId, err)
				}
				log.Printf("[ClaimTask] Work claim planning deferred task %s: %v", task.TaskId, claimErr)
				continue
			}
			workClaimPlan = plannedClaims
			attached, claimCount, attachErr := db.AttachAttemptToActiveWorkClaims(db.DB, workClaimPlan)
			if attachErr != nil {
				if s.returnTaskHook == nil {
					return &pb.Task{}, fmt.Errorf("return task %s after work claim attachment failure: queue return hook is unavailable: %w", task.TaskId, attachErr)
				}
				if err := s.returnTaskHook(task, msgID); err != nil {
					return &pb.Task{}, fmt.Errorf("return task %s after work claim attachment failure: %w", task.TaskId, err)
				}
				log.Printf("[ClaimTask] Work claim attachment deferred task %s: %v", task.TaskId, attachErr)
				continue
			}
			if attached {
				if err := s.ackTaskHook(msgID); err != nil {
					return &pb.Task{}, fmt.Errorf("ack work claim waiter %s: %w", task.TaskId, err)
				}
				if sub.RootTaskID != "" {
					_ = db.SyncTaskBatchStatuses(db.DB, sub.TenantID, sub.RootTaskID)
					db.RefreshRootTaskStatus(sub.RootTaskID)
				}
				log.Printf("[ClaimTask] Attached task %s to %d active project work claim(s)", task.TaskId, claimCount)
				continue
			}
		}

		if err := db.CheckTenantSubTaskClaimQuota(db.DB, sub.TenantID); err != nil {
			var quotaErr *db.TenantQuotaError
			if errors.As(err, &quotaErr) {
				if s.returnTaskHook != nil {
					_ = s.returnTaskHook(task, msgID)
				}
				log.Printf("[ClaimTask] Tenant quota blocked task %s for Agent %s: %s", task.TaskId, req.AgentId, quotaErr.Message)
				return &pb.Task{}, nil
			}
			if s.returnTaskHook != nil {
				_ = s.returnTaskHook(task, msgID)
			}
			log.Printf("[ClaimTask] Tenant quota check failed for task %s: %v", task.TaskId, err)
			continue
		}

		// Lock the Agent row through the final lease CAS. EmergencyDump updates the
		// same row to Draining, so either this claim becomes visible to the dump or
		// the fetched MQ message is returned without creating a new lease.
		tx := db.DB.Begin()
		if tx.Error != nil {
			if s.returnTaskHook != nil {
				_ = s.returnTaskHook(task, msgID)
			}
			return &pb.Task{}, tx.Error
		}
		var claimNode db.Node
		claimNodeErr := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Select("agent_id", "tenant_id", "status", "version", "rule_version", "tags").
			Where("agent_id = ? AND tenant_id = ? AND UPPER(status) = ?", req.AgentId, sub.TenantID, "ALIVE").
			First(&claimNode).Error
		if claimNodeErr != nil {
			tx.Rollback()
			if s.returnTaskHook == nil {
				return &pb.Task{}, fmt.Errorf("return task %s after agent drain: queue return hook is unavailable", task.TaskId)
			}
			if err := s.returnTaskHook(task, msgID); err != nil {
				return &pb.Task{}, fmt.Errorf("return task %s after agent drain: %w", task.TaskId, err)
			}
			log.Printf("[ClaimTask] Agent %s stopped accepting work before lease commit; returned task %s", req.AgentId, task.TaskId)
			return &pb.Task{}, nil
		}
		if err := db.ValidateReusableCoverageLinksAtLease(tx, sub.ID, sub.TenantID, req.AgentId, reuse.Links); err != nil {
			tx.Rollback()
			if s.returnTaskHook == nil {
				return &pb.Task{}, fmt.Errorf("return task %s after reusable coverage changed: queue return hook is unavailable: %w", task.TaskId, err)
			}
			if returnErr := s.returnTaskHook(task, msgID); returnErr != nil {
				return &pb.Task{}, fmt.Errorf("return task %s after reusable coverage changed: %w", task.TaskId, returnErr)
			}
			log.Printf("[ClaimTask] Replanned task %s after reusable coverage changed: %v", task.TaskId, err)
			continue
		}
		var resumeLinks []db.TaskCoverageLink
		var resumeConfig []byte
		useResumePlan := reuse.ResumePlan != nil && len(reuse.ResumePlan.ReusedStages) > 0 &&
			agentSupportsCheckpointResume(claimNode.Version) && strings.TrimSpace(claimNode.RuleVersion) == strings.TrimSpace(sub.RuleVersion)
		if useResumePlan {
			resumeLinks, err = db.ValidateResumePlanAtLease(tx, sub.ID, sub.TenantID, req.AgentId, reuse.ResumePlan, reuse.ResumePlanHash)
			if err == nil {
				resumeConfig, err = configWithResumePlan(sub.Config, reuse.ResumePlan, reuse.ResumePlanHash)
			}
			if err != nil {
				tx.Rollback()
				if s.returnTaskHook == nil {
					return &pb.Task{}, fmt.Errorf("return task %s after resume plan changed: queue return hook is unavailable: %w", task.TaskId, err)
				}
				if returnErr := s.returnTaskHook(task, msgID); returnErr != nil {
					return &pb.Task{}, fmt.Errorf("return task %s after resume plan changed: %w", task.TaskId, returnErr)
				}
				log.Printf("[ClaimTask] Replanned task %s after resume evidence changed: %v", task.TaskId, err)
				continue
			}
		}
		claimConfig, deferred, err := s.resolveClaimSubdomainConfig(tx, task, sub, resumeConfig, msgID, claimNode.Tags)
		if err != nil {
			return &pb.Task{}, err
		}
		if deferred {
			continue
		}
		acquiredClaims, err := db.AcquireScanWorkClaimsAtLease(tx, workClaimPlan)
		if err != nil {
			tx.Rollback()
			if s.returnTaskHook == nil {
				return &pb.Task{}, fmt.Errorf("return task %s after work claim acquisition failure: queue return hook is unavailable: %w", task.TaskId, err)
			}
			if returnErr := s.returnTaskHook(task, msgID); returnErr != nil {
				return &pb.Task{}, fmt.Errorf("return task %s after work claim acquisition failure: %w", task.TaskId, returnErr)
			}
			log.Printf("[ClaimTask] Replanned task %s after work claim acquisition changed: %v", task.TaskId, err)
			continue
		}
		if acquiredClaims.Conflict {
			tx.Rollback()
			attached, claimCount, attachErr := db.AttachAttemptToActiveWorkClaims(db.DB, workClaimPlan)
			if attachErr != nil {
				if s.returnTaskHook == nil {
					return &pb.Task{}, fmt.Errorf("return raced work claim task %s: queue return hook is unavailable: %w", task.TaskId, attachErr)
				}
				if returnErr := s.returnTaskHook(task, msgID); returnErr != nil {
					return &pb.Task{}, fmt.Errorf("return raced work claim task %s: %w", task.TaskId, returnErr)
				}
				continue
			}
			if attached {
				if err := s.ackTaskHook(msgID); err != nil {
					return &pb.Task{}, fmt.Errorf("ack raced work claim waiter %s: %w", task.TaskId, err)
				}
				log.Printf("[ClaimTask] Attached raced task %s to %d active project work claim(s)", task.TaskId, claimCount)
				continue
			}
			if s.returnTaskHook == nil {
				return &pb.Task{}, fmt.Errorf("return task %s after work claim race: queue return hook is unavailable", task.TaskId)
			}
			if err := s.returnTaskHook(task, msgID); err != nil {
				return &pb.Task{}, fmt.Errorf("return task %s after work claim race: %w", task.TaskId, err)
			}
			continue
		}

		// 认领成功：CAS 更新 DB 状态，避免并发状态漂移（例如被取消/超时回收）
		attemptUpdates := map[string]interface{}{
			"status":        "Running",
			"agent_id":      req.AgentId,
			"stream_msg_id": msgID,
			"started_at":    time.Now(),
		}
		if reuse.ReusedTargets > 0 {
			remainingJSON, err := json.Marshal(reuse.RemainingTargets)
			if err != nil {
				tx.Rollback()
				if s.returnTaskHook != nil {
					_ = s.returnTaskHook(task, msgID)
				}
				return &pb.Task{}, fmt.Errorf("encode remaining targets for task %s: %w", task.TaskId, err)
			}
			attemptUpdates["chunk_targets"] = string(remainingJSON)
		}
		updateRes := tx.Model(&db.SubTask{}).
			Where("id = ? AND tenant_id = ? AND status IN ?", task.TaskId, sub.TenantID, claimableSubTaskStatuses).
			Updates(attemptUpdates)
		if updateRes.Error != nil {
			tx.Rollback()
			if s.returnTaskHook != nil {
				_ = s.returnTaskHook(task, msgID)
			}
			log.Printf("[ClaimTask] Failed to set running state for %s: %v", task.TaskId, updateRes.Error)
			continue
		}
		if updateRes.RowsAffected == 0 {
			tx.Rollback()
			// 任务状态已变化（例如 CancelPending/Timeout），退回队列给下一轮处理。
			if s.returnTaskHook != nil {
				_ = s.returnTaskHook(task, msgID)
			}
			log.Printf("[ClaimTask] Task %s state changed before claim commit, returned to queue", task.TaskId)
			continue
		}
		for index := range reuse.Links {
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&reuse.Links[index]).Error; err != nil {
				tx.Rollback()
				if s.returnTaskHook != nil {
					_ = s.returnTaskHook(task, msgID)
				}
				return &pb.Task{}, fmt.Errorf("record reusable coverage for task %s: %w", task.TaskId, err)
			}
		}
		for index := range resumeLinks {
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&resumeLinks[index]).Error; err != nil {
				tx.Rollback()
				if s.returnTaskHook != nil {
					_ = s.returnTaskHook(task, msgID)
				}
				return &pb.Task{}, fmt.Errorf("record resume coverage for task %s: %w", task.TaskId, err)
			}
		}
		for index := range acquiredClaims.Links {
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&acquiredClaims.Links[index]).Error; err != nil {
				tx.Rollback()
				if s.returnTaskHook != nil {
					_ = s.returnTaskHook(task, msgID)
				}
				return &pb.Task{}, fmt.Errorf("record executed work claim for task %s: %w", task.TaskId, err)
			}
		}
		if sub.BatchID != "" {
			batchUpdate := tx.Model(&db.TaskBatch{}).
				Where("id = ? AND tenant_id = ? AND latest_attempt_id = ?", sub.BatchID, sub.TenantID, sub.ID).
				Update("status", "Running")
			if batchUpdate.Error != nil {
				tx.Rollback()
				if s.returnTaskHook != nil {
					_ = s.returnTaskHook(task, msgID)
				}
				return &pb.Task{}, fmt.Errorf("update batch %s for task claim: %w", sub.BatchID, batchUpdate.Error)
			}
		}
		if err := tx.Exec("UPDATE nodes SET running_tasks = running_tasks + 1 WHERE agent_id = ? AND tenant_id = ?", req.AgentId, sub.TenantID).Error; err != nil {
			tx.Rollback()
			if s.returnTaskHook != nil {
				_ = s.returnTaskHook(task, msgID)
			}
			return &pb.Task{}, fmt.Errorf("update agent running count for task %s: %w", task.TaskId, err)
		}
		if err := tx.Commit().Error; err != nil {
			if s.returnTaskHook != nil {
				_ = s.returnTaskHook(task, msgID)
			}
			return &pb.Task{}, fmt.Errorf("commit task claim %s: %w", task.TaskId, err)
		}
		if reuse.ReusedTargets > 0 {
			task.Targets = append([]string(nil), reuse.RemainingTargets...)
			log.Printf("[ClaimTask] Reused project coverage for task %s (targets=%d stages=%d remaining=%d)", task.TaskId, reuse.ReusedTargets, reuse.ReusedStages, len(task.Targets))
		}
		task.Config = claimConfig
		if len(resumeConfig) > 0 {
			log.Printf("[ClaimTask] Applied checkpoint resume for task %s (reused_stages=%d execute_stages=%d)", task.TaskId, len(reuse.ResumePlan.ReusedStages), len(reuse.ResumePlan.ExecutionStages))
		}

		// 更新 RootTask 状态
		if db.DB.First(&sub, "id = ?", task.TaskId).Error == nil {
			db.DB.Model(&db.RootTask{}).Where("id = ? AND status = ?", sub.RootTaskID, "Queued").
				Update("status", "Running")
		}

		targetCount := len(task.Targets)
		log.Printf("[ClaimTask] Agent %s claimed task %s (target_count=%d)", req.AgentId, task.TaskId, targetCount)

		// 广播认领动作给前端 UI（通过 Hook 交给 main.go 处理，避免循环依赖）
		if s.onTaskClaimedHook != nil {
			s.onTaskClaimedHook(req.AgentId, task.TaskId)
		}

		// 更新 NotifyHub 中的空闲容量
		s.Hub.UpdateFreeSlots(req.AgentId, req.FreeSlots-1)

		return task, nil
	}

	return &pb.Task{}, nil // 重试耗尽
}

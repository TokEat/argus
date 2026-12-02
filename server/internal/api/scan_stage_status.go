package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/shared/proto/go/scanpolicy"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (o *ScanStageOrchestrator) dispatchQueuedValidations(ctx context.Context, queued []db.SubTask) error {
	if len(queued) == 0 {
		return nil
	}
	q := routerRuntime().TaskQueue
	if q == nil {
		return errTaskCreateQueueUnavailable
	}
	pushedByPriority := make(map[int]int)
	for i := range queued {
		if effectiveDispatchStrategy(&queued[i]) == scanpolicy.DispatchStrategyControllerPush {
			notifyDispatchController()
			continue
		}
		protoTask, err := db.SubTaskToProto(&queued[i])
		if err != nil {
			return err
		}
		if err := q.PushTask(ctx, protoTask); err != nil {
			return err
		}
		batchID := queued[i].BatchID
		attemptID := queued[i].ID
		marker := queuedMarkerForQueue(q)
		if err := db.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&db.SubTask{}).Where("id = ? AND tenant_id = ? AND status = ?", attemptID, queued[i].TenantID, subTaskStatusDispatching).Updates(map[string]interface{}{"status": "Pending", "stream_msg_id": marker}).Error; err != nil {
				return err
			}
			return tx.Model(&db.TaskBatch{}).Where("id = ? AND tenant_id = ? AND latest_attempt_id = ?", batchID, queued[i].TenantID, attemptID).Update("status", "Pending").Error
		}); err != nil {
			return err
		}
		pushedByPriority[queued[i].Priority]++
	}
	if totalDispatchedTasks(pushedByPriority) > 0 {
		broadcastDispatchedTasks(pushedByPriority)
	}
	return nil
}

func updateAutomaticStageStatus(ctx context.Context, batch db.TaskBatch, completed db.SubTask) error {
	return db.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var root db.RootTask
		if err := tx.Where("id = ? AND tenant_id = ?", batch.RootTaskID, batch.TenantID).First(&root).Error; err != nil {
			return err
		}
		var latest db.SubTask
		if err := tx.Where("id = ? AND tenant_id = ?", batch.LatestAttemptID, batch.TenantID).First(&latest).Error; err != nil {
			return err
		}
		statusValue := db.ScanStageIntentDerived
		if db.IsTerminalAttemptStatus(latest.Status) {
			if db.CanonicalAttemptState(latest.Status) == db.AttemptStateCompleted {
				statusValue = db.ScanStageIntentComplete
			} else {
				statusValue = db.ScanStageIntentFailed
			}
		}

		column := "risk_status"
		if batch.Kind == automaticCredentialStage {
			column = "credential_status"
		}
		if batch.Kind == automaticRiskStage {
			aggregated, ready, err := aggregateAutomaticRiskStatus(tx, batch.TenantID, batch.RootTaskID)
			if err != nil {
				return err
			}
			if !ready {
				if aggregated == db.ScanStageIntentDerived {
					return recordTaskAudit(tx, root, "automatic_"+batch.Kind+"_terminal", completed.Status, latest.Status, "system", map[string]interface{}{"stage": batch.Kind, "batch_id": batch.ID, "attempt_id": latest.ID, "stage_status": aggregated, "aggregated": false})
				}
			} else {
				statusValue = aggregated
			}
		}
		if err := tx.Model(&db.ScanPolicyIntent{}).Where("tenant_id = ? AND root_task_id = ?", batch.TenantID, batch.RootTaskID).Update(column, statusValue).Error; err != nil {
			return err
		}
		// 阶段级派生行同步最新状态（行在首次派生时已创建）。
		if err := tx.Model(&db.ScanStageDerivation{}).
			Where("tenant_id = ? AND root_task_id = ? AND stage = ?", batch.TenantID, batch.RootTaskID, batch.Kind).
			Updates(map[string]interface{}{"status": statusValue, "batch_id": batch.ID, "attempt_id": latest.ID, "updated_at": time.Now().UTC()}).Error; err != nil {
			return err
		}
		return recordTaskAudit(tx, root, "automatic_"+batch.Kind+"_terminal", completed.Status, latest.Status, "system", map[string]interface{}{"stage": batch.Kind, "batch_id": batch.ID, "attempt_id": latest.ID, "stage_status": statusValue})
	})
}

func riskSiblingBatchID(assetBatchID string) string {
	return assetBatchID + "-risk"
}

func aggregateAutomaticRiskStatus(tx *gorm.DB, tenantID, rootTaskID string) (string, bool, error) {
	var assetBatches []db.TaskBatch
	if err := tx.Where("tenant_id = ? AND root_task_id = ? AND kind = ? AND archived_at IS NULL", tenantID, rootTaskID, "asset_scan").
		Order("id ASC").Find(&assetBatches).Error; err != nil {
		return "", false, err
	}
	if len(assetBatches) == 0 {
		return "", false, nil
	}
	failed := false
	for _, assetBatch := range assetBatches {
		var sibling db.TaskBatch
		err := tx.Where("id = ? AND tenant_id = ? AND kind = ? AND archived_at IS NULL", riskSiblingBatchID(assetBatch.ID), tenantID, automaticRiskStage).
			First(&sibling).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return db.ScanStageIntentDerived, false, nil
		}
		if err != nil {
			return "", false, err
		}
		var latest db.SubTask
		if err := tx.Where("id = ? AND tenant_id = ?", sibling.LatestAttemptID, tenantID).First(&latest).Error; err != nil {
			return "", false, err
		}
		if !db.IsTerminalAttemptStatus(latest.Status) {
			return db.ScanStageIntentDerived, false, nil
		}
		if db.CanonicalAttemptState(latest.Status) != db.AttemptStateCompleted {
			failed = true
		}
	}
	if failed {
		return db.ScanStageIntentFailed, true, nil
	}
	return db.ScanStageIntentComplete, true, nil
}

func taskBatchLatestAttemptTerminal(tx *gorm.DB, batch db.TaskBatch) (bool, error) {
	if strings.TrimSpace(batch.LatestAttemptID) == "" {
		return false, nil
	}
	var latest db.SubTask
	if err := tx.Where("id = ? AND tenant_id = ?", batch.LatestAttemptID, batch.TenantID).First(&latest).Error; err != nil {
		return false, err
	}
	return db.IsTerminalAttemptStatus(latest.Status), nil
}

func assetDiscoveryBatchesTerminal(tx *gorm.DB, tenantID, rootTaskID string) (bool, error) {
	var count, terminal int64
	if err := tx.Model(&db.TaskBatch{}).Where("tenant_id = ? AND root_task_id = ? AND kind = ? AND archived_at IS NULL", tenantID, rootTaskID, "asset_scan").Count(&count).Error; err != nil {
		return false, err
	}
	if count == 0 {
		return false, nil
	}
	err := tx.Table("task_batches AS b").Joins("JOIN sub_tasks s ON s.id = b.latest_attempt_id AND s.tenant_id = b.tenant_id").
		Where("b.tenant_id = ? AND b.root_task_id = ? AND b.kind = ? AND b.archived_at IS NULL AND UPPER(s.status) IN ?", tenantID, rootTaskID, "asset_scan", []string{"DONE", "FINISHED", "COMPLETED", "SUCCESS", "SUCCEEDED", "FAILED", "TIMEOUT", "CANCELLED", "CANCELED", "STOPPED"}).Count(&terminal).Error
	return terminal == count, err
}

// DeriveRoot 是补漏清扫器：为"已终态但没有风险兄弟批次"的资产批次补派生
// （服务重启、手动重置、历史遗留等场景）；实时衔接由 HandleAttemptTerminal
// 的流水线化路径完成。凭据验证保持全局单批语义。
func (o *ScanStageOrchestrator) DeriveRoot(ctx context.Context, tenantID, rootTaskID string) error {
	var queued []db.SubTask
	err := db.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var intent db.ScanPolicyIntent
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("tenant_id = ? AND root_task_id = ?", tenantID, rootTaskID).First(&intent).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				return nil
			}
			return err
		}
		var root db.RootTask
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND tenant_id = ?", rootTaskID, tenantID).First(&root).Error; err != nil {
			return err
		}
		if intent.RiskStatus == db.ScanStageIntentPending || intent.RiskStatus == db.ScanStageIntentDerived {
			siblings, err := o.sweepRiskSiblingsForTerminalAssetBatches(ctx, tx, &intent, root)
			if err != nil {
				return err
			}
			queued = append(queued, siblings...)
		}
		if intent.CredentialStatus == db.ScanStageIntentPending {
			ready, err := assetDiscoveryBatchesTerminal(tx, tenantID, rootTaskID)
			if err != nil {
				return err
			}
			if ready {
				attempt, err := o.deriveCredentialValidation(ctx, tx, &intent, root)
				if err != nil {
					return err
				}
				if attempt != nil {
					queued = append(queued, *attempt)
				}
			}
		}
		return tx.Save(&intent).Error
	})
	if err != nil {
		return err
	}
	if err := o.dispatchQueuedValidations(ctx, queued); err != nil {
		return err
	}
	db.RefreshRootTaskStatus(rootTaskID)
	return nil
}

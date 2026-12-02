package db

import (
	"encoding/json"

	"strings"
	"sync/atomic"
	"testing"

	"gorm.io/gorm"
)

func TestPrepareSubTaskRetryAppendsImmutableAttemptWithCurrentSnapshots(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	root := RootTask{
		ID: "root-retry-history", TenantID: "tenant-a", ProjectID: "project-a",
		Status: "Running", TotalChunks: 1, CurrentConfigVersion: 2,
	}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	if err := store.Create(&TaskConfigRevision{
		TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Version: 2,
		Config: `{"NoPoc":true,"WebTimeout":15}`, Priority: 2, TimeoutSec: 120,
		AgentSelector: `{"region":"east"}`, AgentSelectorRules: `{"not_match":{"draining":["true"]}}`,
	}).Error; err != nil {
		t.Fatalf("seed config revision: %v", err)
	}
	if err := store.Create(&SystemConfig{Key: "rule_version", Value: "rules-v2"}).Error; err != nil {
		t.Fatalf("seed rule version: %v", err)
	}
	original := SubTask{
		ID: "batch-history-attempt-1", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID,
		BatchID: "batch-history", AttemptNo: 1, Trigger: AttemptTriggerInitial,
		Status: "FAILED", AgentID: "agent-old", ChunkTargets: `["https://one.test"]`,
		Config: `{"NoPoc":true,"WebTimeout":5}`, ConfigVersion: 1, RuleVersion: "rules-v1",
		Priority: 1, TimeoutSec: 30, RetryCount: 0, MaxRetry: 3,
	}
	if err := store.Create(&original).Error; err != nil {
		t.Fatalf("seed original attempt: %v", err)
	}
	if err := store.Create(&TaskBatch{
		ID: original.BatchID, TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID,
		Sequence: 0, Kind: "asset_scan", TargetType: "url", Targets: original.ChunkTargets, TargetCount: 1,
		Status: original.Status, ConfigVersion: 1, RuleVersion: "rules-v1", Priority: 1, TimeoutSec: 30,
		CurrentAttemptNo: 1, AttemptCount: 1, LatestAttemptID: original.ID,
	}).Error; err != nil {
		t.Fatalf("seed batch: %v", err)
	}

	expected := original
	prepared, ok := PrepareSubTaskRetry(&expected)
	if !ok {
		t.Fatal("expected retry attempt to be appended")
	}
	if prepared.ID != "batch-history-attempt-2" || prepared.ParentAttemptID != original.ID || prepared.AttemptNo != 2 || prepared.Trigger != AttemptTriggerAutomaticRetry {
		t.Fatalf("retry identity mismatch: %+v", prepared)
	}
	if prepared.ConfigVersion != 2 || prepared.RuleVersion != "rules-v2" || prepared.Priority != 2 || prepared.TimeoutSec != 120 {
		t.Fatalf("retry snapshots are stale: %+v", prepared)
	}
	if !strings.Contains(prepared.AgentSelector, `"region":"east"`) || !strings.Contains(prepared.AgentSelector, `"target_type":"url"`) || !strings.Contains(prepared.AgentSelectorRules, `"draining"`) {
		t.Fatalf("retry selector snapshot mismatch: selector=%s rules=%s", prepared.AgentSelector, prepared.AgentSelectorRules)
	}

	var persistedOriginal SubTask
	if err := store.First(&persistedOriginal, "id = ?", original.ID).Error; err != nil {
		t.Fatalf("reload original attempt: %v", err)
	}
	if persistedOriginal.Status != "FAILED" || persistedOriginal.AgentID != "agent-old" || persistedOriginal.ConfigVersion != 1 || persistedOriginal.RuleVersion != "rules-v1" || persistedOriginal.FinishedAt == nil {
		t.Fatalf("original execution evidence was overwritten: %+v", persistedOriginal)
	}

	duplicateExpected := original
	if _, duplicate := PrepareSubTaskRetry(&duplicateExpected); duplicate {
		t.Fatal("same terminal attempt created a duplicate retry")
	}
	var attemptCount int64
	if err := store.Model(&SubTask{}).Where("batch_id = ?", original.BatchID).Count(&attemptCount).Error; err != nil {
		t.Fatalf("count attempts: %v", err)
	}
	if attemptCount != 2 {
		t.Fatalf("attempt count = %d, want 2", attemptCount)
	}
	var batch TaskBatch
	if err := store.First(&batch, "id = ?", original.BatchID).Error; err != nil {
		t.Fatalf("reload batch: %v", err)
	}
	if batch.LatestAttemptID != prepared.ID || batch.CurrentAttemptNo != 2 || batch.AttemptCount != 2 {
		t.Fatalf("batch attempt pointer mismatch: %+v", batch)
	}
}

func TestPrepareSubTaskRetryPreservesRiskValidationConfig(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	root := RootTask{
		ID: "root-retry-risk", TenantID: "tenant-a", ProjectID: "project-a",
		Status: "Running", TotalChunks: 1, CurrentConfigVersion: 2,
	}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	// The root's *current* revision is an asset-scan profile with NoPoc=true; a
	// risk_validation retry must NOT inherit it (that silently disables POC
	// execution while still reporting DONE).
	if err := store.Create(&TaskConfigRevision{
		TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Version: 2,
		Config: `{"NoPoc":true,"WebTimeout":15}`, Priority: 2, TimeoutSec: 120,
	}).Error; err != nil {
		t.Fatalf("seed config revision: %v", err)
	}
	if err := store.Create(&SystemConfig{Key: "rule_version", Value: "rules-v2"}).Error; err != nil {
		t.Fatalf("seed rule version: %v", err)
	}
	sealedConfig := `{"ExecutionMode":"risk_validation","NoPoc":false,"ValidationBudgetID":"b1","ValidationTargetConcurrency":6,"ValidationRateLimit":30,"ValidationRequestBudget":40,"ValidationEstimatedRequests":40,"RequiredRuleVersion":"rules-v1"}`
	original := SubTask{
		ID: "batch-risk-attempt-1", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID,
		BatchID: "batch-risk", AttemptNo: 1, Trigger: AttemptTriggerInitial,
		Status: "FAILED", ChunkTargets: `["https://one.test"]`,
		Config: sealedConfig, ConfigVersion: 1, RuleVersion: "rules-v1",
		RetryCount: 0, MaxRetry: 3,
	}
	if err := store.Create(&original).Error; err != nil {
		t.Fatalf("seed original attempt: %v", err)
	}
	if err := store.Create(&TaskBatch{
		ID: original.BatchID, TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID,
		Sequence: 0, Kind: "risk_validation", TargetType: "risk_validation", Targets: original.ChunkTargets, TargetCount: 1,
		Status: original.Status, ConfigVersion: 1, RuleVersion: "rules-v1",
		CurrentAttemptNo: 1, AttemptCount: 1, LatestAttemptID: original.ID,
	}).Error; err != nil {
		t.Fatalf("seed batch: %v", err)
	}

	expected := original
	prepared, ok := PrepareSubTaskRetry(&expected)
	if !ok {
		t.Fatal("expected retry attempt to be appended")
	}
	var config map[string]interface{}
	if err := json.Unmarshal([]byte(prepared.Config), &config); err != nil {
		t.Fatalf("decode prepared config: %v", err)
	}
	if config["ExecutionMode"] != "risk_validation" {
		t.Fatalf("risk execution mode lost on retry: %s", prepared.Config)
	}
	if nopoc, _ := config["NoPoc"].(bool); nopoc {
		t.Fatalf("risk retry inherited asset-scan NoPoc=true: %s", prepared.Config)
	}
	if config["ValidationBudgetID"] != "b1" || config["ValidationTargetConcurrency"] != float64(6) || config["ValidationRequestBudget"] != float64(40) {
		t.Fatalf("sealed validation budget lost on retry: %s", prepared.Config)
	}
}

func TestSettlePausedTaskBatchAttemptPreservesPauseIntent(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	root := RootTask{ID: "root-paused-settle", TenantID: "tenant-a", Status: "Running"}
	if err := store.Create(&root).Error; err != nil {
		t.Fatal(err)
	}
	attempt := SubTask{
		ID: "batch-paused-settle-attempt-1", BatchID: "batch-paused-settle", AttemptNo: 1,
		TenantID: root.TenantID, RootTaskID: root.ID, Status: "Running", AgentID: "agent-old",
		ChunkTargets: `["https://one.test"]`, MaxRetry: 3,
	}
	batch := TaskBatch{
		ID: attempt.BatchID, TenantID: root.TenantID, RootTaskID: root.ID, Sequence: 0,
		Status: "Running", ControlState: string(BatchControlPaused), LatestAttemptID: attempt.ID,
		CurrentAttemptNo: 1, AttemptCount: 1,
	}
	if err := store.Create(&batch).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Create(&attempt).Error; err != nil {
		t.Fatal(err)
	}

	if !SettlePausedTaskBatchAttempt(&attempt, "Failed", "Agent went offline") {
		t.Fatal("paused attempt was not settled")
	}
	if err := store.First(&attempt, "id = ?", attempt.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.First(&batch, "id = ?", batch.ID).Error; err != nil {
		t.Fatal(err)
	}
	if attempt.Status != "Failed" || attempt.FinishedAt == nil || attempt.FailureReason != "Agent went offline" {
		t.Fatalf("settled evidence mismatch: %+v", attempt)
	}
	if batch.Status != "Failed" || CanonicalBatchControlState(batch.ControlState) != BatchControlPaused || batch.AttemptCount != 1 {
		t.Fatalf("pause intent or attempt history changed: %+v", batch)
	}
}

func TestRefreshRootTaskStatusIgnoresForeignTenantSubTasks(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	root := RootTask{ID: "root-tenant-scope", TenantID: "tenant-a", Status: "Running", TotalChunks: 1}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	for _, sub := range []SubTask{
		{ID: "sub-owned", TenantID: "tenant-a", RootTaskID: root.ID, Status: "DONE", ChunkTargets: `["https://owned.test"]`},
		{ID: "sub-foreign", TenantID: "tenant-b", RootTaskID: root.ID, Status: "FAILED", ChunkTargets: `["https://foreign.test"]`},
	} {
		if err := store.Create(&sub).Error; err != nil {
			t.Fatalf("seed subtask %s: %v", sub.ID, err)
		}
	}

	RefreshRootTaskStatus(root.ID)
	var got RootTask
	if err := store.First(&got, "id = ?", root.ID).Error; err != nil {
		t.Fatalf("reload root: %v", err)
	}
	if got.Status != "FINISHED" || got.CompletedChunks != 1 || got.CompletedTargets != 1 {
		t.Fatalf("tenant-scoped root aggregate = %+v", got)
	}
}

func TestRefreshRootTaskStatusUsesLatestAttemptPerBatch(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	root := RootTask{ID: "root-latest-attempt", TenantID: "tenant-a", Status: "Running", TotalChunks: 1, TotalTargets: 1}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	attempts := []SubTask{
		{ID: "batch-latest-attempt-1", BatchID: "batch-latest", AttemptNo: 1, TenantID: root.TenantID, RootTaskID: root.ID, Status: "Failed", ChunkTargets: `["https://one.test"]`},
		{ID: "batch-latest-attempt-2", BatchID: "batch-latest", AttemptNo: 2, TenantID: root.TenantID, RootTaskID: root.ID, Status: "Done", ChunkTargets: `["https://one.test"]`},
	}
	if err := store.Create(&attempts).Error; err != nil {
		t.Fatalf("seed attempts: %v", err)
	}
	if err := store.Create(&TaskBatch{ID: "batch-latest", TenantID: root.TenantID, RootTaskID: root.ID, Sequence: 0, Targets: `["https://one.test"]`, TargetCount: 1, Status: "Done", LatestAttemptID: attempts[1].ID, CurrentAttemptNo: 2, AttemptCount: 2}).Error; err != nil {
		t.Fatalf("seed batch: %v", err)
	}

	RefreshRootTaskStatus(root.ID)
	var got RootTask
	if err := store.First(&got, "id = ?", root.ID).Error; err != nil {
		t.Fatalf("reload root: %v", err)
	}
	if got.Status != "FINISHED" || got.TotalChunks != 1 || got.CompletedChunks != 1 || got.CompletedTargets != 1 {
		t.Fatalf("historical failure polluted latest batch aggregate: %+v", got)
	}
}

func TestRefreshRootTaskStatusRetriesAfterCASConflict(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	root := RootTask{ID: "root-cas-retry", TenantID: "tenant-a", Status: "Running", TotalChunks: 1}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	if err := store.Create(&SubTask{
		ID: "sub-cas-retry", TenantID: root.TenantID, RootTaskID: root.ID,
		Status: "DONE", ChunkTargets: `["https://done.test"]`,
	}).Error; err != nil {
		t.Fatalf("seed subtask: %v", err)
	}

	var injected atomic.Bool
	callbackName := "argus:test-root-status-cas-conflict"
	if err := store.Callback().Update().Before("gorm:update").Register(callbackName, func(tx *gorm.DB) {
		if tx.Statement.Table != "root_tasks" || !injected.CompareAndSwap(false, true) {
			return
		}
		_ = tx.Session(&gorm.Session{NewDB: true, SkipHooks: true}).
			Model(&RootTask{}).
			Where("id = ?", root.ID).
			UpdateColumn("status", "PartialDone").Error
	}); err != nil {
		t.Fatalf("register CAS conflict callback: %v", err)
	}
	t.Cleanup(func() { _ = store.Callback().Update().Remove(callbackName) })

	RefreshRootTaskStatus(root.ID)
	var got RootTask
	if err := store.First(&got, "id = ?", root.ID).Error; err != nil {
		t.Fatalf("reload root: %v", err)
	}
	if !injected.Load() {
		t.Fatal("test did not inject a CAS conflict")
	}
	if got.Status != "FINISHED" || got.CompletedChunks != 1 || got.CompletedTargets != 1 {
		t.Fatalf("root did not converge after CAS conflict: %+v", got)
	}
}

func TestSplitFailedSubTaskPreservesRiskValidationStageConfig(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	const riskConfig = `{"NoPoc":false,"ExecutionMode":"risk_validation","RequiredRuleVersion":"v-test","RiskValidationTargets":{"example.com:443":["poc-a"]}}`
	const assetConfig = `{"NoPoc":true,"ExecutionMode":""}`
	root := RootTask{ID: "risk-split-root", TenantID: "tenant-a", ProjectID: "project-a", Status: "Running", CurrentConfigVersion: 1}
	batch := TaskBatch{
		ID: "risk-batch", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID,
		Sequence: 1, Kind: "risk_validation", TargetCount: 2,
		Targets:          `["https://example.com","https://example.org"]`,
		LatestAttemptID:  "risk-batch-attempt-1",
		CurrentAttemptNo: 1, AttemptCount: 1, ControlState: string(BatchControlActive),
	}
	attempt := SubTask{
		ID: "risk-batch-attempt-1", TenantID: root.TenantID, ProjectID: root.ProjectID,
		RootTaskID: root.ID, BatchID: batch.ID, AttemptNo: 1, Status: "Failed",
		ChunkTargets: `["https://example.com","https://example.org"]`,
		Config:       riskConfig, MaxRetry: 3, RetryCount: 0, RuleVersion: "v-test",
	}
	revision := TaskConfigRevision{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Version: 1, Config: assetConfig}
	for _, row := range []interface{}{&root, &batch, &attempt, &revision} {
		if err := store.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	input := attempt
	subs, didSplit, retryAllowed := SplitFailedSubTask(&input, false)
	if !didSplit || !retryAllowed {
		t.Fatalf("expected split to run: didSplit=%v retryAllowed=%v", didSplit, retryAllowed)
	}
	if len(subs) != 2 {
		t.Fatalf("expected 2 split sub-batches, got %d", len(subs))
	}
	var persisted []SubTask
	if err := store.Where("batch_id IN ?", []string{"risk-batch", "risk-batch-split-"}).
		Or("root_task_id = ? AND id LIKE ?", root.ID, "%split-%").Find(&persisted).Error; err != nil {
		t.Fatal(err)
	}
	if len(persisted) == 0 {
		t.Fatal("split attempts were not persisted")
	}
	for _, sub := range append(subs, persisted...) {
		if !immutableDerivedExecutionConfig(sub.Config) {
			t.Fatalf("split attempt %s lost the risk_validation stage config: %s", sub.ID, sub.Config)
		}
		if sub.RuleVersion != "v-test" {
			t.Fatalf("split attempt %s rule version drifted: %s (want v-test)", sub.ID, sub.RuleVersion)
		}
	}
}

func TestPrepareSubTaskRetryPreservesRiskValidationStageConfig(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	const riskConfig = `{"NoPoc":false,"ExecutionMode":"risk_validation","RequiredRuleVersion":"v-test","RiskValidationTargets":{"example.com:443":["poc-a"]}}`
	const assetConfig = `{"NoPoc":true,"ExecutionMode":""}`
	root := RootTask{ID: "risk-retry-root", TenantID: "tenant-a", ProjectID: "project-a", Status: "Running", CurrentConfigVersion: 1}
	batch := TaskBatch{
		ID: "risk-retry-batch", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID,
		Sequence: 1, Kind: "risk_validation", TargetCount: 1,
		Targets: `["https://example.com"]`, LatestAttemptID: "risk-retry-attempt-1",
		CurrentAttemptNo: 1, AttemptCount: 1, ControlState: string(BatchControlActive),
	}
	attempt := SubTask{
		ID: "risk-retry-attempt-1", TenantID: root.TenantID, ProjectID: root.ProjectID,
		RootTaskID: root.ID, BatchID: batch.ID, AttemptNo: 1, Status: "Failed",
		ChunkTargets: `["https://example.com"]`,
		Config:       riskConfig, MaxRetry: 3, RetryCount: 0, RuleVersion: "v-test",
	}
	revision := TaskConfigRevision{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Version: 1, Config: assetConfig}
	for _, row := range []interface{}{&root, &batch, &attempt, &revision} {
		if err := store.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	input := attempt
	prepared, ok := PrepareSubTaskRetry(&input)
	if !ok {
		t.Fatal("expected regular retry to be prepared")
	}
	if !immutableDerivedExecutionConfig(prepared.Config) {
		t.Fatalf("retry attempt %s lost the risk_validation stage config: %s", prepared.ID, prepared.Config)
	}
	if prepared.RuleVersion != "v-test" {
		t.Fatalf("retry attempt %s rule version drifted: %s (want v-test)", prepared.ID, prepared.RuleVersion)
	}
}

func TestAssetDiscoveryRetryStillRefreshesConfigRevision(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	root := RootTask{ID: "asset-retry-root", TenantID: "tenant-a", ProjectID: "project-a", Status: "Running", CurrentConfigVersion: 2}
	batch := TaskBatch{
		ID: "asset-retry-batch", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID,
		Sequence: 1, Kind: "asset_scan", TargetCount: 1,
		Targets: `["example.com"]`, LatestAttemptID: "asset-retry-attempt-1",
		CurrentAttemptNo: 1, AttemptCount: 1, ControlState: string(BatchControlActive),
	}
	attempt := SubTask{
		ID: "asset-retry-attempt-1", TenantID: root.TenantID, ProjectID: root.ProjectID,
		RootTaskID: root.ID, BatchID: batch.ID, AttemptNo: 1, Status: "Failed",
		ChunkTargets: `["example.com"]`, Config: `{"NoPoc":true}`, MaxRetry: 3, RetryCount: 0, RuleVersion: "v-old",
	}
	revision := TaskConfigRevision{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Version: 2, Config: `{"NoPoc":true,"Ports":"80"}`}
	for _, row := range []interface{}{&root, &batch, &attempt, &revision} {
		if err := store.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	input := attempt
	prepared, ok := PrepareSubTaskRetry(&input)
	if !ok {
		t.Fatal("expected regular retry to be prepared")
	}
	if prepared.Config != `{"NoPoc":true,"Ports":"80"}` {
		t.Fatalf("asset discovery retry should adopt current config revision, got: %s", prepared.Config)
	}
}

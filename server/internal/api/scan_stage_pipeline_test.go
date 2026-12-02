package api

import (
	"context"
	"encoding/json"

	"testing"

	"github.com/TokEat/argus/server/internal/credentialvault"
	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/server/internal/scheduler"
	"github.com/TokEat/argus/shared/proto/go/scanpolicy"
	"gorm.io/gorm"
)

func TestCredentialRetryReissuesOneTimeBundle(t *testing.T) {
	store := setupAITestDB(t)
	root := db.RootTask{ID: "retry-root", TenantID: "default", ProjectID: "retry-project", TimeoutSec: 3600}
	batch := db.TaskBatch{ID: "retry-batch", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Kind: automaticCredentialStage}
	previous := db.SubTask{ID: "retry-attempt-1", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, BatchID: batch.ID}
	next := db.SubTask{ID: "retry-attempt-2", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, BatchID: batch.ID}
	vault, err := credentialvault.NewFromEnvironment(true)
	if err != nil {
		t.Fatal(err)
	}
	usernameDictionary := db.CredentialDictionary{ID: "retry-users", TenantID: root.TenantID, ProjectID: root.ProjectID, Kind: "username", Name: "retry users", CreatedBy: "1"}
	passwordDictionary := db.CredentialDictionary{ID: "retry-passwords", TenantID: root.TenantID, ProjectID: root.ProjectID, Kind: "password", Name: "retry passwords", CreatedBy: "1"}
	usernameRevision, err := sealDictionaryRevision(vault, root.TenantID, root.ProjectID, usernameDictionary.ID, 1, []string{"admin"}, "1")
	if err != nil {
		t.Fatal(err)
	}
	passwordRevision, err := sealDictionaryRevision(vault, root.TenantID, root.ProjectID, passwordDictionary.ID, 1, []string{"incremental"}, "1")
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := scanpolicy.PresetPolicy(scanpolicy.PresetQuick)
	policy.Capabilities.CredentialValidation = true
	policy.Authorization.ValidationConfirmed = true
	policy.Credentials.UsernameBooks = []scanpolicy.DictionaryRef{{ID: usernameDictionary.ID, Revision: 1, SHA256: usernameRevision.SHA256, Count: 1}}
	policy.Credentials.PasswordBooks = []scanpolicy.DictionaryRef{{ID: passwordDictionary.ID, Revision: 1, SHA256: passwordRevision.SHA256, Count: 1}}
	policyJSON, _ := json.Marshal(policy)
	intent := db.ScanPolicyIntent{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, PolicyJSON: string(policyJSON)}
	previous.Config = `{"ExecutionMode":"credential_validation","CredentialBundleRef":"retired-ref","CredentialBundleSHA256":"retired-hash","CredentialBundleCount":1}`
	next.Config = previous.Config
	for _, row := range []interface{}{&db.Project{ID: root.ProjectID, TenantID: root.TenantID, OwnerUserID: "1"}, &root, &batch, &previous, &next, &usernameDictionary, &passwordDictionary, &usernameRevision, &passwordRevision, &intent} {
		if err := store.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	if err := store.Transaction(func(tx *gorm.DB) error {
		return reissueCredentialBundle(tx, root, batch, previous, &next)
	}); err != nil {
		t.Fatalf("reissue bundle: %v", err)
	}
	var config struct {
		CredentialBundleRef    string
		CredentialBundleSHA256 string
		CredentialBundleCount  int
	}
	if err := json.Unmarshal([]byte(next.Config), &config); err != nil {
		t.Fatal(err)
	}
	if config.CredentialBundleRef == "" || config.CredentialBundleRef == "retired-ref" {
		t.Fatalf("bundle ref was not rotated: %+v", config)
	}
	if config.CredentialBundleSHA256 == "" || config.CredentialBundleCount != 1 {
		t.Fatalf("bundle integrity contract was not rebound: %+v", config)
	}
	var copied db.CredentialBundle
	if err := store.First(&copied, "ref = ?", config.CredentialBundleRef).Error; err != nil {
		t.Fatal(err)
	}
	if copied.AttemptID != next.ID || copied.PairCount != 1 {
		t.Fatalf("bundle was not rebound to retry attempt: %+v", copied)
	}
}

func TestAutomaticStageTerminalStatusFollowsLatestAttempt(t *testing.T) {
	store := setupAITestDB(t)
	root := db.RootTask{ID: "status-root", TenantID: "default", ProjectID: "status-project", Status: "Running"}
	batch := db.TaskBatch{ID: "status-risk", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Kind: automaticRiskStage, LatestAttemptID: "status-risk-attempt"}
	attempt := db.SubTask{ID: batch.LatestAttemptID, TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, BatchID: batch.ID, Status: "Done"}
	intent := db.ScanPolicyIntent{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, RiskStatus: db.ScanStageIntentDerived, CredentialStatus: db.ScanStageIntentSkipped}
	derivation := db.ScanStageDerivation{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Stage: automaticRiskStage, Status: db.ScanStageIntentDerived, BatchID: batch.ID, AttemptID: attempt.ID}
	for _, row := range []interface{}{&db.Project{ID: root.ProjectID, TenantID: root.TenantID, OwnerUserID: "1"}, &root, &batch, &attempt, &intent, &derivation} {
		if err := store.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := updateAutomaticStageStatus(context.Background(), batch, attempt); err != nil {
		t.Fatal(err)
	}
	if err := store.First(&intent, "root_task_id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.First(&derivation, "root_task_id = ? AND stage = ?", root.ID, automaticRiskStage).Error; err != nil {
		t.Fatal(err)
	}
	if intent.RiskStatus != db.ScanStageIntentComplete || derivation.Status != db.ScanStageIntentComplete {
		t.Fatalf("terminal status not projected: intent=%s derivation=%s", intent.RiskStatus, derivation.Status)
	}
}

func TestAutomaticStageTimeoutSecScalesWithTargets(t *testing.T) {
	cases := []struct {
		name        string
		base        int
		targetCount int
		want        int
	}{
		{"small batch keeps base", 3600, 355, 3600},
		{"threshold boundary keeps base", 3600, 500, 3600},
		{"large batch scales linearly", 3600, 3559, 3600 * 8},
		{"zero base falls back to one hour", 0, 100, 3600},
		{"scaling is capped at 24h", 3600, 100000, 24 * 3600},
	}
	for _, tc := range cases {
		if got := automaticStageTimeoutSec(tc.base, tc.targetCount); got != tc.want {
			t.Fatalf("%s: automaticStageTimeoutSec(%d,%d)=%d want %d", tc.name, tc.base, tc.targetCount, got, tc.want)
		}
	}
}

// 流水线化派发回归：每个资产批次各自派生风险兄弟批次（含零指纹空批次），
// intent 仅在全部兄弟批次终态后聚合翻转。
func TestDeriveRootPipelinesRiskSiblingPerAssetBatchAndAggregates(t *testing.T) {
	store := setupAITestDB(t)
	queue := scheduler.NewTaskQueue("")
	oldQueue := routerRuntime().TaskQueue
	routerRuntime().TaskQueue = queue
	t.Cleanup(func() { queue.Close(); routerRuntime().TaskQueue = oldQueue })

	const ruleVersion = "v-pipeline"
	root := db.RootTask{ID: "pipeline-root", TenantID: "default", ProjectID: "pipeline-project", UserID: "1", Status: "Running", Config: `{}`, RuleVersion: ruleVersion, CurrentConfigVersion: 1, TimeoutSec: 3600}
	batch1 := db.TaskBatch{ID: "pipeline-asset-1", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Kind: "asset_scan", Status: "Done", LatestAttemptID: "pipeline-asset-1-attempt"}
	attempt1 := db.SubTask{ID: batch1.LatestAttemptID, TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, BatchID: batch1.ID, Status: "Done", Config: `{}`, RuleVersion: ruleVersion}
	batch2 := db.TaskBatch{ID: "pipeline-asset-2", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Sequence: 1, Kind: "asset_scan", Status: "Done", LatestAttemptID: "pipeline-asset-2-attempt"}
	attempt2 := db.SubTask{ID: batch2.LatestAttemptID, TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, BatchID: batch2.ID, Status: "Done", Config: `{}`, RuleVersion: ruleVersion}
	revision := db.NewTaskConfigRevision(root, 1, `{}`, `{}`, "1", "initial")
	policy, _ := scanpolicy.PresetPolicy(scanpolicy.PresetStandard)
	policy.Authorization.ValidationConfirmed = true
	policyJSON, _ := json.Marshal(policy)
	intent := db.ScanPolicyIntent{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, SchemaVersion: scanpolicy.SchemaVersion, PolicyJSON: string(policyJSON), PolicyHash: "policy-hash", PlanHash: "plan-hash", RiskStatus: db.ScanStageIntentPending, CredentialStatus: db.ScanStageIntentSkipped, AuthorizationActorID: "1"}
	hit := db.FingerprintHit{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, TaskID: attempt1.ID, Target: "https://a.example", ProductName: "nginx"}
	for _, row := range []interface{}{&db.SystemConfig{Key: "rule_version", Value: ruleVersion}, &db.Project{ID: root.ProjectID, TenantID: root.TenantID, OwnerUserID: "1", Status: "active"}, &root, &batch1, &attempt1, &batch2, &attempt2, &revision, &intent, &hit} {
		if err := store.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	if err := NewScanStageOrchestrator().DeriveRoot(context.Background(), root.TenantID, root.ID); err != nil {
		t.Fatal(err)
	}
	var riskBatches []db.TaskBatch
	if err := store.Where("root_task_id = ? AND kind = ?", root.ID, automaticRiskStage).Order("id ASC").Find(&riskBatches).Error; err != nil {
		t.Fatal(err)
	}
	if len(riskBatches) != 2 {
		t.Fatalf("expected one risk sibling per asset batch, got %d", len(riskBatches))
	}
	var configs []struct {
		BatchID               string              `json:"-"`
		TargetFingerprints    map[string][]string `json:"TargetFingerprints"`
		RiskValidationTargets map[string][]string `json:"RiskValidationTargets"`
	}
	var attempts []db.SubTask
	if err := store.Where("root_task_id = ? AND trigger = ?", root.ID, "automatic_risk_validation").Order("batch_id ASC").Find(&attempts).Error; err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 2 {
		t.Fatalf("expected 2 risk attempts, got %d", len(attempts))
	}
	for _, at := range attempts {
		var c struct {
			TargetFingerprints    map[string][]string `json:"TargetFingerprints"`
			RiskValidationTargets map[string][]string `json:"RiskValidationTargets"`
		}
		if err := json.Unmarshal([]byte(at.Config), &c); err != nil {
			t.Fatal(err)
		}
		configs = append(configs, struct {
			BatchID               string              `json:"-"`
			TargetFingerprints    map[string][]string `json:"TargetFingerprints"`
			RiskValidationTargets map[string][]string `json:"RiskValidationTargets"`
		}{at.BatchID, c.TargetFingerprints, c.RiskValidationTargets})
	}
	byBatch := map[string]map[string][]string{}
	for _, c := range configs {
		if len(c.RiskValidationTargets) != 0 {
			t.Fatalf("explicit mapping leaked into native dispatch: %+v", c)
		}
		byBatch[c.BatchID] = c.TargetFingerprints
	}
	if prints := byBatch["pipeline-asset-1-risk"]["https://a.example"]; len(prints) != 1 || prints[0] != "nginx" {
		t.Fatalf("batch1 fingerprints missing nginx hit: %+v", byBatch["pipeline-asset-1-risk"])
	}
	if fp2 := byBatch["pipeline-asset-2-risk"]; len(fp2) != 0 {
		t.Fatalf("zero-hit batch must carry empty fingerprint scope: %+v", fp2)
	}

	var fingerprintAttempt, emptyAttempt db.SubTask
	for _, at := range attempts {
		var c struct {
			TargetFingerprints map[string][]string `json:"TargetFingerprints"`
		}
		if err := json.Unmarshal([]byte(at.Config), &c); err != nil {
			t.Fatal(err)
		}
		if len(c.TargetFingerprints) == 0 {
			emptyAttempt = at
		} else {
			fingerprintAttempt = at
		}
	}
	if fingerprintAttempt.ID == "" || emptyAttempt.ID == "" {
		t.Fatalf("expected one fingerprint sibling and one empty sibling, got %+v", attempts)
	}
	if db.CanonicalAttemptState(emptyAttempt.Status) != db.AttemptStateCompleted {
		t.Fatalf("empty sibling should complete locally, status=%s", emptyAttempt.Status)
	}
	if db.IsTerminalAttemptStatus(fingerprintAttempt.Status) {
		t.Fatalf("fingerprint sibling should still be queued, status=%s", fingerprintAttempt.Status)
	}
	var mid db.ScanPolicyIntent
	if err := store.First(&mid, "root_task_id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if mid.RiskStatus != db.ScanStageIntentDerived {
		t.Fatalf("intent flipped before fingerprint sibling terminal: %s", mid.RiskStatus)
	}
	completeAutomaticRiskAttempt(t, store, fingerprintAttempt.ID, "DONE")
	var final db.ScanPolicyIntent
	if err := store.First(&final, "root_task_id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if final.RiskStatus != db.ScanStageIntentComplete {
		t.Fatalf("aggregate completion failed: %s", final.RiskStatus)
	}
}

func seedAutomaticRiskPipeline(t *testing.T, store *gorm.DB, rootID string, firstStatus, secondStatus string) (db.RootTask, db.SubTask, db.SubTask) {
	t.Helper()
	const ruleVersion = "v-pipeline"
	root := db.RootTask{ID: rootID, TenantID: "default", ProjectID: rootID + "-project", UserID: "1", Status: "Running", Config: `{}`, RuleVersion: ruleVersion, CurrentConfigVersion: 1, TimeoutSec: 3600}
	batch1 := db.TaskBatch{ID: rootID + "-asset-1", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Kind: "asset_scan", Status: firstStatus, LatestAttemptID: rootID + "-asset-1-attempt"}
	attempt1 := db.SubTask{ID: batch1.LatestAttemptID, TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, BatchID: batch1.ID, Status: firstStatus, Config: `{}`, RuleVersion: ruleVersion, AgentID: "agent-a"}
	batch2 := db.TaskBatch{ID: rootID + "-asset-2", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Sequence: 1, Kind: "asset_scan", Status: secondStatus, LatestAttemptID: rootID + "-asset-2-attempt"}
	attempt2 := db.SubTask{ID: batch2.LatestAttemptID, TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, BatchID: batch2.ID, Status: secondStatus, Config: `{}`, RuleVersion: ruleVersion, AgentID: "agent-b"}
	revision := db.NewTaskConfigRevision(root, 1, `{}`, `{}`, "1", "initial")
	policy, _ := scanpolicy.PresetPolicy(scanpolicy.PresetStandard)
	policy.Authorization.ValidationConfirmed = true
	policyJSON, _ := json.Marshal(policy)
	intent := db.ScanPolicyIntent{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, SchemaVersion: scanpolicy.SchemaVersion, PolicyJSON: string(policyJSON), PolicyHash: "policy-hash", PlanHash: "plan-hash", RiskStatus: db.ScanStageIntentPending, CredentialStatus: db.ScanStageIntentSkipped, AuthorizationActorID: "1"}
	for _, row := range []interface{}{&db.SystemConfig{Key: "rule_version", Value: ruleVersion}, &db.Project{ID: root.ProjectID, TenantID: root.TenantID, OwnerUserID: "1", Status: "active"}, &root, &batch1, &attempt1, &batch2, &attempt2, &revision, &intent} {
		if err := store.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	return root, attempt1, attempt2
}

func completeAutomaticRiskAttempt(t *testing.T, store *gorm.DB, attemptID, status string) db.SubTask {
	t.Helper()
	var attempt db.SubTask
	if err := store.Where("id = ?", attemptID).First(&attempt).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Model(&db.SubTask{}).Where("id = ?", attempt.ID).Update("status", status).Error; err != nil {
		t.Fatal(err)
	}
	attempt.Status = status
	if err := NewScanStageOrchestrator().HandleAttemptTerminal(context.Background(), attempt); err != nil {
		t.Fatal(err)
	}
	return attempt
}

func TestHandleAttemptTerminalDoesNotCompleteRiskStageAfterFirstEmptySibling(t *testing.T) {
	store := setupAITestDB(t)
	queue := scheduler.NewTaskQueue("")
	oldQueue := routerRuntime().TaskQueue
	routerRuntime().TaskQueue = queue
	t.Cleanup(func() { queue.Close(); routerRuntime().TaskQueue = oldQueue })

	root, firstAsset, secondAsset := seedAutomaticRiskPipeline(t, store, "stagger-root", "Done", "Running")
	if err := NewScanStageOrchestrator().HandleAttemptTerminal(context.Background(), firstAsset); err != nil {
		t.Fatal(err)
	}
	var firstSibling db.SubTask
	if err := store.Where("id = ?", riskSiblingBatchID(firstAsset.BatchID)+"-attempt-1").First(&firstSibling).Error; err != nil {
		t.Fatal(err)
	}
	if db.CanonicalAttemptState(firstSibling.Status) != db.AttemptStateCompleted {
		t.Fatalf("first empty sibling should complete locally, status=%s", firstSibling.Status)
	}

	var mid db.ScanPolicyIntent
	if err := store.First(&mid, "root_task_id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if mid.RiskStatus != db.ScanStageIntentDerived {
		t.Fatalf("empty sibling completion flipped stage too early: %s", mid.RiskStatus)
	}
	var riskCount int64
	if err := store.Model(&db.TaskBatch{}).Where("root_task_id = ? AND kind = ?", root.ID, automaticRiskStage).Count(&riskCount).Error; err != nil {
		t.Fatal(err)
	}
	if riskCount != 1 {
		t.Fatalf("risk siblings after first empty completion = %d, want 1", riskCount)
	}

	if err := store.Model(&db.TaskBatch{}).Where("id = ?", secondAsset.BatchID).Update("status", "Done").Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Model(&db.SubTask{}).Where("id = ?", secondAsset.ID).Update("status", "Done").Error; err != nil {
		t.Fatal(err)
	}
	secondAsset.Status = "Done"
	if err := store.Create(&db.FingerprintHit{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, TaskID: secondAsset.ID, Target: "https://b.example", ProductName: "nginx"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := NewScanStageOrchestrator().HandleAttemptTerminal(context.Background(), secondAsset); err != nil {
		t.Fatal(err)
	}

	var riskBatches []db.TaskBatch
	if err := store.Where("root_task_id = ? AND kind = ?", root.ID, automaticRiskStage).Order("id ASC").Find(&riskBatches).Error; err != nil {
		t.Fatal(err)
	}
	if len(riskBatches) != 2 {
		t.Fatalf("expected second asset batch to still derive a sibling, got %d", len(riskBatches))
	}
	var secondRisk db.SubTask
	if err := store.Where("id = ?", riskBatches[1].LatestAttemptID).First(&secondRisk).Error; err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		TargetFingerprints map[string][]string `json:"TargetFingerprints"`
	}
	if err := json.Unmarshal([]byte(secondRisk.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	if prints := cfg.TargetFingerprints["https://b.example"]; len(prints) != 1 || prints[0] != "nginx" {
		t.Fatalf("second sibling missing fingerprint snapshot: %+v", cfg.TargetFingerprints)
	}

	completeAutomaticRiskAttempt(t, store, secondRisk.ID, "DONE")
	var final db.ScanPolicyIntent
	if err := store.First(&final, "root_task_id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if final.RiskStatus != db.ScanStageIntentComplete {
		t.Fatalf("stage status after 1:1 siblings = %s, want complete", final.RiskStatus)
	}
}

func TestHandleAttemptTerminalKeepsRiskDerivedWhenFirstSiblingFailsEarly(t *testing.T) {
	store := setupAITestDB(t)
	queue := scheduler.NewTaskQueue("")
	oldQueue := routerRuntime().TaskQueue
	routerRuntime().TaskQueue = queue
	t.Cleanup(func() { queue.Close(); routerRuntime().TaskQueue = oldQueue })

	root, firstAsset, secondAsset := seedAutomaticRiskPipeline(t, store, "stagger-fail-root", "Done", "Running")
	if err := NewScanStageOrchestrator().HandleAttemptTerminal(context.Background(), firstAsset); err != nil {
		t.Fatal(err)
	}
	completeAutomaticRiskAttempt(t, store, riskSiblingBatchID(firstAsset.BatchID)+"-attempt-1", "FAILED")

	var mid db.ScanPolicyIntent
	if err := store.First(&mid, "root_task_id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if mid.RiskStatus != db.ScanStageIntentDerived {
		t.Fatalf("first sibling failure flipped stage before 1:1 set existed: %s", mid.RiskStatus)
	}

	if err := store.Model(&db.TaskBatch{}).Where("id = ?", secondAsset.BatchID).Update("status", "Done").Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Model(&db.SubTask{}).Where("id = ?", secondAsset.ID).Update("status", "Done").Error; err != nil {
		t.Fatal(err)
	}
	secondAsset.Status = "Done"
	if err := NewScanStageOrchestrator().HandleAttemptTerminal(context.Background(), secondAsset); err != nil {
		t.Fatal(err)
	}
	completeAutomaticRiskAttempt(t, store, riskSiblingBatchID(secondAsset.BatchID)+"-attempt-1", "DONE")

	var final db.ScanPolicyIntent
	if err := store.First(&final, "root_task_id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if final.RiskStatus != db.ScanStageIntentFailed {
		t.Fatalf("stage status after mixed sibling terminals = %s, want failed", final.RiskStatus)
	}
}

func TestDeriveRootRepairsMissingRiskSiblingWhileStatusIsDerived(t *testing.T) {
	store := setupAITestDB(t)
	queue := scheduler.NewTaskQueue("")
	oldQueue := routerRuntime().TaskQueue
	routerRuntime().TaskQueue = queue
	t.Cleanup(func() { queue.Close(); routerRuntime().TaskQueue = oldQueue })

	root, firstAsset, secondAsset := seedAutomaticRiskPipeline(t, store, "repair-root", "Done", "Done")
	if err := NewScanStageOrchestrator().HandleAttemptTerminal(context.Background(), firstAsset); err != nil {
		t.Fatal(err)
	}
	completeAutomaticRiskAttempt(t, store, riskSiblingBatchID(firstAsset.BatchID)+"-attempt-1", "DONE")
	if err := store.Create(&db.FingerprintHit{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, TaskID: secondAsset.ID, Target: "https://repair.example", ProductName: "nginx"}).Error; err != nil {
		t.Fatal(err)
	}

	if err := NewScanStageOrchestrator().Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	var riskCount int64
	if err := store.Model(&db.TaskBatch{}).Where("root_task_id = ? AND kind = ?", root.ID, automaticRiskStage).Count(&riskCount).Error; err != nil {
		t.Fatal(err)
	}
	if riskCount != 2 {
		t.Fatalf("reconcile did not repair missing sibling: risk batches=%d", riskCount)
	}
	var intent db.ScanPolicyIntent
	if err := store.First(&intent, "root_task_id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if intent.RiskStatus != db.ScanStageIntentDerived {
		t.Fatalf("repaired sibling should leave stage derived until it terminals: %s", intent.RiskStatus)
	}
}

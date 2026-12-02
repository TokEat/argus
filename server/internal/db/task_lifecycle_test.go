package db

import (
	"fmt"
	"strings"

	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func setupTaskLifecycleTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()))
	store, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := store.AutoMigrate(&SystemConfig{}, &RootTask{}, &SubTask{}, &TaskBatch{}, &TaskConfigRevision{}, &ScanPolicyIntent{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	old := DB
	DB = store
	t.Cleanup(func() {
		DB = old
	})
	return store
}

func TestRefreshSemanticRootWaitsForPendingStagesAndReportsPartialCoverage(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	root := RootTask{ID: "semantic-lifecycle", TenantID: "tenant-a", ProjectID: "project-a", Status: "Running"}
	batch := TaskBatch{ID: "semantic-asset", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Kind: "asset_scan", TargetCount: 1, LatestAttemptID: "semantic-asset-attempt"}
	attempt := SubTask{ID: batch.LatestAttemptID, TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, BatchID: batch.ID, Status: "Done", ChunkTargets: `["example.com"]`}
	intent := ScanPolicyIntent{TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, RiskStatus: ScanStageIntentPending, CredentialStatus: ScanStageIntentSkipped}
	for _, row := range []interface{}{&root, &batch, &attempt, &intent} {
		if err := store.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	RefreshRootTaskStatus(root.ID)
	if err := store.First(&root, "id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if root.Status != "Running" {
		t.Fatalf("semantic root completed before validation derivation: %s", root.Status)
	}
	if err := store.Model(&ScanPolicyIntent{}).Where("root_task_id = ?", root.ID).Update("risk_status", ScanStageIntentDerived).Error; err != nil {
		t.Fatal(err)
	}
	failedBatch := TaskBatch{ID: "semantic-risk", TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, Sequence: 1, Kind: "risk_validation", TargetCount: 1, LatestAttemptID: "semantic-risk-attempt"}
	failedAttempt := SubTask{ID: failedBatch.LatestAttemptID, TenantID: root.TenantID, ProjectID: root.ProjectID, RootTaskID: root.ID, BatchID: failedBatch.ID, Status: "Failed", ChunkTargets: `["https://example.com"]`}
	if err := store.Create(&failedBatch).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Create(&failedAttempt).Error; err != nil {
		t.Fatal(err)
	}
	RefreshRootTaskStatus(root.ID)
	if err := store.First(&root, "id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if root.Status != "PartialDone" {
		t.Fatalf("semantic partial coverage status=%s want PartialDone", root.Status)
	}
}

func TestRefreshRootTaskStatusTerminalConvergence(t *testing.T) {
	tests := []struct {
		name            string
		subTaskStatuses []string
		wantStatus      string
		wantChunks      int
		wantTargets     int
	}{
		{
			name:            "all done finishes root task",
			subTaskStatuses: []string{"DONE", "DONE"},
			wantStatus:      "FINISHED",
			wantChunks:      2,
			wantTargets:     4,
		},
		{
			name:            "done and running remains partial",
			subTaskStatuses: []string{"DONE", "Running"},
			wantStatus:      "PartialDone",
			wantChunks:      1,
			wantTargets:     2,
		},
		{
			name:            "done and pending remains partial",
			subTaskStatuses: []string{"DONE", "Pending"},
			wantStatus:      "PartialDone",
			wantChunks:      1,
			wantTargets:     2,
		},
		{
			name:            "done and dispatching remains partial",
			subTaskStatuses: []string{"DONE", "Dispatching"},
			wantStatus:      "PartialDone",
			wantChunks:      1,
			wantTargets:     2,
		},
		{
			name:            "done and failed converges failed",
			subTaskStatuses: []string{"DONE", "FAILED"},
			wantStatus:      "Failed",
			wantChunks:      1,
			wantTargets:     2,
		},
		{
			name:            "done and timeout converges timeout",
			subTaskStatuses: []string{"DONE", "TIMEOUT"},
			wantStatus:      "Timeout",
			wantChunks:      1,
			wantTargets:     2,
		},
		{
			name:            "all cancelled converges cancelled",
			subTaskStatuses: []string{"CANCELLED", "Cancelled"},
			wantStatus:      "Cancelled",
			wantChunks:      0,
			wantTargets:     0,
		},
		{
			name:            "dispatching retry remains non terminal",
			subTaskStatuses: []string{"FAILED", "Dispatching"},
			wantStatus:      "Running",
			wantChunks:      0,
			wantTargets:     0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := setupTaskLifecycleTestDB(t)
			rootID := "root-1"
			root := RootTask{ID: rootID, TenantID: "default", Name: tt.name, Status: "Running"}
			if err := store.Create(&root).Error; err != nil {
				t.Fatalf("seed root task: %v", err)
			}
			for i, status := range tt.subTaskStatuses {
				sub := SubTask{
					ID:           fmt.Sprintf("sub-%d", i),
					TenantID:     "default",
					RootTaskID:   rootID,
					Status:       status,
					ChunkTargets: fmt.Sprintf(`["https://example-%d.test","https://alt-%d.test"]`, i, i),
				}
				if err := store.Create(&sub).Error; err != nil {
					t.Fatalf("seed subtask %d: %v", i, err)
				}
			}

			RefreshRootTaskStatus(rootID)

			var got RootTask
			if err := store.Where("id = ?", rootID).First(&got).Error; err != nil {
				t.Fatalf("load root task: %v", err)
			}
			if got.Status != tt.wantStatus {
				t.Fatalf("status = %s, want %s", got.Status, tt.wantStatus)
			}
			if got.CompletedChunks != tt.wantChunks {
				t.Fatalf("completed chunks = %d, want %d", got.CompletedChunks, tt.wantChunks)
			}
			if got.CompletedTargets != tt.wantTargets {
				t.Fatalf("completed targets = %d, want %d", got.CompletedTargets, tt.wantTargets)
			}
		})
	}
}

func TestRefreshRootTaskStatusTerminalPriority(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	rootID := "root-priority"
	root := RootTask{ID: rootID, TenantID: "default", Name: "priority", Status: "Running"}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}

	statuses := []string{"DONE", "FAILED", "TIMEOUT", "CANCELLED"}
	for i, status := range statuses {
		sub := SubTask{
			ID:           fmt.Sprintf("priority-sub-%d", i),
			TenantID:     "default",
			RootTaskID:   rootID,
			Status:       status,
			ChunkTargets: `["https://example.test"]`,
		}
		if err := store.Create(&sub).Error; err != nil {
			t.Fatalf("seed subtask %d: %v", i, err)
		}
	}

	RefreshRootTaskStatus(rootID)

	var got RootTask
	if err := store.Where("id = ?", rootID).First(&got).Error; err != nil {
		t.Fatalf("load root task: %v", err)
	}
	if got.Status != "Timeout" {
		t.Fatalf("status = %s, want Timeout", got.Status)
	}
	if got.CompletedChunks != 1 || got.CompletedTargets != 1 {
		t.Fatalf("completed progress = chunks:%d targets:%d, want chunks:1 targets:1", got.CompletedChunks, got.CompletedTargets)
	}
}

func TestRefreshRootTaskStatusPreservesPausedRoot(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	rootID := "root-paused"
	if err := store.Create(&RootTask{ID: rootID, TenantID: "default", Name: "paused", Status: "Paused"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	if err := store.Create(&SubTask{ID: "sub-running", TenantID: "default", RootTaskID: rootID, Status: "Running"}).Error; err != nil {
		t.Fatalf("seed subtask: %v", err)
	}

	RefreshRootTaskStatus(rootID)

	var got RootTask
	if err := store.First(&got, "id = ?", rootID).Error; err != nil {
		t.Fatalf("load root task: %v", err)
	}
	if got.Status != "Paused" {
		t.Fatalf("expected paused root status to be preserved, got %s", got.Status)
	}
}

func TestRefreshRootTaskStatusAllowsPausedRootToReachTerminalStatus(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	rootID := "root-paused-finished"
	if err := store.Create(&RootTask{ID: rootID, TenantID: "default", Name: "paused-finished", Status: "Paused"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	for i := 0; i < 2; i++ {
		sub := SubTask{
			ID:           fmt.Sprintf("paused-done-%d", i),
			TenantID:     "default",
			RootTaskID:   rootID,
			Status:       "DONE",
			ChunkTargets: `["https://example.test"]`,
		}
		if err := store.Create(&sub).Error; err != nil {
			t.Fatalf("seed subtask %d: %v", i, err)
		}
	}

	RefreshRootTaskStatus(rootID)

	var got RootTask
	if err := store.First(&got, "id = ?", rootID).Error; err != nil {
		t.Fatalf("load root task: %v", err)
	}
	if got.Status != "FINISHED" {
		t.Fatalf("expected paused root to converge to FINISHED when no paused or active subtasks remain, got %s", got.Status)
	}
	if got.CompletedChunks != 2 || got.CompletedTargets != 2 {
		t.Fatalf("completed progress = chunks:%d targets:%d, want chunks:2 targets:2", got.CompletedChunks, got.CompletedTargets)
	}
}

func TestRefreshRootTaskStatusKeepsPausedRootAfterClaimedFailure(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	rootID := "root-paused-failed"
	if err := store.Create(&RootTask{ID: rootID, TenantID: "default", Name: "paused-failed", Status: "Paused"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	if err := store.Create(&SubTask{ID: "paused-failed-attempt", TenantID: "default", RootTaskID: rootID, Status: "Failed"}).Error; err != nil {
		t.Fatalf("seed failed attempt: %v", err)
	}

	RefreshRootTaskStatus(rootID)

	var got RootTask
	if err := store.First(&got, "id = ?", rootID).Error; err != nil {
		t.Fatalf("load root task: %v", err)
	}
	if got.Status != "Paused" {
		t.Fatalf("claimed failure must wait for an explicit resume, got %s", got.Status)
	}
}

func TestRefreshRootTaskStatusPreservesStoppingRootUntilAllAttemptsSettle(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	rootID := "root-stopping"
	if err := store.Create(&RootTask{ID: rootID, TenantID: "default", Name: "stopping", Status: "CancelPending"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	for index, status := range []string{"Cancelled", "CancelPending"} {
		if err := store.Create(&SubTask{ID: fmt.Sprintf("stopping-%d", index), TenantID: "default", RootTaskID: rootID, Status: status}).Error; err != nil {
			t.Fatalf("seed attempt %d: %v", index, err)
		}
	}

	RefreshRootTaskStatus(rootID)

	var got RootTask
	if err := store.First(&got, "id = ?", rootID).Error; err != nil {
		t.Fatalf("load root task: %v", err)
	}
	if got.Status != "CancelPending" {
		t.Fatalf("stopping root re-entered dispatchable state: %s", got.Status)
	}
}

func TestSplitFailedSubTaskRespectsRootLifecycleAndTenant(t *testing.T) {
	tests := []struct {
		name       string
		rootStatus string
		rootTenant string
		subTenant  string
		wantSplit  bool
		wantRetry  bool
	}{
		{name: "active root can split", rootStatus: "Running", rootTenant: "tenant-a", subTenant: "tenant-a", wantSplit: true, wantRetry: true},
		{name: "cancelled root blocks split", rootStatus: "Cancelled", rootTenant: "tenant-a", subTenant: "tenant-a"},
		{name: "paused root blocks split", rootStatus: "Paused", rootTenant: "tenant-a", subTenant: "tenant-a"},
		{name: "tenant mismatch blocks split", rootStatus: "Running", rootTenant: "tenant-a", subTenant: "tenant-b"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := setupTaskLifecycleTestDB(t)
			root := RootTask{ID: "root-split", TenantID: tt.rootTenant, Status: tt.rootStatus, TotalChunks: 1}
			if err := store.Create(&root).Error; err != nil {
				t.Fatalf("seed root: %v", err)
			}
			sub := SubTask{
				ID:            "sub-split",
				TenantID:      tt.subTenant,
				RootTaskID:    root.ID,
				Status:        "Running",
				ChunkTargets:  `["https://one.test","https://two.test"]`,
				RetryCount:    0,
				MaxRetry:      3,
				ConfigVersion: 2,
			}
			if err := store.Create(&sub).Error; err != nil {
				t.Fatalf("seed subtask: %v", err)
			}

			split, didSplit, retryAllowed := SplitFailedSubTask(&sub, false)
			if didSplit != tt.wantSplit || retryAllowed != tt.wantRetry {
				t.Fatalf("SplitFailedSubTask = split:%v retry:%v, want split:%v retry:%v", didSplit, retryAllowed, tt.wantSplit, tt.wantRetry)
			}
			if tt.wantSplit {
				if len(split) != 2 {
					t.Fatalf("expected two split subtasks, got %d", len(split))
				}
				var count int64
				if err := store.Model(&SubTask{}).Where("root_task_id = ? AND tenant_id = ?", root.ID, tt.subTenant).Count(&count).Error; err != nil {
					t.Fatalf("count split subtasks: %v", err)
				}
				if count != 3 {
					t.Fatalf("split attempt count = %d, want original plus 2 retries", count)
				}
				for _, splitSub := range split {
					if splitSub.ConfigVersion != 2 {
						t.Fatalf("split subtask config version = %d, want 2", splitSub.ConfigVersion)
					}
				}
				var batchCount int64
				if err := store.Model(&TaskBatch{}).Where("root_task_id = ? AND tenant_id = ?", root.ID, tt.subTenant).Count(&batchCount).Error; err != nil {
					t.Fatalf("count split task batches: %v", err)
				}
				if batchCount != 2 || split[0].BatchID == split[1].BatchID || split[1].AttemptNo != 1 {
					t.Fatalf("split batch linkage invalid: batches=%d split=%+v", batchCount, split)
				}
				var original SubTask
				if err := store.First(&original, "id = ?", "sub-split").Error; err != nil {
					t.Fatalf("reload original attempt: %v", err)
				}
				if original.Status != "Failed" || original.FinishedAt == nil || original.AgentID != sub.AgentID {
					t.Fatalf("split overwrote original execution evidence: %+v", original)
				}
				return
			}

			var got SubTask
			if err := store.First(&got, "id = ?", sub.ID).Error; err != nil {
				t.Fatalf("reload blocked subtask: %v", err)
			}
			if got.Status != "Running" || got.ChunkTargets != sub.ChunkTargets {
				t.Fatalf("blocked split changed subtask: %+v", got)
			}
		})
	}
}

func TestSplitFailedSubTaskCanResetExhaustedRetryBudget(t *testing.T) {
	store := setupTaskLifecycleTestDB(t)
	root := RootTask{ID: "root-last-resort", TenantID: "tenant-a", Status: "Running", TotalChunks: 1}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	sub := SubTask{
		ID:           "sub-last-resort",
		TenantID:     root.TenantID,
		RootTaskID:   root.ID,
		Status:       "Running",
		ChunkTargets: `["https://one.test","https://two.test"]`,
		RetryCount:   3,
		MaxRetry:     3,
	}
	if err := store.Create(&sub).Error; err != nil {
		t.Fatalf("seed subtask: %v", err)
	}

	split, didSplit, retryAllowed := SplitFailedSubTask(&sub, true)
	if !didSplit || !retryAllowed || len(split) != 2 {
		t.Fatalf("last-resort split = count:%d split:%v retry:%v, want 2/true/true", len(split), didSplit, retryAllowed)
	}
	if sub.RetryCount != 1 {
		t.Fatalf("reset split retry_count = %d, want 1", sub.RetryCount)
	}
}

func TestPrepareSubTaskRetryRespectsRootLifecycle(t *testing.T) {
	tests := []struct {
		name       string
		rootStatus string
		want       bool
	}{
		{name: "active root", rootStatus: "Running", want: true},
		{name: "paused root", rootStatus: "Paused"},
		{name: "cancelled root", rootStatus: "Cancelled"},
		{name: "finished root", rootStatus: "FINISHED"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := setupTaskLifecycleTestDB(t)
			root := RootTask{ID: "root-retry", TenantID: "tenant-a", Status: tt.rootStatus, TotalChunks: 1}
			if err := store.Create(&root).Error; err != nil {
				t.Fatalf("seed root: %v", err)
			}
			sub := SubTask{
				ID:           "sub-retry",
				TenantID:     root.TenantID,
				RootTaskID:   root.ID,
				Status:       "FAILED",
				ChunkTargets: `["https://one.test"]`,
				MaxRetry:     3,
			}
			if err := store.Create(&sub).Error; err != nil {
				t.Fatalf("seed subtask: %v", err)
			}

			prepared, ok := PrepareSubTaskRetry(&sub)
			if ok != tt.want {
				t.Fatalf("PrepareSubTaskRetry = %v, want %v", ok, tt.want)
			}
			var got SubTask
			if err := store.First(&got, "id = ?", sub.ID).Error; err != nil {
				t.Fatalf("reload subtask: %v", err)
			}
			if tt.want {
				if prepared.Status != "Dispatching" || prepared.AttemptNo != 2 || got.Status != "Dispatching" || got.RetryCount != 1 {
					t.Fatalf("prepared retry = %+v persisted=%+v", prepared, got)
				}
				var original SubTask
				if err := store.First(&original, "id = ?", "sub-retry").Error; err != nil {
					t.Fatalf("reload original attempt: %v", err)
				}
				if original.Status != "FAILED" || original.FinishedAt == nil || original.ID == prepared.ID {
					t.Fatalf("retry mutated original attempt: original=%+v prepared=%+v", original, prepared)
				}
			} else if got.Status != "FAILED" || got.RetryCount != 0 {
				t.Fatalf("blocked retry changed subtask: %+v", got)
			}
		})
	}
}

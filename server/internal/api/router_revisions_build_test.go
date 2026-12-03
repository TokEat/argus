package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"net/http"
	"net/http/httptest"
	"os"

	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/db"

	"github.com/TokEat/argus/server/internal/scheduler"

	"github.com/gin-gonic/gin"
)

func TestCreateTaskCanExplicitlySkipUnsupportedTargets(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "project-skip-targets", TenantID: "default", OwnerUserID: "1", Status: "active"}).Error; err != nil {
		t.Fatalf("create project: %v", err)
	}

	oldQueue := routerRuntime().TaskQueue
	queue := scheduler.NewTaskQueue("")
	routerRuntime().TaskQueue = queue
	t.Cleanup(func() {
		queue.Close()
		routerRuntime().TaskQueue = oldQueue
	})

	c, w := newTenantContextWithRole(http.MethodPost, "/tasks", "operator", "1")
	c.Request = httptest.NewRequest(http.MethodPost, "/tasks", strings.NewReader(`{
		"project_id":"project-skip-targets",
		"targets":"http://127.0.0.1:18080\ninvalid target",
		"config":{},
		"skip_unsupported":true
	}`))
	c.Request.Header.Set("Content-Type", "application/json")

	createTask(c)
	if w.Code != http.StatusOK {
		t.Fatalf("create task status = %d, body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		TaskID         string          `json:"task_id"`
		SkippedTargets []invalidTarget `json:"skipped_targets"`
		BatchSummary   struct {
			TotalTargets int `json:"total_targets"`
		} `json:"batch_summary"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode create task response: %v", err)
	}
	if resp.TaskID == "" || resp.BatchSummary.TotalTargets != 1 || len(resp.SkippedTargets) != 1 || resp.SkippedTargets[0].Target != "invalid target" {
		t.Fatalf("unexpected create response: %+v", resp)
	}
}

func TestCreateTaskRejectsAllUnsupportedTargetsWhenSkipping(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "project-all-invalid", TenantID: "default", OwnerUserID: "1", Status: "active"}).Error; err != nil {
		t.Fatalf("create project: %v", err)
	}

	c, w := newTenantContextWithRole(http.MethodPost, "/tasks", "operator", "1")
	c.Request = httptest.NewRequest(http.MethodPost, "/tasks", strings.NewReader(`{
		"project_id":"project-all-invalid",
		"targets":"invalid target",
		"config":{},
		"skip_unsupported":true
	}`))
	c.Request.Header.Set("Content-Type", "application/json")

	createTask(c)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "targets is empty") {
		t.Fatalf("expected all-invalid request to fail, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestCreateTaskUsesReducedURLBatchSize(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "project-url-batches", TenantID: "default", OwnerUserID: "1", Status: "active"}).Error; err != nil {
		t.Fatalf("create project: %v", err)
	}

	targets := make([]string, 51)
	for i := range targets {
		targets[i] = fmt.Sprintf("https://batch-%02d.example.test", i)
	}
	payload, err := json.Marshal(map[string]interface{}{
		"project_id": "project-url-batches",
		"targets":    strings.Join(targets, "\n"),
		"config":     map[string]interface{}{},
	})
	if err != nil {
		t.Fatalf("marshal task payload: %v", err)
	}

	oldQueue := routerRuntime().TaskQueue
	queue := scheduler.NewTaskQueue("")
	routerRuntime().TaskQueue = queue
	t.Cleanup(func() {
		queue.Close()
		routerRuntime().TaskQueue = oldQueue
	})

	c, w := newTenantContextWithRole(http.MethodPost, "/tasks", "operator", "1")
	c.Request = httptest.NewRequest(http.MethodPost, "/tasks", bytes.NewReader(payload))
	c.Request.Header.Set("Content-Type", "application/json")

	createTask(c)
	if w.Code != http.StatusOK {
		t.Fatalf("create task status = %d, body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		TaskID       string `json:"task_id"`
		Dispatched   int    `json:"dispatched"`
		BatchSummary struct {
			TotalTargets int `json:"total_targets"`
			TotalBatches int `json:"total_batches"`
		} `json:"batch_summary"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode create task response: %v", err)
	}
	if resp.TaskID == "" || resp.Dispatched != 2 || resp.BatchSummary.TotalTargets != 51 || resp.BatchSummary.TotalBatches != 2 {
		t.Fatalf("unexpected create task response: %+v", resp)
	}
	if depth := queue.QueueDepth(context.Background())["memory"]; depth != 2 {
		t.Fatalf("queue depth = %d, want 2", depth)
	}
	var subtasks []db.SubTask
	if err := store.Where("root_task_id = ?", resp.TaskID).Order("id").Find(&subtasks).Error; err != nil {
		t.Fatalf("load subtasks: %v", err)
	}
	if len(subtasks) != 2 {
		t.Fatalf("subtask count = %d, want 2", len(subtasks))
	}
	var taskBatches []db.TaskBatch
	if err := store.Where("root_task_id = ?", resp.TaskID).Order("sequence").Find(&taskBatches).Error; err != nil {
		t.Fatalf("load task batches: %v", err)
	}
	if len(taskBatches) != 2 {
		t.Fatalf("task batch count = %d, want 2", len(taskBatches))
	}
	wantSizes := []int{50, 1}
	for i, sub := range subtasks {
		var chunk []string
		if err := json.Unmarshal([]byte(sub.ChunkTargets), &chunk); err != nil {
			t.Fatalf("decode subtask %s targets: %v", sub.ID, err)
		}
		if len(chunk) != wantSizes[i] || sub.Status != "Pending" {
			t.Fatalf("subtask %d = size:%d status:%s, want size:%d status:Pending", i, len(chunk), sub.Status, wantSizes[i])
		}
		if sub.TenantID != "default" || sub.ProjectID != "project-url-batches" || sub.ConfigVersion != 1 {
			t.Fatalf("subtask %d scope = tenant:%s project:%s", i, sub.TenantID, sub.ProjectID)
		}
		var selector map[string]string
		if err := json.Unmarshal([]byte(sub.AgentSelector), &selector); err != nil {
			t.Fatalf("decode subtask %s selector: %v", sub.ID, err)
		}
		if selector["target_type"] != "url" {
			t.Fatalf("subtask %d selector = %+v, want target_type=url", i, selector)
		}
		if sub.BatchID == "" || sub.AttemptNo != 1 || sub.ID != sub.BatchID+"-attempt-1" {
			t.Fatalf("subtask %d is not linked as attempt 1: %+v", i, sub)
		}
		batch := taskBatches[i]
		if batch.ID != sub.BatchID || batch.LatestAttemptID != sub.ID || batch.TargetCount != wantSizes[i] || batch.AttemptCount != 1 {
			t.Fatalf("batch %d does not match initial attempt: batch=%+v sub=%+v", i, batch, sub)
		}
	}
	var firstChunk, secondChunk []string
	_ = json.Unmarshal([]byte(subtasks[0].ChunkTargets), &firstChunk)
	_ = json.Unmarshal([]byte(subtasks[1].ChunkTargets), &secondChunk)
	if firstChunk[0] != targets[0] || firstChunk[49] != targets[49] || secondChunk[0] != targets[50] {
		t.Fatalf("URL order changed across batches: first=%q/%q second=%q", firstChunk[0], firstChunk[49], secondChunk[0])
	}
	var root db.RootTask
	if err := store.First(&root, "id = ?", resp.TaskID).Error; err != nil {
		t.Fatalf("load root task: %v", err)
	}
	if root.CurrentConfigVersion != 1 {
		t.Fatalf("root current config version = %d, want 1", root.CurrentConfigVersion)
	}
	var revision db.TaskConfigRevision
	if err := store.First(&revision, "root_task_id = ? AND version = ?", resp.TaskID, 1).Error; err != nil {
		t.Fatalf("load initial config revision: %v", err)
	}
	if revision.ConfigHash == "" || revision.TenantID != "default" || revision.ProjectID != "project-url-batches" {
		t.Fatalf("unexpected initial config revision: %+v", revision)
	}
}

func TestTaskConfigRevisionPreservesOldAttemptsAndAppliesToAppendedWork(t *testing.T) {
	store := setupAITestDB(t)
	project := db.Project{ID: "project-config", TenantID: "default", OwnerUserID: "1", Name: "Config project", Status: "active"}
	if err := store.Create(&project).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	root := db.RootTask{
		ID:                   "task-config",
		TenantID:             "default",
		ProjectID:            project.ID,
		UserID:               "1",
		Name:                 "Versioned config",
		Status:               "Running",
		Config:               `{"NoPoc":true,"WebTimeout":10}`,
		Priority:             1,
		TimeoutSec:           60,
		CurrentConfigVersion: 1,
	}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	revision := db.NewTaskConfigRevision(root, 1, `{}`, `{}`, "1", "initial")
	if err := store.Create(&revision).Error; err != nil {
		t.Fatalf("seed revision: %v", err)
	}
	oldSub := db.SubTask{
		ID: "task-config-batch-0-url", TenantID: "default", ProjectID: project.ID, RootTaskID: root.ID,
		ChunkTargets: `["https://old.example.test"]`, Status: "Finished", Config: root.Config,
		Priority: 1, TimeoutSec: 60, ConfigVersion: 1, AgentSelector: `{"target_type":"url"}`, AgentSelectorRules: `{"match":{"target_type":["url"]}}`,
	}
	if err := store.Create(&oldSub).Error; err != nil {
		t.Fatalf("seed old subtask: %v", err)
	}

	body := `{
		"config":{"NoPoc":true,"WebTimeout":15},
		"priority":2,
		"timeout_sec":120,
		"agent_selector":{"network_zone":"office"},
		"agent_selector_rules":{"not_match":{"maintenance":"true"}},
		"change_note":"tune future batches"
	}`
	ctx, recorder := newTenantContextWithRole(http.MethodPut, "/tasks/"+root.ID+"/config", "operator", "1")
	ctx.Params = gin.Params{{Key: "id", Value: root.ID}}
	ctx.Request = httptest.NewRequest(http.MethodPut, "/tasks/"+root.ID+"/config", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")
	updateTaskConfig(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("update config status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	var updateResp struct {
		Unchanged bool `json:"unchanged"`
		Version   int  `json:"current_config_version"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &updateResp); err != nil {
		t.Fatalf("decode update response: %v", err)
	}
	if updateResp.Unchanged || updateResp.Version != 2 {
		t.Fatalf("unexpected update response: %+v", updateResp)
	}

	if err := store.First(&root, "id = ?", root.ID).Error; err != nil {
		t.Fatalf("reload root: %v", err)
	}
	if root.CurrentConfigVersion != 2 || root.Priority != 2 || root.TimeoutSec != 120 || !strings.Contains(root.Config, `"WebTimeout":15`) {
		t.Fatalf("root current config not advanced: %+v", root)
	}
	if err := store.First(&oldSub, "id = ?", oldSub.ID).Error; err != nil {
		t.Fatalf("reload old subtask: %v", err)
	}
	if oldSub.ConfigVersion != 1 || oldSub.Priority != 1 || oldSub.TimeoutSec != 60 || !strings.Contains(oldSub.Config, `"WebTimeout":10`) {
		t.Fatalf("old attempt snapshot changed: %+v", oldSub)
	}
	var revisionCount int64
	store.Model(&db.TaskConfigRevision{}).Where("root_task_id = ?", root.ID).Count(&revisionCount)
	if revisionCount != 2 {
		t.Fatalf("revision count = %d, want 2", revisionCount)
	}
	var audit db.TaskAudit
	if err := store.First(&audit, "root_task_id = ? AND action = ?", root.ID, "config_update").Error; err != nil {
		t.Fatalf("load config audit: %v", err)
	}
	if audit.OperatorID != "1" || !strings.Contains(audit.Details, `"to_version":2`) {
		t.Fatalf("unexpected config audit: %+v", audit)
	}

	// Repeating the same desired configuration is idempotent at the revision layer.
	ctx, recorder = newTenantContextWithRole(http.MethodPut, "/tasks/"+root.ID+"/config", "operator", "1")
	ctx.Params = gin.Params{{Key: "id", Value: root.ID}}
	ctx.Request = httptest.NewRequest(http.MethodPut, "/tasks/"+root.ID+"/config", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")
	updateTaskConfig(ctx)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"unchanged":true`) {
		t.Fatalf("identical config should be unchanged, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	store.Model(&db.TaskConfigRevision{}).Where("root_task_id = ?", root.ID).Count(&revisionCount)
	if revisionCount != 2 {
		t.Fatalf("identical update created a revision, count=%d", revisionCount)
	}

	oldQueue := routerRuntime().TaskQueue
	queue := scheduler.NewTaskQueue("")
	routerRuntime().TaskQueue = queue
	t.Cleanup(func() {
		queue.Close()
		routerRuntime().TaskQueue = oldQueue
	})
	ctx, recorder = newTenantContextWithRole(http.MethodPost, "/tasks/"+root.ID+"/append", "operator", "1")
	ctx.Params = gin.Params{{Key: "id", Value: root.ID}}
	ctx.Request = httptest.NewRequest(http.MethodPost, "/tasks/"+root.ID+"/append", strings.NewReader(`{"targets":"https://new.example.test"}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	appendTargets(ctx)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"config_version":2`) {
		t.Fatalf("append status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	var newSub db.SubTask
	if err := store.Where("root_task_id = ? AND id <> ?", root.ID, oldSub.ID).First(&newSub).Error; err != nil {
		t.Fatalf("load appended subtask: %v", err)
	}
	if newSub.ConfigVersion != 2 || newSub.Priority != 2 || newSub.TimeoutSec != 120 || !strings.Contains(newSub.Config, `"WebTimeout":15`) {
		t.Fatalf("appended work did not use current revision: %+v", newSub)
	}
	var appendedBatch db.TaskBatch
	if err := store.First(&appendedBatch, "id = ?", newSub.BatchID).Error; err != nil {
		t.Fatalf("load appended batch: %v", err)
	}
	if appendedBatch.ConfigVersion != 2 || appendedBatch.LatestAttemptID != newSub.ID || appendedBatch.TargetCount != 1 {
		t.Fatalf("appended batch snapshot mismatch: %+v", appendedBatch)
	}
	var selector map[string]string
	if err := json.Unmarshal([]byte(newSub.AgentSelector), &selector); err != nil {
		t.Fatalf("decode appended selector: %v", err)
	}
	if selector["target_type"] != "url" || selector["network_zone"] != "office" {
		t.Fatalf("appended selector lost current revision: %+v", selector)
	}

	ctx, recorder = newTenantContextWithRole(http.MethodGet, "/tasks/"+root.ID+"/config-revisions", "viewer", "1")
	ctx.Params = gin.Params{{Key: "id", Value: root.ID}}
	getTaskConfigRevisions(ctx)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"current_config_version":2`) {
		t.Fatalf("list revisions status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestTaskConfigRevisionEnforcesProjectAndArchiveBoundaries(t *testing.T) {
	store := setupAITestDB(t)
	archivedAt := time.Now().UTC()
	projects := []db.Project{
		{ID: "project-private-config", TenantID: "default", OwnerUserID: "99", Status: "active"},
		{ID: "project-archived-config", TenantID: "default", OwnerUserID: "1", Status: "active"},
	}
	if err := store.Create(&projects).Error; err != nil {
		t.Fatalf("seed projects: %v", err)
	}
	tasks := []db.RootTask{
		{ID: "private-config", TenantID: "default", ProjectID: projects[0].ID, Status: "Finished", Config: `{}`, CurrentConfigVersion: 1},
		{ID: "archived-config", TenantID: "default", ProjectID: projects[1].ID, Status: "Finished", Config: `{}`, CurrentConfigVersion: 1, ArchivedAt: &archivedAt},
		{ID: "other-tenant-config", TenantID: "tenant-b", ProjectID: projects[1].ID, Status: "Finished", Config: `{}`, CurrentConfigVersion: 1},
	}
	if err := store.Create(&tasks).Error; err != nil {
		t.Fatalf("seed tasks: %v", err)
	}

	for _, tc := range []struct {
		id   string
		want int
	}{
		{id: "private-config", want: http.StatusForbidden},
		{id: "archived-config", want: http.StatusConflict},
		{id: "other-tenant-config", want: http.StatusNotFound},
	} {
		ctx, recorder := newTenantContextWithRole(http.MethodPut, "/tasks/"+tc.id+"/config", "operator", "1")
		ctx.Params = gin.Params{{Key: "id", Value: tc.id}}
		ctx.Request = httptest.NewRequest(http.MethodPut, "/tasks/"+tc.id+"/config", strings.NewReader(`{"priority":2}`))
		ctx.Request.Header.Set("Content-Type", "application/json")
		updateTaskConfig(ctx)
		if recorder.Code != tc.want {
			t.Fatalf("task %s status = %d, want %d (%s)", tc.id, recorder.Code, tc.want, recorder.Body.String())
		}
	}
	var count int64
	store.Model(&db.TaskConfigRevision{}).Count(&count)
	if count != 0 {
		t.Fatalf("unauthorized or archived updates created %d revisions", count)
	}
}

func TestTaskDetailIncludesReasonStats(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "project-1", TenantID: "default", Status: "active"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	root := db.RootTask{
		ID:              "task-reasons",
		TenantID:        "default",
		ProjectID:       "project-1",
		Name:            "reason stats",
		Status:          "PartialDone",
		OriginalTargets: `["https://a","https://b","https://c"]`,
		Config:          `{}`,
		TotalChunks:     3,
		TotalTargets:    3,
	}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	subTasks := []db.SubTask{
		{ID: "sub-failed", TenantID: "default", ProjectID: "project-1", RootTaskID: root.ID, Status: "Failed", ChunkTargets: `["https://a"]`, TimeoutSec: 60},
		{ID: "sub-timeout", TenantID: "default", ProjectID: "project-1", RootTaskID: root.ID, Status: "Timeout", ChunkTargets: `["https://b","https://c"]`, TimeoutSec: 60},
	}
	if err := store.Create(&subTasks).Error; err != nil {
		t.Fatalf("seed subtasks: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/tasks/"+root.ID)
	ctx.Params = gin.Params{{Key: "id", Value: root.ID}}
	getTaskDetail(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected detail response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		ReasonStats []struct {
			Status      string `json:"status"`
			Reason      string `json:"reason"`
			Count       int    `json:"count"`
			TargetCount int    `json:"target_count"`
		} `json:"reason_stats"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode task detail: %v", err)
	}
	if len(resp.ReasonStats) != 2 {
		t.Fatalf("expected failed and timeout reason stats, got %+v", resp.ReasonStats)
	}
	if resp.ReasonStats[0].Count == 0 || resp.ReasonStats[1].TargetCount == 0 {
		t.Fatalf("expected reason stats to include batch and target counts, got %+v", resp.ReasonStats)
	}
}

func TestTaskDetailSeparatesCurrentBatchStateFromAttemptHistory(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "project-history", TenantID: "default", Status: "active"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	root := db.RootTask{ID: "task-history", TenantID: "default", ProjectID: "project-history", Name: "history", Status: "FINISHED", Config: `{}`}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	finished := time.Now()
	attempts := []db.SubTask{
		{ID: "batch-history-attempt-1", BatchID: "batch-history", AttemptNo: 1, Trigger: db.AttemptTriggerInitial, TenantID: "default", ProjectID: root.ProjectID, RootTaskID: root.ID, Status: "Failed", AgentID: "agent-old", FailureReason: "connection reset", ChunkTargets: `["https://one.test"]`, FinishedAt: &finished},
		{ID: "batch-history-attempt-2", BatchID: "batch-history", AttemptNo: 2, ParentAttemptID: "batch-history-attempt-1", Trigger: db.AttemptTriggerAutomaticRetry, TenantID: "default", ProjectID: root.ProjectID, RootTaskID: root.ID, Status: "Done", AgentID: "agent-new", ChunkTargets: `["https://one.test"]`, FinishedAt: &finished},
	}
	if err := store.Create(&attempts).Error; err != nil {
		t.Fatalf("seed attempts: %v", err)
	}
	if err := store.Create(&db.TaskBatch{ID: "batch-history", TenantID: "default", ProjectID: root.ProjectID, RootTaskID: root.ID, Sequence: 0, Status: "Done", Targets: `["https://one.test"]`, TargetCount: 1, CurrentAttemptNo: 2, AttemptCount: 2, LatestAttemptID: attempts[1].ID}).Error; err != nil {
		t.Fatalf("seed batch: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/tasks/"+root.ID)
	ctx.Params = gin.Params{{Key: "id", Value: root.ID}}
	getTaskDetail(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("task detail status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		SubTasks []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"sub_tasks"`
		Attempts []struct {
			ID              string `json:"id"`
			AgentID         string `json:"agent_id"`
			FailureReason   string `json:"failure_reason"`
			ParentAttemptID string `json:"parent_attempt_id"`
		} `json:"attempts"`
		StatusDistribution map[string]int `json:"status_distribution"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode task detail: %v", err)
	}
	if len(resp.SubTasks) != 1 || resp.SubTasks[0].ID != attempts[1].ID || resp.SubTasks[0].Status != "Done" {
		t.Fatalf("current batch view includes stale attempts: %+v", resp.SubTasks)
	}
	if len(resp.Attempts) != 2 || resp.Attempts[0].AgentID != "agent-old" || resp.Attempts[0].FailureReason != "connection reset" || resp.Attempts[1].ParentAttemptID != attempts[0].ID {
		t.Fatalf("attempt history missing execution evidence: %+v", resp.Attempts)
	}
	if resp.StatusDistribution["Done"] != 1 || resp.StatusDistribution["Failed"] != 0 {
		t.Fatalf("status distribution counted historical failures: %+v", resp.StatusDistribution)
	}
}

func TestBuildJobHelpers(t *testing.T) {
	if !isSupportedBuildTarget("linux", "arm64") || isSupportedBuildTarget("linux", "386") {
		t.Fatalf("unexpected linux build target validation")
	}
	if got := expectedBuildArtifact("windows", "amd64"); got != "argus-agent-windows-amd64.exe" {
		t.Fatalf("unexpected windows artifact name: %s", got)
	}
	if got := truncateBuildLog("abcdef", 3); got != "def" {
		t.Fatalf("unexpected truncated log: %s", got)
	}
	components, err := normalizeBuildComponents([]string{"server-ui", "argus-server", "argus-server"})
	if err != nil {
		t.Fatalf("normalize components: %v", err)
	}
	if strings.Join(components, ",") != "server-ui,argus-server" {
		t.Fatalf("unexpected normalized components: %+v", components)
	}
	artifacts := expectedBuildArtifacts([]string{"argus-agent", "server-ui"}, "linux", "amd64")
	if strings.Join(artifacts, ",") != "argus-agent-linux-amd64,server-ui-dist.tar.gz" {
		t.Fatalf("unexpected multi-component artifacts: %+v", artifacts)
	}
}

func TestCreateBuildJobIfIdleRejectsQueuedJob(t *testing.T) {
	setupAITestDB(t)

	first, err := createBuildJobIfIdle("linux", "amd64", false)
	if err != nil {
		t.Fatalf("first build job should be queued: %v", err)
	}
	if first.Status != "queued" {
		t.Fatalf("expected first job to be queued, got %q", first.Status)
	}

	if _, err := createBuildJobIfIdle("linux", "arm64", false); !errors.Is(err, errBuildAlreadyQueued) {
		t.Fatalf("expected duplicate queued job to be rejected, got %v", err)
	}
}

func TestCreateBuildJobIfIdleAllowsOnlyOneConcurrentJob(t *testing.T) {
	setupAITestDB(t)

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := createBuildJobIfIdle("linux", "amd64", false)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)

	successes := 0
	conflicts := 0
	for err := range errs {
		if err == nil {
			successes++
			continue
		}
		if errors.Is(err, errBuildAlreadyQueued) {
			conflicts++
			continue
		}
		t.Fatalf("unexpected create error: %v", err)
	}
	if successes != 1 || conflicts != 7 {
		t.Fatalf("expected 1 success and 7 conflicts, got %d success %d conflicts", successes, conflicts)
	}
}

func TestBuildJobLogsReturnsFullLog(t *testing.T) {
	setupAITestDB(t)
	job := db.BuildJob{Platform: "linux", Arch: "amd64", Status: "failed", LogTail: "tail", LogText: "full log"}
	if err := db.DB.Create(&job).Error; err != nil {
		t.Fatalf("seed build job: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/build/jobs/1/logs")
	ctx.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(job.ID))}}
	getBuildJobLogs(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected logs response, got %d", recorder.Code)
	}
	if recorder.Body.String() != "full log" {
		t.Fatalf("expected full log, got %q", recorder.Body.String())
	}
}

func TestCancelBuildJobMarksQueuedJobCanceled(t *testing.T) {
	setupAITestDB(t)
	job, err := createBuildJobIfIdle("linux", "amd64", false)
	if err != nil {
		t.Fatalf("seed queued job: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodPost, "/build/jobs/1/cancel")
	ctx.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(job.ID))}}
	cancelBuildJob(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected cancel response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var updated db.BuildJob
	if err := db.DB.First(&updated, job.ID).Error; err != nil {
		t.Fatalf("load updated job: %v", err)
	}
	if updated.Status != "canceled" || updated.Error == "" || updated.FinishedAt == nil {
		t.Fatalf("expected canceled job with finished metadata, got %+v", updated)
	}
}

func TestRetryBuildJobCreatesNewQueuedJob(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("build job fixture is a POSIX shell script; release builds run build.sh in Linux CI")
	}
	setupAITestDB(t)
	t.Chdir(t.TempDir())
	if err := os.WriteFile("build.sh", []byte("#!/bin/sh\nmkdir -p release\ntouch release/argus-agent-linux-amd64\n"), 0o755); err != nil {
		t.Fatalf("write build script: %v", err)
	}
	oldRunner := routerRuntime().Build.runner
	routerRuntime().Build.runner = func(uint) {}
	t.Cleanup(func() { routerRuntime().Build.runner = oldRunner })
	oldJob := db.BuildJob{Platform: "linux", Arch: "amd64", Status: "failed", Error: "boom"}
	if err := db.DB.Create(&oldJob).Error; err != nil {
		t.Fatalf("seed failed build job: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodPost, "/build/jobs/1/retry")
	ctx.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(oldJob.ID))}}
	retryBuildJob(ctx)

	if recorder.Code != http.StatusAccepted {
		t.Fatalf("expected retry response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var count int64
	if err := db.DB.Model(&db.BuildJob{}).Count(&count).Error; err != nil {
		t.Fatalf("count build jobs: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected retry to create a second build job, got %d", count)
	}
}

func TestRunBuildJobStoresFullLogAndArtifact(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("build job fixture is a POSIX shell script; release builds run build.sh in Linux CI")
	}
	setupAITestDB(t)
	t.Chdir(t.TempDir())
	if err := os.WriteFile("build.sh", []byte("#!/bin/sh\necho full-build-log\nmkdir -p release\ntouch release/argus-agent-linux-amd64\n"), 0o755); err != nil {
		t.Fatalf("write build script: %v", err)
	}
	job, err := createBuildJobIfIdle("linux", "amd64", false)
	if err != nil {
		t.Fatalf("seed queued job: %v", err)
	}

	runBuildJob(job.ID)

	var updated db.BuildJob
	if err := db.DB.First(&updated, job.ID).Error; err != nil {
		t.Fatalf("load updated job: %v", err)
	}
	if updated.Status != "success" || updated.Artifact != "argus-agent-linux-amd64" {
		t.Fatalf("expected successful build artifact, got %+v", updated)
	}
	if !strings.Contains(updated.LogText, "full-build-log") || !strings.Contains(updated.LogTail, "full-build-log") {
		t.Fatalf("expected full and tail logs to include build output, got log_text=%q log_tail=%q", updated.LogText, updated.LogTail)
	}
}

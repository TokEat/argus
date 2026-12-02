package api

import (
	"encoding/json"

	"net/http"
	"net/http/httptest"
	"os"

	"strings"

	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/db"

	"github.com/TokEat/argus/server/internal/scheduler"

	"github.com/gin-gonic/gin"
)

func TestPauseTaskMovesUnclaimedSubTasksToPaused(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "p1", TenantID: "default", OwnerUserID: "7", Name: "p1"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := store.Create(&db.RootTask{ID: "root-pause", TenantID: "default", ProjectID: "p1", Status: "Running"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	subTasks := []db.SubTask{
		{ID: "pending", TenantID: "default", ProjectID: "p1", RootTaskID: "root-pause", Status: "Pending", AgentID: "agent-old", StreamMsgID: "msg-old"},
		{ID: "dispatching", TenantID: "default", ProjectID: "p1", RootTaskID: "root-pause", Status: subTaskStatusDispatching},
		{ID: "recovered", TenantID: "default", ProjectID: "p1", RootTaskID: "root-pause", Status: "Recovered"},
		{ID: "running", TenantID: "default", ProjectID: "p1", RootTaskID: "root-pause", Status: "Running", AgentID: "agent-1"},
		{ID: "done", TenantID: "default", ProjectID: "p1", RootTaskID: "root-pause", Status: "DONE"},
	}
	if err := store.Create(&subTasks).Error; err != nil {
		t.Fatalf("seed subtasks: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/tasks/root-pause/pause", "operator", "7")
	ctx.Params = gin.Params{{Key: "id", Value: "root-pause"}}
	pauseTask(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected pause 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	var root db.RootTask
	if err := store.First(&root, "id = ?", "root-pause").Error; err != nil {
		t.Fatalf("load root: %v", err)
	}
	if root.Status != "Paused" {
		t.Fatalf("expected root to be Paused, got %s", root.Status)
	}
	for _, id := range []string{"pending", "dispatching", "recovered"} {
		var sub db.SubTask
		if err := store.First(&sub, "id = ?", id).Error; err != nil {
			t.Fatalf("load subtask %s: %v", id, err)
		}
		if sub.Status != "Paused" || sub.AgentID != "" || sub.StreamMsgID != "" {
			t.Fatalf("expected %s to be paused and unassigned, got %+v", id, sub)
		}
	}
	var running db.SubTask
	if err := store.First(&running, "id = ?", "running").Error; err != nil {
		t.Fatalf("load running subtask: %v", err)
	}
	if running.Status != "Running" || running.AgentID != "agent-1" {
		t.Fatalf("expected running subtask to remain running, got %+v", running)
	}
	var audit db.TaskAudit
	if err := store.Where("root_task_id = ? AND action = ?", "root-pause", "pause").First(&audit).Error; err != nil {
		t.Fatalf("load pause audit: %v", err)
	}
	if audit.OperatorID != "7" || audit.BeforeStatus != "Running" || audit.AfterStatus != "Paused" {
		t.Fatalf("unexpected pause audit: %+v", audit)
	}
}

func TestCancelTaskWritesStopAuditAndPersistsStoppingState(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "p-stop", TenantID: "default", OwnerUserID: "7", Name: "p-stop"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := store.Create(&db.RootTask{ID: "root-stop", TenantID: "default", ProjectID: "p-stop", Status: "Running"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	subs := []db.SubTask{
		{ID: "stop-pending", TenantID: "default", ProjectID: "p-stop", RootTaskID: "root-stop", Status: "Pending"},
		{ID: "stop-running", TenantID: "default", ProjectID: "p-stop", RootTaskID: "root-stop", Status: "Running", AgentID: "agent-1"},
	}
	if err := store.Create(&subs).Error; err != nil {
		t.Fatalf("seed subtasks: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/tasks/root-stop/cancel", "operator", "7")
	ctx.Params = gin.Params{{Key: "id", Value: "root-stop"}}
	cancelTask(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected stop 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var root db.RootTask
	if err := store.First(&root, "id = ?", "root-stop").Error; err != nil {
		t.Fatalf("load stopped root: %v", err)
	}
	if root.Status != "CancelPending" {
		t.Fatalf("expected root stopping state, got %+v", root)
	}
	var audit db.TaskAudit
	if err := store.Where("root_task_id = ? AND action = ?", "root-stop", "stop").First(&audit).Error; err != nil {
		t.Fatalf("load stop audit: %v", err)
	}
	if audit.OperatorID != "7" || audit.BeforeStatus != "Running" || audit.AfterStatus != "CancelPending" {
		t.Fatalf("unexpected stop audit: %+v", audit)
	}
}

func TestCancelTaskRejectsTerminalLegacyState(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "p1", TenantID: "default", OwnerUserID: "7", Name: "p1"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := store.Create(&db.RootTask{ID: "root-finished", TenantID: "default", ProjectID: "p1", Status: "FINISHED"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/tasks/root-finished/cancel", "operator", "7")
	ctx.Params = gin.Params{{Key: "id", Value: "root-finished"}}
	cancelTask(ctx)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected terminal task cancel to return 400, got %d (%s)", recorder.Code, recorder.Body.String())
	}
}

func TestResumeTaskOnlyReactivatesPausedSubTasks(t *testing.T) {
	store := setupAITestDB(t)
	oldQueue := routerRuntime().TaskQueue
	routerRuntime().TaskQueue = nil
	t.Cleanup(func() { routerRuntime().TaskQueue = oldQueue })
	if err := store.Create(&db.Project{ID: "p1", TenantID: "default", OwnerUserID: "7", Name: "p1"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := store.Create(&db.RootTask{ID: "root-resume", TenantID: "default", ProjectID: "p1", Status: "Paused"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	subTasks := []db.SubTask{
		{ID: "paused", TenantID: "default", ProjectID: "p1", RootTaskID: "root-resume", Status: "Paused"},
		{ID: "stale-pending", TenantID: "default", ProjectID: "p1", RootTaskID: "root-resume", Status: "Pending"},
		{ID: "running", TenantID: "default", ProjectID: "p1", RootTaskID: "root-resume", Status: "Running"},
	}
	if err := store.Create(&subTasks).Error; err != nil {
		t.Fatalf("seed subtasks: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/tasks/root-resume/resume", "operator", "7")
	ctx.Params = gin.Params{{Key: "id", Value: "root-resume"}}
	resumeTask(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected resume 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var paused db.SubTask
	if err := store.First(&paused, "id = ?", "paused").Error; err != nil {
		t.Fatalf("load paused subtask: %v", err)
	}
	if paused.Status != subTaskStatusDispatching {
		t.Fatalf("expected paused subtask to become Dispatching, got %+v", paused)
	}
	var stale db.SubTask
	if err := store.First(&stale, "id = ?", "stale-pending").Error; err != nil {
		t.Fatalf("load stale pending subtask: %v", err)
	}
	if stale.Status != "Pending" {
		t.Fatalf("expected stale pending subtask to remain Pending, got %+v", stale)
	}
	var root db.RootTask
	if err := store.First(&root, "id = ?", "root-resume").Error; err != nil {
		t.Fatalf("load root: %v", err)
	}
	if root.Status == "Paused" {
		t.Fatalf("expected root to leave Paused after resume, got %+v", root)
	}
	var audit db.TaskAudit
	if err := store.Where("root_task_id = ? AND action = ?", "root-resume", "resume").First(&audit).Error; err != nil {
		t.Fatalf("load resume audit: %v", err)
	}
	if audit.OperatorID != "7" || audit.BeforeStatus != "Paused" || audit.AfterStatus != "Queued" {
		t.Fatalf("unexpected resume audit: %+v", audit)
	}
}

func TestCustomRoleResolvesToBaseRole(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.CustomRole{
		TenantID: "tenant-a",
		Name:     "task-runner",
		Label:    "任务执行员",
		BaseRole: "operator",
	}).Error; err != nil {
		t.Fatalf("create custom role: %v", err)
	}
	if got := roleLevelForTenant("tenant-a", "task-runner"); got != roleHierarchy["operator"] {
		t.Fatalf("expected operator level, got %d", got)
	}
	if got := roleLevelForTenant("tenant-b", "task-runner"); got != roleHierarchy["viewer"] {
		t.Fatalf("expected unknown tenant custom role to fall back to viewer, got %d", got)
	}
	if role, ok := normalizeUserRoleForTenant("tenant-a", "task-runner"); !ok || role != "task-runner" {
		t.Fatalf("expected tenant custom role to be accepted, role=%q ok=%v", role, ok)
	}
	if _, ok := normalizeUserRoleForTenant("tenant-b", "task-runner"); ok {
		t.Fatalf("expected custom role from another tenant to be rejected")
	}
}

func TestRoleHandlersProtectBuiltinsAndAssignedRoles(t *testing.T) {
	store := setupAITestDB(t)
	ctx, recorder := newTenantContext(http.MethodPost, "/roles")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/roles", strings.NewReader(`{
		"name":"security-reviewer",
		"label":"安全观察员",
		"base_role":"viewer",
		"description":"review only"
	}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	createRole(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected create role ok, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	if role, ok := normalizeUserRoleForTenant("default", "security-reviewer"); !ok || role != "security-reviewer" {
		t.Fatalf("expected created custom role to be accepted, role=%q ok=%v", role, ok)
	}

	if err := store.Create(&db.User{TenantID: "default", Username: "reviewer", Role: "security-reviewer", Status: "active"}).Error; err != nil {
		t.Fatalf("assign role to user: %v", err)
	}

	ctx, recorder = newTenantContext(http.MethodDelete, "/roles/security-reviewer")
	ctx.Params = gin.Params{{Key: "name", Value: "security-reviewer"}}
	deleteRole(ctx)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("expected assigned role delete to conflict, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	ctx, recorder = newTenantContext(http.MethodDelete, "/roles/admin")
	ctx.Params = gin.Params{{Key: "name", Value: "admin"}}
	deleteRole(ctx)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected built-in delete to fail, got %d (%s)", recorder.Code, recorder.Body.String())
	}
}

func TestCreateTaskRejectsTenantQuotaExceeded(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "project-quota", TenantID: "default", OwnerUserID: "1", Status: "active"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := store.Create(&db.TenantQuota{TenantID: "default", MaxConcurrentTasks: 1, DailyTaskLimit: 10}).Error; err != nil {
		t.Fatalf("seed quota: %v", err)
	}
	if err := store.Create(&db.RootTask{ID: "active-task", TenantID: "default", ProjectID: "project-quota", Status: "Running", CreatedAt: time.Now()}).Error; err != nil {
		t.Fatalf("seed active task: %v", err)
	}

	oldQueue := routerRuntime().TaskQueue
	routerRuntime().TaskQueue = scheduler.NewTaskQueue("")
	t.Cleanup(func() { routerRuntime().TaskQueue = oldQueue })

	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/tasks", "operator", "1")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/tasks", strings.NewReader(`{
		"project_id":"project-quota",
		"name":"quota blocked",
		"targets":"https://example.com",
		"config":{},
		"priority":1
	}`))
	ctx.Request.Header.Set("Content-Type", "application/json")

	createTask(ctx)
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("expected quota rejection 429, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var rootCount int64
	store.Model(&db.RootTask{}).Where("tenant_id = ?", "default").Count(&rootCount)
	if rootCount != 1 {
		t.Fatalf("expected no new root task after quota rejection, got %d", rootCount)
	}
}

func TestListPocRulesFiltersMetadata(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.PocRule{
		TenantID:            "default",
		SourceFile:          "demo.yaml",
		Name:                "demo-poc",
		TargetProduct:       "DemoProduct",
		CVE:                 "CVE-2026-0003",
		CompatibilityStatus: "indexed",
		ExecutionClass:      db.PocExecutionClassVerification,
		RiskLevel:           db.PocRiskLevelHigh,
		Severity:            "high",
		Enabled:             true,
	}).Error; err != nil {
		t.Fatalf("seed poc rule: %v", err)
	}
	if err := store.Create(&db.PocRule{
		TenantID:            "default",
		SourceFile:          "other.yaml",
		Name:                "other-poc",
		TargetProduct:       "OtherProduct",
		CVE:                 "CVE-2026-9999",
		CompatibilityStatus: "unknown",
		ExecutionClass:      db.PocExecutionClassDetection,
		RiskLevel:           db.PocRiskLevelLow,
		Severity:            "low",
		Enabled:             true,
	}).Error; err != nil {
		t.Fatalf("seed other poc rule: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodGet, "/poc-rules?product=demo&cve=2026-0003&compatibility_status=indexed&execution_class=verification&risk_level=high", "viewer", "1")
	ctx.Request = httptest.NewRequest(http.MethodGet, "/poc-rules?product=demo&cve=2026-0003&compatibility_status=indexed&execution_class=verification&risk_level=high", nil)
	listPocRules(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var resp []pocRuleResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp) != 1 || resp[0].Name != "demo-poc" || resp[0].CVE != "CVE-2026-0003" {
		t.Fatalf("unexpected filtered poc rules: %+v", resp)
	}
	if resp[0].ExecutionClass != db.PocExecutionClassVerification || resp[0].RiskLevel != db.PocRiskLevelHigh || !resp[0].RequiresConfirmation || !resp[0].RequiresSecondConfirmation {
		t.Fatalf("unexpected POC execution governance response: %+v", resp[0])
	}
}

func TestRBACRequiresUserEXPAuthorization(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.User{
		ID:            1,
		TenantID:      "tenant-a",
		Username:      "authorized",
		Role:          "operator",
		Status:        "active",
		ExpAuthorized: true,
	}).Error; err != nil {
		t.Fatalf("create authorized user: %v", err)
	}
	if err := store.Create(&db.User{
		ID:            2,
		TenantID:      "tenant-a",
		Username:      "plain",
		Role:          "operator",
		Status:        "active",
		ExpAuthorized: false,
	}).Error; err != nil {
		t.Fatalf("create plain user: %v", err)
	}

	gin.SetMode(gin.TestMode)
	for _, tt := range []struct {
		name   string
		userID string
		want   int
	}{
		{name: "authorized user can view exp", userID: "1", want: http.StatusOK},
		{name: "unauthorized user is blocked", userID: "2", want: http.StatusForbidden},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := gin.New()
			r.Use(func(c *gin.Context) {
				c.Set("tenant", "tenant-a")
				c.Set("role", "operator")
				c.Set("user_id", tt.userID)
				c.Next()
			})
			r.Use(RBACMiddleware())
			r.GET("/api/v1/exps", func(c *gin.Context) {
				c.JSON(http.StatusOK, gin.H{"status": "ok"})
			})

			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/exps", nil)
			r.ServeHTTP(w, req)
			if w.Code != tt.want {
				t.Fatalf("expected status %d, got %d body=%s", tt.want, w.Code, w.Body.String())
			}
		})
	}
}

func TestNormalizeUserRoleAndStatus(t *testing.T) {
	if got, ok := normalizeUserRole(""); !ok || got != "viewer" {
		t.Fatalf("empty role should default to viewer, got %q ok=%v", got, ok)
	}
	if got, ok := normalizeUserRole("operator"); !ok || got != "operator" {
		t.Fatalf("operator role should be accepted, got %q ok=%v", got, ok)
	}
	if _, ok := normalizeUserRole("owner"); ok {
		t.Fatalf("unknown role should be rejected")
	}
	if got, ok := normalizeUserStatus("disabled"); !ok || got != "disabled" {
		t.Fatalf("disabled status should be accepted, got %q ok=%v", got, ok)
	}
	if _, ok := normalizeUserStatus("locked"); ok {
		t.Fatalf("unknown status should be rejected")
	}
}

func TestCurrentJWTSecretIsNotCompileTimeDefault(t *testing.T) {
	secret := string(currentJWTSecret())
	if secret == "" {
		t.Fatal("JWT secret must not be empty")
	}
	if secret == "P8-MUST-HAVE-SECRET-KEY" {
		t.Fatal("JWT secret must not use the compile-time default")
	}
	if os.Getenv("ARGUS_JWT_SECRET") == "" && len(secret) < 32 {
		t.Fatalf("ephemeral JWT secret too short: %d", len(secret))
	}
	if string(currentJWTSecret()) != secret {
		t.Fatal("JWT secret must be stable for the process lifetime")
	}
}

func TestValidateAgentSessionBindsTenantAndRejectsMismatch(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Node{
		TenantID:       "tenant-a",
		AgentID:        "agent-a",
		Token:          "session-token",
		Status:         "Alive",
		TokenExpiresAt: ptrTime(time.Now().Add(time.Hour)),
	}).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/agents/agent-a/commands", nil)
	c.Request.Header.Set("x-agent-id", "agent-a")
	c.Request.Header.Set("x-agent-token", "session-token")

	if !validateAgentSession(c) {
		t.Fatalf("expected valid agent session")
	}
	if got := c.GetString("tenant"); got != "tenant-a" {
		t.Fatalf("expected tenant-a, got %q", got)
	}
	if got := c.GetString("role"); got != agentSessionRole {
		t.Fatalf("expected agent session role %q, got %q", agentSessionRole, got)
	}
	if got, _ := c.Get("agent_internal"); got != true {
		t.Fatalf("expected agent_internal flag, got %#v", got)
	}

	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/agents/agent-b/commands", nil)
	c.Request.Header.Set("x-agent-id", "agent-a")
	c.Request.Header.Set("x-agent-token", "session-token")

	if validateAgentSession(c) {
		t.Fatalf("expected mismatched path agent id to be rejected")
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for agent mismatch, got %d", w.Code)
	}

	if err := store.Model(&db.Node{}).Where("agent_id = ?", "agent-a").Updates(map[string]interface{}{
		"status": "Offline",
		"token":  "session-token",
	}).Error; err != nil {
		t.Fatalf("mark node offline: %v", err)
	}
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/agents/agent-a/commands", nil)
	c.Request.Header.Set("x-agent-id", "agent-a")
	c.Request.Header.Set("x-agent-token", "session-token")
	if validateAgentSession(c) {
		t.Fatalf("expected offline agent session to be rejected")
	}

	if err := store.Model(&db.Node{}).Where("agent_id = ?", "agent-a").Updates(map[string]interface{}{
		"status":           "Alive",
		"token":            "expired-token",
		"token_expires_at": time.Now().Add(-time.Minute),
		"token_revoked_at": nil,
	}).Error; err != nil {
		t.Fatalf("expire token: %v", err)
	}
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/agents/agent-a/commands", nil)
	c.Request.Header.Set("x-agent-id", "agent-a")
	c.Request.Header.Set("x-agent-token", "expired-token")
	if ok := validateAgentSession(c); ok {
		t.Fatalf("expected expired agent session to be rejected")
	}

	if err := store.Model(&db.Node{}).Where("agent_id = ?", "agent-a").Updates(map[string]interface{}{
		"token":            "revoked-token",
		"token_expires_at": time.Now().Add(time.Hour),
		"token_revoked_at": time.Now(),
	}).Error; err != nil {
		t.Fatalf("revoke token: %v", err)
	}
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/agents/agent-a/commands", nil)
	c.Request.Header.Set("x-agent-id", "agent-a")
	c.Request.Header.Set("x-agent-token", "revoked-token")
	if ok := validateAgentSession(c); ok {
		t.Fatalf("expected revoked agent session to be rejected")
	}
}

func TestRBACMiddlewareLimitsAgentInternalSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tt := range []struct {
		name string
		path string
		want int
	}{
		{name: "commands allowed", path: "/api/v1/agents/agent-a/commands", want: http.StatusOK},
		{name: "admin users blocked", path: "/api/v1/users", want: http.StatusForbidden},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := gin.New()
			r.Use(func(c *gin.Context) {
				c.Set("tenant", "tenant-a")
				c.Set("role", agentSessionRole)
				c.Set("agent_internal", true)
				c.Next()
			})
			r.Use(RBACMiddleware())
			r.GET(tt.path, func(c *gin.Context) {
				c.JSON(http.StatusOK, gin.H{"status": "ok"})
			})
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			r.ServeHTTP(w, req)
			if w.Code != tt.want {
				t.Fatalf("expected status %d, got %d body=%s", tt.want, w.Code, w.Body.String())
			}
		})
	}
}

func TestParseAgentSelectorRejectsNestedValues(t *testing.T) {
	if _, err := parseAgentSelector(json.RawMessage(`{"cloud":"aliyun","region":"cn-hangzhou"}`)); err != nil {
		t.Fatalf("expected flat selector to pass: %v", err)
	}
	if _, err := parseAgentSelector(json.RawMessage(`{"cloud":{"provider":"aliyun"}}`)); err == nil {
		t.Fatalf("expected nested selector to fail")
	}
}

func TestPreviewTaskSelectorUsesEffectiveTargetType(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "project-1", TenantID: "tenant-a", Status: "active"}).Error; err != nil {
		t.Fatalf("create project: %v", err)
	}
	if err := store.Create(&db.Node{
		TenantID:     "tenant-a",
		AgentID:      "agent-url",
		Status:       "Alive",
		Tags:         `{"cloud":"aliyun","target_type":"url"}`,
		Capacity:     3,
		RunningTasks: 1,
	}).Error; err != nil {
		t.Fatalf("create matching node: %v", err)
	}
	if err := store.Create(&db.Node{
		TenantID: "tenant-a",
		AgentID:  "agent-ip",
		Status:   "Alive",
		Tags:     `{"cloud":"aliyun","target_type":"ip"}`,
		Capacity: 3,
	}).Error; err != nil {
		t.Fatalf("create mismatching node: %v", err)
	}

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set("tenant", "tenant-a")
	c.Set("role", "admin")
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/tasks/preview-selector", strings.NewReader(`{
		"project_id":"project-1",
		"targets":"https://example.com",
		"config":{},
		"agent_selector":{"cloud":"aliyun"}
	}`))
	c.Request.Header.Set("Content-Type", "application/json")

	previewTaskSelector(c)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		MatchedNodes   int                 `json:"matched_nodes"`
		AvailableSlots int                 `json:"available_slots"`
		Selectors      []map[string]string `json:"effective_selectors"`
		Groups         []struct {
			TargetType     string            `json:"target_type"`
			TargetCount    int               `json:"target_count"`
			MatchedNodes   int               `json:"matched_nodes"`
			AvailableSlots int               `json:"available_slots"`
			Selector       map[string]string `json:"selector"`
			Reasons        []string          `json:"reasons"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode preview response: %v", err)
	}
	if resp.MatchedNodes != 1 || resp.AvailableSlots != 2 {
		t.Fatalf("expected one URL-capable node with two free slots, got %+v", resp)
	}
	if len(resp.Selectors) != 1 || resp.Selectors[0]["target_type"] != "url" || resp.Selectors[0]["cloud"] != "aliyun" {
		t.Fatalf("expected effective selector to include user selector and target_type=url, got %+v", resp.Selectors)
	}
	if len(resp.Groups) != 1 || resp.Groups[0].TargetType != "url" || resp.Groups[0].MatchedNodes != 1 || resp.Groups[0].AvailableSlots != 2 {
		t.Fatalf("expected grouped url preview with one node and two slots, got %+v", resp.Groups)
	}

	if err := store.Create(&db.Node{
		TenantID: "tenant-a",
		AgentID:  "agent-region",
		Status:   "Alive",
		Tags:     `{"cloud":"aliyun","target_type":"url","region":"cn-hangzhou"}`,
		Capacity: 1,
	}).Error; err != nil {
		t.Fatalf("create rules matching node: %v", err)
	}
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	c.Set("tenant", "tenant-a")
	c.Set("role", "admin")
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/tasks/preview-selector", strings.NewReader(`{
		"project_id":"project-1",
		"targets":"https://example.com",
		"config":{},
		"agent_selector":{"cloud":"aliyun"},
		"agent_selector_rules":{"match":{"region":["cn-hangzhou","cn-shanghai"]},"not_match":{"cloud":"tencent"}}
	}`))
	c.Request.Header.Set("Content-Type", "application/json")

	previewTaskSelector(c)
	if w.Code != http.StatusOK {
		t.Fatalf("expected rules preview status 200, got %d body=%s", w.Code, w.Body.String())
	}
	resp = struct {
		MatchedNodes   int                 `json:"matched_nodes"`
		AvailableSlots int                 `json:"available_slots"`
		Selectors      []map[string]string `json:"effective_selectors"`
		Groups         []struct {
			TargetType     string            `json:"target_type"`
			TargetCount    int               `json:"target_count"`
			MatchedNodes   int               `json:"matched_nodes"`
			AvailableSlots int               `json:"available_slots"`
			Selector       map[string]string `json:"selector"`
			Reasons        []string          `json:"reasons"`
		} `json:"groups"`
	}{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode rules preview response: %v", err)
	}
	if resp.MatchedNodes != 1 || resp.AvailableSlots != 1 {
		t.Fatalf("expected selector rules to narrow matching nodes to one free slot, got %+v", resp)
	}
}

func TestValidateTargetsReturnsValidAndInvalidEntries(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/tasks/validate-targets", strings.NewReader(`{
		"targets":"http://127.0.0.1:18080\ninvalid target",
		"config":{}
	}`))
	c.Request.Header.Set("Content-Type", "application/json")

	validateTargets(c)
	if w.Code != http.StatusOK {
		t.Fatalf("validate targets status = %d, body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Valid   []string          `json:"valid"`
		Invalid []invalidTarget   `json:"invalid"`
		Summary taskTargetSummary `json:"summary"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode validate response: %v", err)
	}
	if len(resp.Valid) != 1 || resp.Valid[0] != "http://127.0.0.1:18080" || len(resp.Invalid) != 1 {
		t.Fatalf("unexpected validate response: %+v", resp)
	}
	if resp.Summary.Total != 2 || resp.Summary.URLs != 1 {
		t.Fatalf("unexpected validate summary: %+v", resp.Summary)
	}
}

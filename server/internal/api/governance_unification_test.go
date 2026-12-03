package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

func TestRetryTaskInvalidIdempotencyKeyReturnsCanonicalCode(t *testing.T) {
	setupSecurityGovernanceTestDB(t)
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Params = gin.Params{{Key: "id", Value: "task-1"}}
	ctx.Request = httptest.NewRequest(http.MethodPost, "/api/v1/tasks/task-1/retry", nil)
	ctx.Request.Header.Set("Idempotency-Key", "invalid key with spaces")
	ctx.Set("tenant", "default")
	ctx.Set("role", "operator")
	ctx.Set("user_id", "u1")

	retryTask(ctx)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["code"] != "invalid_idempotency_key" {
		t.Fatalf("expected code=invalid_idempotency_key, got %#v", body)
	}
}

func TestUnifiedWorkflowGovernancePreservesRiskLevelAndRecordsAudit(t *testing.T) {
	store := setupSecurityGovernanceTestDB(t)
	if err := store.AutoMigrate(&db.Arsenal{}, &db.ArsenalEvent{}, &db.RuleCatalogBootstrap{}, &db.FingerprintRule{}, &db.WorkflowProductSummary{}, &db.ActiveFingerprintRule{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	initialYAML := "DemoProduct:\n  type:\n    - root\n  pocs:\n    - demo.yaml\n  risk_level: high\n"
	seed := db.Arsenal{
		ID:       db.BuildTenantArsenalID("default", "workflow", "workflow.yaml"),
		TenantID: "default",
		Type:     "workflow",
		FileName: "workflow.yaml",
		Content:  initialYAML,
		Hash:     "initial-hash",
		Version:  1,
		State:    "Approved",
	}
	if err := store.Create(&seed).Error; err != nil {
		t.Fatalf("seed workflow arsenal: %v", err)
	}
	poc := db.Arsenal{
		ID:       db.BuildTenantArsenalID("default", "poc", "demo.yaml"),
		TenantID: "default",
		Type:     "poc",
		FileName: "demo.yaml",
		Content:  "id: demo\ninfo:\n  name: Demo\n  severity: high\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n",
		Hash:     "poc-hash",
		Version:  1,
		State:    "Approved",
	}
	if err := store.Create(&poc).Error; err != nil {
		t.Fatalf("seed poc arsenal: %v", err)
	}

	if _, err := executeUpsertWorkflowDraftByActor("default", "u-gov", map[string]interface{}{
		"product": "DemoProduct",
		"type":    []string{"root", "dir"},
		"pocs":    []string{"demo.yaml"},
	}); err != nil {
		t.Fatalf("executeUpsertWorkflowDraftByActor: %v", err)
	}

	updated, err := db.FindTenantArsenalByTypeAndFile("default", "workflow", "workflow.yaml")
	if err != nil {
		t.Fatalf("load updated workflow: %v", err)
	}
	if updated.PreviousHash != "initial-hash" || updated.Version != 2 {
		t.Fatalf("expected PreviousHash=initial-hash and Version=2, got %+v", updated)
	}
	var parsed map[string]WorkflowEntry
	if err := yaml.Unmarshal([]byte(updated.Content), &parsed); err != nil {
		t.Fatalf("unmarshal updated workflow: %v", err)
	}
	if parsed["DemoProduct"].RiskLevel != "high" {
		t.Fatalf("expected RiskLevel=high to be preserved, got %+v", parsed["DemoProduct"])
	}

	var eventCount int64
	store.Model(&db.ArsenalEvent{}).Where("tenant_id = ? AND artifact_id = ? AND action = ?", "default", updated.ID, "saved").Count(&eventCount)
	if eventCount != 1 {
		t.Fatalf("expected 1 ArsenalEvent audit row, got %d", eventCount)
	}
}

func TestNormalizeRouterDependenciesReadsYakshaURLEnv(t *testing.T) {
	t.Setenv("ARGUS_YAKSHA_URL", "http://yaksha.internal:18790/")
	deps := normalizeRouterDependencies(RouterDependencies{ObjectStorageRoot: t.TempDir()})
	if deps.YakshaURL != "http://yaksha.internal:18790" {
		t.Fatalf("expected normalized YakshaURL from env, got %q", deps.YakshaURL)
	}
	if strings.Contains(deps.YakshaURL, "127.0.0.1") {
		t.Fatalf("unexpected loopback fallback: %q", deps.YakshaURL)
	}
}

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/golang-jwt/jwt/v5"
	"gorm.io/gorm"
)

func setupSecurityGovernanceTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	prevDB := db.DB
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()))
	store, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := store.AutoMigrate(
		&db.Project{}, &db.ProjectMember{}, &db.Asset{}, &db.RootTask{}, &db.SubTask{},
		&db.Vulnerability{}, &db.FingerprintHit{}, &db.FingerprintRule{}, &db.ActiveFingerprintRule{}, &db.DirRule{}, &db.PocRule{}, &db.WorkflowRule{},
		&db.Arsenal{}, &db.ArsenalEvent{}, &db.RuleCatalogBootstrap{},
		&db.AIToolInvocation{}, &db.CustomRole{}, &db.TenantMCPSettings{}, &db.OAuthTenantClientBlock{},
	); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	db.DB = store
	t.Cleanup(func() { db.DB = prevDB })
	return store
}

func TestCopilotToolsEnforceProjectScopeAndPersistRedactedInvocations(t *testing.T) {
	store := setupSecurityGovernanceTestDB(t)

	now := time.Now().UTC()
	for _, row := range []interface{}{
		&db.Project{ID: "proj-allowed", TenantID: "t1", Name: "Allowed", OwnerUserID: "u-op", CreatedAt: now, UpdatedAt: now},
		&db.Project{ID: "proj-secret", TenantID: "t1", Name: "Secret", OwnerUserID: "u-other", CreatedAt: now, UpdatedAt: now},
		&db.Asset{TenantID: "t1", ProjectID: "proj-allowed", Target: "allowed.example.test", Protocol: "https", Port: 443, Status: "alive"},
		&db.Asset{TenantID: "t1", ProjectID: "proj-secret", Target: "secret.example.test", Protocol: "https", Port: 443, Status: "alive"},
		&db.RootTask{ID: "task-allowed", TenantID: "t1", ProjectID: "proj-allowed", Name: "Allowed Scan", Status: "DONE", CreatedAt: now},
		&db.RootTask{ID: "task-secret", TenantID: "t1", ProjectID: "proj-secret", Name: "Secret Scan", Status: "DONE", CreatedAt: now.Add(time.Minute)},
		&db.Vulnerability{TenantID: "t1", ProjectID: "proj-allowed", RootTaskID: "task-allowed", Target: "https://allowed.example.test", Plugin: "demo", Severity: "high"},
		&db.Vulnerability{TenantID: "t1", ProjectID: "proj-secret", RootTaskID: "task-secret", Target: "https://secret.example.test", Plugin: "secret-poc", Severity: "critical"},
		&db.FingerprintHit{TenantID: "t1", ProjectID: "proj-allowed", Target: "https://allowed.example.test", ProductName: "AllowedCMS"},
		&db.FingerprintHit{TenantID: "t1", ProjectID: "proj-secret", Target: "https://secret.example.test", ProductName: "SecretERP"},
	} {
		if err := store.Create(row).Error; err != nil {
			t.Fatalf("seed row: %v", err)
		}
	}

	gin.SetMode(gin.TestMode)
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest(http.MethodPost, "/api/v1/ai/chat", nil)
	ctx.Set("tenant", "t1")
	ctx.Set("role", "operator")
	ctx.Set("user_id", "u-op")

	scope := newCopilotToolScope(ctx, "assets")
	if scope.IsAdmin || len(scope.ProjectIDs) != 1 || scope.ProjectIDs[0] != "proj-allowed" {
		t.Fatalf("unexpected copilot scope: %+v", scope)
	}

	searchTool := wrapAuditedCopilotTool(scope, &SearchAssetsTool{TenantID: "t1", Scope: scope})
	searchRes, err := searchTool.Execute(context.Background(), json.RawMessage(`{"query":"example.test","api_key":"top-secret-token"}`))
	if err != nil {
		t.Fatalf("search tool execute: %v", err)
	}
	resMap := searchRes.(map[string]interface{})
	if resMap["total"].(int64) != 1 {
		t.Fatalf("expected only 1 accessible project asset, got %#v", resMap)
	}

	insightTool := wrapAuditedCopilotTool(scope, &GetTaskInsightTool{TenantID: "t1", Scope: scope})
	if _, err := insightTool.Execute(context.Background(), json.RawMessage(`{"task_id":"task-secret"}`)); err == nil {
		t.Fatal("expected restricted operator to be denied insight into task-secret")
	}

	vulnTool := wrapAuditedCopilotTool(scope, &ExplainVulnerabilityTool{TenantID: "t1", Scope: scope})
	vulnRes, err := vulnTool.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("vuln tool execute: %v", err)
	}
	if vulnRes.(map[string]interface{})["total"].(int64) != 1 {
		t.Fatalf("expected only 1 accessible vulnerability, got %#v", vulnRes)
	}

	dictTool := wrapAuditedCopilotTool(scope, &SuggestDictionaryStrategyTool{TenantID: "t1", Scope: scope})
	dictRes, err := dictTool.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("dict tool execute: %v", err)
	}
	products := dictRes.(map[string]interface{})["fingerprint_products"].([]string)
	if len(products) != 1 || products[0] != "AllowedCMS" {
		t.Fatalf("expected only AllowedCMS fingerprint product, got %v", products)
	}

	wfRecTool := wrapAuditedCopilotTool(scope, &RecommendWorkflowRulesTool{TenantID: "t1", Scope: scope})
	wfRecRes, err := wfRecTool.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("workflow recommend execute: %v", err)
	}
	wfProducts := wfRecRes.(map[string]interface{})["products"].([]string)
	if len(wfProducts) != 1 || wfProducts[0] != "AllowedCMS" {
		t.Fatalf("RecommendWorkflowRulesTool leaked unauthorized fingerprint products: %v", wfProducts)
	}

	linksRec := httptest.NewRecorder()
	linksCtx, _ := gin.CreateTestContext(linksRec)
	linksCtx.Request = httptest.NewRequest(http.MethodPost, "/api/v1/mcp/tools/rule/context", nil)
	linksCtx.Set("tenant", "t1")
	linksCtx.Set("role", "operator")
	linksCtx.Set("user_id", "u-op")
	mcpContextWorkflowLinks(linksCtx, "t1", "", "", 10)
	if linksRec.Code != http.StatusOK || strings.Contains(linksRec.Body.String(), "SecretERP") || strings.Contains(linksRec.Body.String(), "secret.example.test") {
		t.Fatalf("mcpContextWorkflowLinks leaked unauthorized project hits: code=%d body=%s", linksRec.Code, linksRec.Body.String())
	}

	var invocations []db.AIToolInvocation
	if err := store.Order("id asc").Find(&invocations).Error; err != nil {
		t.Fatalf("query tool invocations: %v", err)
	}
	if len(invocations) != 5 {
		t.Fatalf("expected 5 persisted AIToolInvocation audit rows, got %d", len(invocations))
	}
	if strings.Contains(invocations[0].ArgsSummary, "top-secret-token") {
		t.Fatalf("expected sensitive argument to be redacted in ArgsSummary: %s", invocations[0].ArgsSummary)
	}
	if invocations[1].Status != "error" {
		t.Fatalf("expected unauthorized task insight invocation status=error, got %+v", invocations[1])
	}
}

func TestTenantMiddlewareBlocksRevokedMCPTokenAndFailsClosedOnMissingRole(t *testing.T) {
	store := setupSecurityGovernanceTestDB(t)
	previous := *routerRuntime()
	t.Cleanup(func() { ConfigureRouterDependencies(previous) })
	router := NewRouter(RouterDependencies{
		PublicBaseURL:     "http://mcp.example",
		ObjectStorageRoot: t.TempDir(),
	})

	revokedNow := time.Now().UTC()
	if err := store.Create(&db.OAuthTenantClientBlock{
		TenantID:  "default",
		ClientID:  "mcp-client-revoked",
		BlockedAt: revokedNow,
		ActorID:   "admin",
	}).Error; err != nil {
		t.Fatalf("seed revoked oauth client: %v", err)
	}

	mcpToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"tenant_id": "default",
		"role":      "admin",
		"user_id":   "1",
		"client_id": "mcp-client-revoked",
		"aud":       mcpResourceURI(),
		"exp":       time.Now().Add(time.Hour).Unix(),
	}).SignedString(currentJWTSecret())
	if err != nil {
		t.Fatalf("sign mcp token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	req.Header.Set("Authorization", "Bearer "+mcpToken)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked MCP OAuth token must be rejected on /api/v1/*, got %d body=%s", rec.Code, rec.Body.String())
	}

	rolelessToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"tenant_id": "default",
		"user_id":   "9",
		"exp":       time.Now().Add(time.Hour).Unix(),
	}).SignedString(currentJWTSecret())
	if err != nil {
		t.Fatalf("sign roleless token: %v", err)
	}

	writeReq := httptest.NewRequest(http.MethodPost, "/api/v1/projects", strings.NewReader(`{"name":"should-deny"}`))
	writeReq.Header.Set("Content-Type", "application/json")
	writeReq.Header.Set("Authorization", "Bearer "+rolelessToken)
	writeRec := httptest.NewRecorder()
	router.ServeHTTP(writeRec, writeReq)
	if writeRec.Code != http.StatusForbidden {
		t.Fatalf("missing role claim must fail closed to viewer (403 on POST /projects), got %d", writeRec.Code)
	}
}

func TestCustomAdminBaseRoleAndRBACRouteMatrixDeterminism(t *testing.T) {
	store := setupSecurityGovernanceTestDB(t)
	if err := store.Create(&db.CustomRole{
		TenantID:    "t1",
		Name:        "sec-lead",
		BaseRole:    "admin",
		Permissions: `["GET:/projects"]`,
	}).Error; err != nil {
		t.Fatalf("seed custom role: %v", err)
	}

	gin.SetMode(gin.TestMode)
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	ctx.Set("tenant", "t1")
	ctx.Set("role", "sec-lead")
	ctx.Set("user_id", "42")
	if !currentUserIsAdmin(ctx) {
		t.Fatal("expected custom role with BaseRole=admin to satisfy currentUserIsAdmin")
	}

	checks := map[string]string{
		"GET:/api/v1/vulns/123":                                     "viewer",
		"GET:/api/v1/vulns/123/lineage":                             "viewer",
		"GET:/api/v1/vulns/123/ai-review":                           "viewer",
		"POST:/api/v1/vulns/123/ai-review":                          "operator",
		"PATCH:/api/v1/vulns/123/ai-review":                         "operator",
		"GET:/api/v1/assets/123/lineage":                            "viewer",
		"GET:/api/v1/fingerprints/123/lineage":                      "viewer",
		"GET:/api/v1/crawl-site-candidates":                         "viewer",
		"GET:/api/v1/sensitive-findings":                            "viewer",
		"GET:/api/v1/projects/p1/subdomain-dictionaries":            "viewer",
		"POST:/api/v1/projects/p1/subdomain-dictionaries":           "operator",
		"DELETE:/api/v1/projects/p1/subdomain-dictionaries/d1":      "operator",
		"GET:/api/v1/ai/tool-invocations":                           "operator",
		"GET:/api/v1/sentinel/events":                               "admin",
		"POST:/api/v1/sentinel/events/1/execute":                    "admin",
		"POST:/api/v1/sentinel/events/1/dismiss":                    "admin",
		"GET:/api/v1/sentinel/config":                               "admin",
		"PUT:/api/v1/sentinel/config":                               "admin",
	}
	for i := 0; i < 50; i++ {
		for spec, want := range checks {
			parts := strings.SplitN(spec, ":", 2)
			if got := matchPermission(parts[0], parts[1]); got != want {
				t.Fatalf("iteration %d matchPermission(%s, %s) = %q, want %q", i, parts[0], parts[1], got, want)
			}
		}
	}
}

func TestMCPRuleSavePersistsActorIDInArsenalEvents(t *testing.T) {
	store := setupSecurityGovernanceTestDB(t)
	gin.SetMode(gin.TestMode)

	bodies := []string{
		`{"rule_type":"finger","product_name":"DemoCMS","rules":["title=\"DemoCMS\""]}`,
		`{"rule_type":"dir","product_name":"DemoCMS","paths":["/admin/login"]}`,
		`{"rule_type":"workflow","product_name":"DemoCMS","workflow_types":["root"],"workflow_pocs":["demo-detect.yaml"]}`,
		"{\"rule_type\":\"poc\",\"file_name\":\"demo-detect.yaml\",\"content\":\"id: demo-detect\\ninfo:\\n  name: Demo Detect\\n  author: argus\\n  severity: info\\nhttp:\\n  - method: GET\\n    path:\\n      - '{{BaseURL}}/'\\n    matchers:\\n      - type: status\\n        status:\\n          - 200\\n\"}",
	}

	for _, body := range bodies {
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/api/v1/mcp/tools/rule/save", strings.NewReader(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		ctx.Set("tenant", "t1")
		ctx.Set("role", "operator")
		ctx.Set("user_id", "op-42")
		mcpRuleSave(ctx)
		if rec.Code != http.StatusOK {
			t.Fatalf("mcpRuleSave(%s) status=%d body=%s", body, rec.Code, rec.Body.String())
		}
	}

	var events []db.ArsenalEvent
	if err := store.Order("id asc").Find(&events).Error; err != nil {
		t.Fatalf("query arsenal events: %v", err)
	}
	if len(events) != 4 {
		t.Fatalf("expected 4 ArsenalEvent rows, got %d", len(events))
	}
	for _, ev := range events {
		if ev.ActorID != "op-42" {
			t.Fatalf("expected ArsenalEvent.ActorID = op-42, got %+v", ev)
		}
	}
}

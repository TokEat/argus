package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TokEat/argus/server/internal/db"

	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"github.com/gin-gonic/gin"

	"google.golang.org/grpc/metadata"
)

type fakeSubscribeStream struct {
	sent   []*pb.TaskNotify
	sentCh chan *pb.TaskNotify
}

func (s *fakeSubscribeStream) Recv() (*pb.AgentSignal, error) { return nil, io.EOF }
func (s *fakeSubscribeStream) Send(msg *pb.TaskNotify) error {
	if s.sentCh != nil {
		s.sentCh <- msg
	} else {
		s.sent = append(s.sent, msg)
	}
	return nil
}
func (s *fakeSubscribeStream) SetHeader(metadata.MD) error  { return nil }
func (s *fakeSubscribeStream) SendHeader(metadata.MD) error { return nil }
func (s *fakeSubscribeStream) SetTrailer(metadata.MD)       {}
func (s *fakeSubscribeStream) Context() context.Context     { return context.Background() }
func (s *fakeSubscribeStream) SendMsg(interface{}) error    { return nil }
func (s *fakeSubscribeStream) RecvMsg(interface{}) error    { return io.EOF }

func TestMCPRuleSaveFingerprintDraftDoesNotPublish(t *testing.T) {
	store := setupAITestDB(t)
	oldContent := "# keep-me\nExistingProduct:\n    - body=\"old\"\nZedLast:\n    - title=\"z\"\n"
	if err := store.Create(&db.Arsenal{
		ID:       db.BuildTenantArsenalID("default", "finger", "finger.yaml"),
		TenantID: "default",
		Type:     "finger",
		FileName: "finger.yaml",
		Content:  oldContent,
		Hash:     "old-hash",
		Version:  1,
		State:    "Approved",
	}).Error; err != nil {
		t.Fatalf("seed finger arsenal: %v", err)
	}

	body := `{"rule_type":"fingerprint","product_name":"ArgusMCP","rules":["body=\"ArgusMCPFingerprint\""]}`
	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/save", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/save", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	mcpRuleSave(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp["rule_type"] != "fingerprint" || resp["file_name"] != "finger.yaml" || resp["state"] != "Draft" {
		t.Fatalf("unexpected save response: %#v", resp)
	}
	if resp["hash"] == "" || int(resp["version"].(float64)) != 2 {
		t.Fatalf("expected hash and incremented version, got %#v", resp)
	}
	var arsenal db.Arsenal
	if err := store.Where("tenant_id = ? AND type = ? AND file_name = ?", "default", "finger", "finger.yaml").First(&arsenal).Error; err != nil {
		t.Fatalf("load finger arsenal: %v", err)
	}
	if arsenal.State != "Draft" || arsenal.PreviousHash != "old-hash" || !strings.Contains(arsenal.Content, "ArgusMCP") {
		t.Fatalf("unexpected finger arsenal: %+v", arsenal)
	}
	existingIdx := strings.Index(arsenal.Content, "ExistingProduct:")
	zedIdx := strings.Index(arsenal.Content, "ZedLast:")
	newIdx := strings.Index(arsenal.Content, "ArgusMCP:")
	if existingIdx < 0 || zedIdx < 0 || newIdx < 0 || !(existingIdx < zedIdx && zedIdx < newIdx) {
		t.Fatalf("fingerprint save remashaled the dictionary:\n%s", arsenal.Content)
	}
	if !strings.Contains(arsenal.Content, "# keep-me") {
		t.Fatalf("fingerprint save dropped comments:\n%s", arsenal.Content)
	}
	var rule db.FingerprintRule
	if err := store.Where("tenant_id = ? AND product_name = ?", "default", "ArgusMCP").First(&rule).Error; err != nil {
		t.Fatalf("expected synced draft fingerprint rule: %v", err)
	}
	if rule.Enabled || rule.State != "Draft" {
		t.Fatalf("draft fingerprint rule should not be enabled: %+v", rule)
	}
}

func TestMCPContextSelfDescribingResourcesAndQuickstart(t *testing.T) {
	setupAITestDB(t)
	for _, tc := range []struct {
		name string
		body string
		want []string
	}{
		{
			name: "help",
			body: `{"action":"help"}`,
			want: []string{"source-less MCP client", "argus://dir/spec", "info.author", "rule_get", "coverage", "string array"},
		},
		{
			name: "resources",
			body: `{"action":"resources"}`,
			want: []string{"argus://argus-mcp/quickstart", "argus://fingerprint/spec", "argus://dir/spec", "argus://workflow/spec", "recommended_reading_order"},
		},
		{
			name: "quickstart",
			body: `{"action":"quickstart"}`,
			want: []string{"debug", "save", "publish", "argus_debug_"},
		},
		{
			name: "lifecycle",
			body: `{"action":"lifecycle_policy"}`,
			want: []string{"test_only", "production_candidate", "approved_reusable", "cleanup is situational"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/context", "operator", "9")
			ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/context", strings.NewReader(tc.body))
			ctx.Request.Header.Set("Content-Type", "application/json")

			mcpRuleContext(ctx)

			if recorder.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
			}
			for _, want := range tc.want {
				if !strings.Contains(recorder.Body.String(), want) {
					t.Fatalf("context response missing %q: %s", want, recorder.Body.String())
				}
			}
		})
	}
}

func TestMCPResourceEndpointsReturnSelfDescribingDocs(t *testing.T) {
	setupAITestDB(t)
	for _, tc := range []struct {
		name    string
		handler func(*gin.Context)
		wantURI string
		want    []string
	}{
		{name: "quickstart", handler: mcpArgusMCPQuickstart, wantURI: "argus://argus-mcp/quickstart", want: []string{"argus_debug_", "argus_save_", "argus_rule_apply"}},
		{name: "tool guide", handler: mcpArgusMCPToolGuide, wantURI: "argus://argus-mcp/tool-guide", want: []string{"coverage", "include_content", "name array"}},
		{name: "fingerprint spec", handler: mcpFingerprintSpec, wantURI: "argus://fingerprint/spec", want: []string{"body=", "product_name"}},
		{name: "dir spec", handler: mcpDirSpec, wantURI: "argus://dir/spec", want: []string{"rule_type: dir", "paths"}},
		{name: "dir template", handler: mcpDirTemplate, wantURI: "argus://dir/template", want: []string{"ExampleProduct", "/admin"}},
		{name: "behavior probe spec", handler: mcpBehaviorProbeSpec, wantURI: "argus://behavior-probe/spec", want: []string{"active-fingerprint", "argus-behavior-kind", "ordinary HTTP response", "risk_confirmed", "HTTP/HTTPS"}},
		{name: "behavior probe template", handler: mcpBehaviorProbeTemplate, wantURI: "argus://behavior-probe/template", want: []string{"example-product-detect", "Example-Product", "argus-behavior-kind", "{{randstr}}"}},
		{name: "poc spec", handler: mcpPOCSpec, wantURI: "argus://poc/spec", want: []string{"id:", "requests:", "matchers:"}},
		{name: "workflow spec", handler: mcpWorkflowSpec, wantURI: "argus://workflow/spec", want: []string{"root", "workflow_pocs", "General-Poc-*", "general POC workflow"}},
		{name: "full chain example", handler: mcpFullChainExample, wantURI: "argus://examples/fingerprint-poc-workflow", want: []string{"fingerprint", "rule_get", "test_only"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, recorder := newTenantContextWithRole(http.MethodGet, "/mcp/resources", "operator", "9")
			ctx.Request = httptest.NewRequest(http.MethodGet, "/mcp/resources", nil)

			tc.handler(ctx)

			if recorder.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
			}
			if !strings.Contains(recorder.Body.String(), tc.wantURI) {
				t.Fatalf("resource response missing URI %q: %s", tc.wantURI, recorder.Body.String())
			}
			for _, want := range tc.want {
				if !strings.Contains(recorder.Body.String(), want) {
					t.Fatalf("resource response missing %q: %s", want, recorder.Body.String())
				}
			}
		})
	}
}

func TestMCPBehaviorProbeDraftPublishAndDeprecate(t *testing.T) {
	store := setupAITestDB(t)
	content := `id: mcp-behavior
info:
  name: MCP Behavior Probe
  severity: info
  metadata:
    argus-rule-kind: active-fingerprint
    argus-product: MCP-Product
    argus-behavior-kind: header
    max-request: 1
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    headers:
      X-Argus-Probe: "{{randstr}}"
    matchers:
      - type: status
        status: [200]
`
	saveBody, err := json.Marshal(map[string]interface{}{
		"rule_type": "behavior_probe", "file_name": "mcp-behavior.yaml", "content": content,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/save", "operator", "operator-1")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/save", bytes.NewReader(saveBody))
	ctx.Request.Header.Set("Content-Type", "application/json")
	mcpRuleSave(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("save behavior probe: %d (%s)", recorder.Code, recorder.Body.String())
	}
	var saved map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved["state"] != "Draft" || saved["rule_type"] != "behavior_probe" {
		t.Fatalf("unexpected behavior draft response: %#v", saved)
	}

	apply := func(action, role string) *httptest.ResponseRecorder {
		t.Helper()
		body, marshalErr := json.Marshal(map[string]interface{}{
			"action": action, "rule_type": "behavior_probe", "file_name": "mcp-behavior.yaml",
			"artifact_id": saved["artifact_id"], "hash": saved["hash"], "version": saved["version"],
		})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		applyCtx, applyRecorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/apply", role, "admin-1")
		applyCtx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/apply", bytes.NewReader(body))
		applyCtx.Request.Header.Set("Content-Type", "application/json")
		mcpRuleApply(applyCtx)
		return applyRecorder
	}

	if publish := apply("publish", "admin"); publish.Code != http.StatusOK {
		t.Fatalf("publish behavior probe: %d (%s)", publish.Code, publish.Body.String())
	}
	if deprecate := apply("deprecate", "admin"); deprecate.Code != http.StatusOK {
		t.Fatalf("deprecate behavior probe: %d (%s)", deprecate.Code, deprecate.Body.String())
	}
	var artifact db.Arsenal
	if err := store.Where("tenant_id = ? AND type = ? AND file_name = ?", "default", "active_fingerprint", "mcp-behavior.yaml").First(&artifact).Error; err != nil {
		t.Fatal(err)
	}
	if artifact.State != "Deprecated" {
		t.Fatalf("behavior probe state = %q, want Deprecated", artifact.State)
	}
	var actions []string
	if err := store.Model(&db.ArsenalEvent{}).Where("tenant_id = ? AND artifact_id = ?", "default", artifact.ID).Order("id").Pluck("action", &actions).Error; err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(actions, ","), "saved,published,deprecated"; got != want {
		t.Fatalf("behavior probe audit actions = %q, want %q", got, want)
	}
}

func TestMCPRuleSaveTestOnlyReturnsGuidance(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Arsenal{
		ID:       db.BuildTenantArsenalID("default", "finger", "finger.yaml"),
		TenantID: "default",
		Type:     "finger",
		FileName: "finger.yaml",
		Content:  "ExistingProduct:\n    - body=\"old\"\n",
		Hash:     "old-hash",
		Version:  1,
		State:    "Approved",
	}).Error; err != nil {
		t.Fatalf("seed finger arsenal: %v", err)
	}

	body := `{"rule_type":"fingerprint","intent":"test_only","product_name":"ArgusMCP","rules":["body=\"ArgusMCPFingerprint\""]}`
	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/save", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/save", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	mcpRuleSave(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	guidance, ok := resp["mcp_guidance"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected mcp_guidance, got %#v", resp)
	}
	if guidance["lifecycle_hint"] != "test_only" || !strings.Contains(fmt.Sprint(guidance["cleanup_hint"]), "situational") {
		t.Fatalf("unexpected guidance: %#v", guidance)
	}
}

func TestMCPRuleApplyPublishRequiresFreshHashAndVersion(t *testing.T) {
	store := setupAITestDB(t)
	content := "id: mcp-publish-poc\ninfo:\n  name: Publish POC\n  severity: info\nrequests: []\n"
	arsenal := db.Arsenal{
		ID:       db.BuildTenantArsenalID("default", "poc", "mcp-publish.yaml"),
		TenantID: "default",
		Type:     "poc",
		FileName: "mcp-publish.yaml",
		Content:  content,
		Hash:     "fresh-hash",
		Version:  3,
		State:    "Draft",
	}
	if err := store.Create(&arsenal).Error; err != nil {
		t.Fatalf("seed poc arsenal: %v", err)
	}

	staleBody := `{"action":"publish","rule_type":"poc","file_name":"mcp-publish.yaml","hash":"old-hash","version":3}`
	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/apply", "admin", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/apply", strings.NewReader(staleBody))
	ctx.Request.Header.Set("Content-Type", "application/json")

	mcpRuleApply(ctx)

	if recorder.Code != http.StatusConflict {
		t.Fatalf("expected stale publish 409, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	freshBody := `{"action":"publish","rule_type":"poc","file_name":"mcp-publish.yaml","hash":"fresh-hash","version":3}`
	ctx, recorder = newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/apply", "admin", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/apply", strings.NewReader(freshBody))
	ctx.Request.Header.Set("Content-Type", "application/json")

	mcpRuleApply(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected publish 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var saved db.Arsenal
	if err := store.Where("tenant_id = ? AND type = ? AND file_name = ?", "default", "poc", "mcp-publish.yaml").First(&saved).Error; err != nil {
		t.Fatalf("load published poc: %v", err)
	}
	if saved.State != "Approved" {
		t.Fatalf("expected Approved state, got %+v", saved)
	}
}

func TestMCPRuleApplyRejectsNonAdmin(t *testing.T) {
	setupAITestDB(t)
	body := `{"action":"publish","rule_type":"poc","file_name":"mcp-publish.yaml","hash":"fresh-hash","version":3}`
	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/apply", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/apply", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	mcpRuleApply(ctx)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (%s)", recorder.Code, recorder.Body.String())
	}
}

func TestMCPRuleContextWorkflowLinks(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.FingerprintRule{TenantID: "default", ProductName: "ArgusMCP", RuleExpr: `body="ArgusMCPFingerprint"`, SourceFile: "finger.yaml", State: "Approved", Enabled: true}).Error; err != nil {
		t.Fatalf("seed fingerprint rule: %v", err)
	}
	if err := store.Create(&db.PocRule{TenantID: "default", Name: "argus-mcp-poc", SourceFile: "argus-mcp-poc.yaml", State: "Approved", Enabled: true}).Error; err != nil {
		t.Fatalf("seed poc rule: %v", err)
	}
	if err := store.Create(&db.WorkflowRule{TenantID: "default", ProductName: "ArgusMCP", PocName: "argus-mcp-poc", MatchType: "root", SourceFile: "workflow.yaml", State: "Approved", Enabled: true}).Error; err != nil {
		t.Fatalf("seed workflow rule: %v", err)
	}
	if err := store.Create(&db.Project{ID: "p-mcp", TenantID: "default", Name: "MCP", OwnerUserID: "9"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := store.Create(&db.FingerprintHit{TenantID: "default", ProjectID: "p-mcp", Target: "http://target.local", ProductName: "ArgusMCP"}).Error; err != nil {
		t.Fatalf("seed fingerprint hit: %v", err)
	}
	if err := store.Create(&db.FingerprintHit{TenantID: "default", ProjectID: "p-other", Target: "http://secret.local", ProductName: "ArgusMCP"}).Error; err != nil {
		t.Fatalf("seed secret fingerprint hit: %v", err)
	}

	body := `{"action":"workflow_links","product_name":"ArgusMCP","poc_name":"argus-mcp-poc","limit":5}`
	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/context", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/context", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	mcpRuleContext(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	for _, want := range []string{"ArgusMCP", "argus-mcp-poc", "root", "http://target.local"} {
		if !strings.Contains(recorder.Body.String(), want) {
			t.Fatalf("context response missing %q: %s", want, recorder.Body.String())
		}
	}
	if strings.Contains(recorder.Body.String(), "http://secret.local") {
		t.Fatalf("context response leaked unauthorized project hit: %s", recorder.Body.String())
	}
}

func TestMCPContextCoverageFingerprintWithoutPOC(t *testing.T) {
	store := setupAITestDB(t)
	seed := []db.FingerprintRule{
		{TenantID: "default", ProductName: "HasPOC", RuleExpr: `body="a"`, SourceFile: "finger.yaml", State: "Approved", Enabled: true},
		{TenantID: "default", ProductName: "HasPOC", RuleExpr: `title="a"`, SourceFile: "finger.yaml", State: "Approved", Enabled: true},
		{TenantID: "default", ProductName: "MissingPOC", RuleExpr: `body="b"`, SourceFile: "finger.yaml", State: "Approved", Enabled: true},
		{TenantID: "default", ProductName: "AlsoMissing", RuleExpr: `body="c"`, SourceFile: "finger.yaml", State: "Approved", Enabled: true},
		{TenantID: "default", ProductName: "DisabledFP", RuleExpr: `body="d"`, SourceFile: "finger.yaml", State: "Draft", Enabled: true},
		{TenantID: "other", ProductName: "OtherTenant", RuleExpr: `body="e"`, SourceFile: "finger.yaml", State: "Approved", Enabled: true},
	}
	for i := range seed {
		if err := store.Create(&seed[i]).Error; err != nil {
			t.Fatalf("seed fingerprint rule: %v", err)
		}
	}
	if err := store.Model(&db.FingerprintRule{}).Where("tenant_id = ? AND product_name = ?", "default", "DisabledFP").Update("enabled", false).Error; err != nil {
		t.Fatalf("disable fingerprint rule: %v", err)
	}
	if err := store.Create(&db.WorkflowRule{TenantID: "default", ProductName: "HasPOC", PocName: "has-poc", MatchType: "root", SourceFile: "workflow.yaml", State: "Approved", Enabled: true}).Error; err != nil {
		t.Fatalf("seed workflow rule: %v", err)
	}
	if err := store.Create(&db.WorkflowRule{TenantID: "default", ProductName: "General-Poc-Web", PocName: "generic", MatchType: "root", SourceFile: "workflow.yaml", State: "Approved", Enabled: true}).Error; err != nil {
		t.Fatalf("seed general poc workflow: %v", err)
	}
	if err := store.Create(&db.PocRule{TenantID: "default", Name: "has-poc", SourceFile: "has-poc.yaml", State: "Approved", Enabled: true}).Error; err != nil {
		t.Fatalf("seed poc rule: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/context", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/context", strings.NewReader(`{"action":"coverage"}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	mcpRuleContext(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var got map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode coverage: %v", err)
	}
	if got["fingerprint_products"].(float64) != 3 || got["workflow_products_with_poc"].(float64) != 1 || got["fingerprint_without_poc"].(float64) != 2 || got["general_poc_groups"].(float64) != 1 {
		t.Fatalf("unexpected coverage counts: %#v", got)
	}
	products, _ := got["products"].([]interface{})
	if len(products) != 2 || products[0] != "AlsoMissing" || products[1] != "MissingPOC" {
		t.Fatalf("expected compact missing names, got %#v", got["products"])
	}
	for _, name := range products {
		if _, isObject := name.(map[string]interface{}); isObject {
			t.Fatalf("coverage products must be names only, got %#v", name)
		}
	}
	if strings.Contains(recorder.Body.String(), "OtherTenant") || strings.Contains(recorder.Body.String(), "DisabledFP") {
		t.Fatalf("coverage leaked other tenant or disabled rows: %s", recorder.Body.String())
	}

	ctx, recorder = newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/context", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/context", strings.NewReader(`{"action":"coverage","include_names":false}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	mcpRuleContext(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var countsOnly map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &countsOnly); err != nil {
		t.Fatalf("decode coverage without names: %v", err)
	}
	if _, exists := countsOnly["products"]; exists {
		t.Fatalf("include_names=false should omit products: %#v", countsOnly)
	}
	if countsOnly["fingerprint_without_poc"].(float64) != 2 {
		t.Fatalf("counts should remain when names are omitted: %#v", countsOnly)
	}

	if err := store.Create(&db.FingerprintRule{TenantID: "default", ProductName: "MCP-Server", RuleExpr: `body="mcp"`, SourceFile: "finger.yaml", State: "Approved", Enabled: true}).Error; err != nil {
		t.Fatalf("seed hyphenated fingerprint: %v", err)
	}
	ctx, recorder = newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/context", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/context", strings.NewReader(`{"action":"coverage","query":"MCP-Server"}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	mcpRuleContext(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("hyphenated coverage query expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var hyphenated map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &hyphenated); err != nil {
		t.Fatalf("decode hyphenated coverage: %v", err)
	}
	hyphenProducts, _ := hyphenated["products"].([]interface{})
	if hyphenated["query"] != "mcp-server" || len(hyphenProducts) != 1 || hyphenProducts[0] != "MCP-Server" {
		t.Fatalf("query=MCP-Server should match the product name, got %#v", hyphenated)
	}

	ctx, recorder = newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/context", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/context", strings.NewReader(`{"action":"coverage","query":"No-Such-Product"}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	mcpRuleContext(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("empty hyphenated coverage query expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var emptyQuery map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &emptyQuery); err != nil {
		t.Fatalf("decode empty coverage query: %v", err)
	}
	emptyProducts, _ := emptyQuery["products"].([]interface{})
	if emptyQuery["total"].(float64) != 0 || len(emptyProducts) != 0 {
		t.Fatalf("unmatched coverage query should return an empty list, got %#v", emptyQuery)
	}
}

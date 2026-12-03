package api

import (
	"encoding/json"
	"fmt"

	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	grpcpkg "github.com/TokEat/argus/server/internal/grpc"
	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

func TestMCPRuleDebugFingerprintDispatchesPayloadAndCollectsResult(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Node{TenantID: "default", AgentID: "agent-1", Status: "Alive", Version: "v2.3.0"}).Error; err != nil {
		t.Fatalf("seed node: %v", err)
	}
	oldHub := routerRuntime().NotifyHub
	hub := grpcpkg.NewNotifyHub()
	stream := &fakeSubscribeStream{sentCh: make(chan *pb.TaskNotify, 1)}
	routerRuntime().NotifyHub = hub
	oldWSHub := Hub
	Hub = &WebSocketHub{clients: make(map[*websocket.Conn]string), broadcast: make(chan wsEnvelope, 16)}
	t.Cleanup(func() {
		routerRuntime().NotifyHub = oldHub
		Hub = oldWSHub
	})
	hub.Register("agent-1", stream, 1, nil)

	body := `{"rule_type":"fingerprint","agent_id":"agent-1","target_url":"http://target.local","product_name":"ArgusMCP","rule":"body=\"ArgusMCPFingerprint\"","include_poc":true,"workflow_product":"ArgusMCP","workflow_types":["root"],"workflow_pocs":["argus-mcp-poc"],"poc_content":"id: argus-mcp-poc\ninfo:\n  name: Argus MCP\n  severity: info\nrequests: []\n","timeout_sec":1}`
	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/debug", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/debug", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	done := make(chan struct{})
	go func() {
		mcpRuleDebug(ctx)
		close(done)
	}()
	var cmd *pb.DebugCommand
	select {
	case notify := <-stream.sentCh:
		cmd = notify.DebugCommand
	case <-time.After(2 * time.Second):
		t.Fatalf("debug command was not dispatched")
	}
	if cmd.Action != "start_fingerprint_debug" {
		t.Fatalf("unexpected debug action: %#v", cmd)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(cmd.PocContent), &payload); err != nil {
		t.Fatalf("decode fingerprint debug payload: %v", err)
	}
	if payload["custom_product"] != "ArgusMCP" || payload["custom_wf_pocs"] != "argus-mcp-poc" {
		t.Fatalf("unexpected fingerprint payload: %#v", payload)
	}
	if payload["custom_only"] != true || payload["custom_rule"] != `body="ArgusMCPFingerprint"` {
		t.Fatalf("expected custom-only fingerprint payload: %#v", payload)
	}
	handleAgentDebugEvent(&pb.DebugEvent{AgentId: "agent-1", TenantId: "default", SessionId: cmd.SessionId, Type: "debug_result", TemplateId: "Finger", Matched: true, Extracted: []string{"[custom]ArgusMCP"}})
	handleAgentDebugEvent(&pb.DebugEvent{AgentId: "agent-1", TenantId: "default", SessionId: cmd.SessionId, Type: "debug_complete", Matched: true})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("mcpRuleDebug did not return after debug_complete")
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"ArgusMCP"`) {
		t.Fatalf("expected matched product in response: %s", recorder.Body.String())
	}
}

func TestMCPRuleDebugFingerprintRuleOnlyDispatchesCustomOnly(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Node{TenantID: "default", AgentID: "agent-1", Status: "Alive", Version: "v2.3.0"}).Error; err != nil {
		t.Fatalf("seed node: %v", err)
	}
	oldHub := routerRuntime().NotifyHub
	hub := grpcpkg.NewNotifyHub()
	stream := &fakeSubscribeStream{sentCh: make(chan *pb.TaskNotify, 1)}
	routerRuntime().NotifyHub = hub
	oldWSHub := Hub
	Hub = &WebSocketHub{clients: make(map[*websocket.Conn]string), broadcast: make(chan wsEnvelope, 16)}
	t.Cleanup(func() {
		routerRuntime().NotifyHub = oldHub
		Hub = oldWSHub
	})
	hub.Register("agent-1", stream, 1, nil)

	body := `{"rule_type":"fingerprint","agent_id":"agent-1","target_url":"http://target.local","rule":"body=\"ArgusMCPFingerprint\"","timeout_sec":1}`
	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/debug", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/debug", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	done := make(chan struct{})
	go func() {
		mcpRuleDebug(ctx)
		close(done)
	}()
	var cmd *pb.DebugCommand
	select {
	case notify := <-stream.sentCh:
		cmd = notify.DebugCommand
	case <-time.After(2 * time.Second):
		t.Fatalf("debug command was not dispatched")
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(cmd.PocContent), &payload); err != nil {
		t.Fatalf("decode fingerprint debug payload: %v", err)
	}
	if payload["custom_only"] != true || payload["custom_rule"] != `body="ArgusMCPFingerprint"` {
		t.Fatalf("expected rule-only custom payload: %#v", payload)
	}
	if _, ok := payload["custom_product"]; ok {
		t.Fatalf("rule-only debug should not require custom_product: %#v", payload)
	}
	handleAgentDebugEvent(&pb.DebugEvent{AgentId: "agent-1", TenantId: "default", SessionId: cmd.SessionId, Type: "debug_result", TemplateId: "Finger", Matched: true, Extracted: []string{"[custom]DebugFingerprint"}})
	handleAgentDebugEvent(&pb.DebugEvent{AgentId: "agent-1", TenantId: "default", SessionId: cmd.SessionId, Type: "debug_complete", Matched: true})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("mcpRuleDebug did not return after debug_complete")
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"DebugFingerprint"`) {
		t.Fatalf("expected debug fingerprint in response: %s", recorder.Body.String())
	}
}

func TestDebugFingerprintDispatchesCustomRules(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Node{TenantID: "default", AgentID: "agent-1", Status: "Alive", Version: "v2.3.0"}).Error; err != nil {
		t.Fatalf("seed node: %v", err)
	}
	oldHub := routerRuntime().NotifyHub
	hub := grpcpkg.NewNotifyHub()
	stream := &fakeSubscribeStream{}
	routerRuntime().NotifyHub = hub
	oldWSHub := Hub
	Hub = &WebSocketHub{clients: make(map[*websocket.Conn]string), broadcast: make(chan wsEnvelope, 16)}
	oldSessions := pocDebugSessions
	pocDebugSessions = &debugSessionManager{
		sessions:    make(map[string]*debugSession),
		activeAgent: make(map[string]string),
	}
	t.Cleanup(func() {
		routerRuntime().NotifyHub = oldHub
		Hub = oldWSHub
		pocDebugSessions = oldSessions
	})
	hub.Register("agent-1", stream, 1, nil)

	body := `{"agent_id":"agent-1","target_url":"http://target.local","custom_only":true,"custom_product":"OnlyOne","custom_rules":["body=\"only-one\"","title=\"OnlyOne\""],"timeout_sec":1}`
	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/arsenals/finger-debug", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/arsenals/finger-debug", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	debugFingerprint(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	if len(stream.sent) != 1 || stream.sent[0].DebugCommand == nil {
		t.Fatalf("expected one debug command, got %#v", stream.sent)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(stream.sent[0].DebugCommand.PocContent), &payload); err != nil {
		t.Fatalf("decode fingerprint debug payload: %v", err)
	}
	rawRules, ok := payload["custom_rules"].([]interface{})
	if !ok || len(rawRules) != 2 || rawRules[0] != `body="only-one"` || rawRules[1] != `title="OnlyOne"` {
		t.Fatalf("expected custom_rules to be forwarded, got %#v", payload)
	}
	if payload["custom_rule"] != nil {
		t.Fatalf("custom_rule should not be required when custom_rules are provided: %#v", payload)
	}
}

func TestDeletePOCArsenalRejectsWorkflowReferences(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Arsenal{
		ID:       db.BuildTenantArsenalID("default", "poc", "referenced.yaml"),
		TenantID: "default",
		Type:     "poc",
		FileName: "referenced.yaml",
		Content:  "id: referenced\ninfo:\n  name: referenced\n  severity: info\nrequests: []\n",
		Hash:     "poc-hash",
		Version:  1,
		State:    "Approved",
	}).Error; err != nil {
		t.Fatalf("seed poc arsenal: %v", err)
	}
	if err := store.Create(&db.PocRule{
		TenantID:   "default",
		ArtifactID: db.BuildTenantArsenalID("default", "poc", "referenced.yaml"),
		SourceFile: "referenced.yaml",
		Name:       "referenced",
		State:      "Approved",
		Enabled:    true,
	}).Error; err != nil {
		t.Fatalf("seed poc rule: %v", err)
	}
	if err := store.Create(&db.WorkflowRule{
		TenantID:    "default",
		ProductName: "ReferencedProduct",
		PocName:     "referenced",
		MatchType:   "root",
		SourceFile:  "workflow.yaml",
		State:       "Approved",
		Enabled:     true,
	}).Error; err != nil {
		t.Fatalf("seed workflow rule: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodDelete, "/arsenals/poc/referenced.yaml", "operator", "9")
	ctx.Params = gin.Params{{Key: "type", Value: "poc"}, {Key: "filename", Value: "referenced.yaml"}}
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/arsenals/poc/referenced.yaml", nil)

	deleteArsenal(ctx)

	if recorder.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "ReferencedProduct") || !strings.Contains(recorder.Body.String(), "referenced") {
		t.Fatalf("expected workflow reference detail, got %s", recorder.Body.String())
	}
	var count int64
	store.Model(&db.Arsenal{}).Where("tenant_id = ? AND type = ? AND file_name = ?", "default", "poc", "referenced.yaml").Count(&count)
	if count != 1 {
		t.Fatalf("referenced POC should not be deleted, count=%d", count)
	}
}

func TestMCPDebugResultWaitReturnsCompleteEvent(t *testing.T) {
	resultChan := make(chan map[string]interface{}, 2)
	resultChan <- map[string]interface{}{
		"type":       "debug_result",
		"severity":   "Succeeded",
		"matched":    true,
		"matched_at": "http://target.local/",
		"request":    "GET / HTTP/1.1\r\n\r\n",
		"response":   "HTTP/1.1 200 OK\r\n\r\nok",
		"message":    `{"status":"Succeeded","message":"verified","evidence":{"status_code":200}}`,
	}
	resultChan <- map[string]interface{}{"type": "debug_complete", "matched": true}

	result, err := waitMCPDebugResult(resultChan, 20*time.Millisecond)
	if err != nil {
		t.Fatalf("wait result: %v", err)
	}
	if result.Status != "completed" || !result.Matched || result.Result["severity"] != "Succeeded" || result.Complete["matched"] != true {
		t.Fatalf("unexpected wait result: %#v", result)
	}
	execResult := result.ExecutionResult
	if execResult["success"] != true || execResult["matched"] != true || execResult["message"] != "verified" {
		t.Fatalf("unexpected execution_result: %#v", execResult)
	}
	if execResult["has_request_response"] != true || !strings.Contains(fmt.Sprint(execResult["request"]), "GET /") || !strings.Contains(fmt.Sprint(execResult["response"]), "200 OK") {
		t.Fatalf("expected request/response in execution_result: %#v", execResult)
	}
	evidence, ok := execResult["evidence"].(map[string]interface{})
	if !ok || fmt.Sprint(evidence["status_code"]) != "200" {
		t.Fatalf("expected parsed evidence in execution_result: %#v", execResult)
	}
}

func TestMCPDebugResultWaitMarksTemplateLoadFailure(t *testing.T) {
	resultChan := make(chan map[string]interface{}, 3)
	resultChan <- map[string]interface{}{
		"type":    "debug_log",
		"level":   "INFO",
		"message": "\x1b[33mWRN\x1b[0m Could not load template /var/folders/vs/example/T/argus-poc-debug-123/debug-poc.yaml: mandatory 'author' field is missing",
	}
	resultChan <- map[string]interface{}{
		"type":    "debug_log",
		"level":   "ERROR",
		"message": "\x1b[31mWRN\x1b[0m Found 1 templates with syntax error",
	}
	resultChan <- map[string]interface{}{"type": "debug_complete", "matched": false}

	result, err := waitMCPDebugResult(resultChan, 20*time.Millisecond)
	if err != nil {
		t.Fatalf("wait result: %v", err)
	}
	if result.Status != "failed" {
		t.Fatalf("expected failed status, got %#v", result)
	}
	if !strings.Contains(result.Error, "mandatory 'author' field is missing") {
		t.Fatalf("expected author error in response, got %#v", result)
	}
	if strings.Contains(result.Error, "\x1b") || strings.Contains(result.Error, "/var/folders") || !strings.Contains(result.Error, "debug-poc.yaml") {
		t.Fatalf("expected sanitized error, got %q", result.Error)
	}
	if result.ExecutionResult["success"] != false || result.ExecutionResult["matched"] != false || !strings.Contains(fmt.Sprint(result.ExecutionResult["error"]), "mandatory 'author' field is missing") {
		t.Fatalf("unexpected failure execution_result: %#v", result.ExecutionResult)
	}
	if len(result.Logs) != 2 {
		t.Fatalf("expected debug logs to be returned, got %#v", result.Logs)
	}
}

func TestMCPDebugResultWaitReconcilesCompleteMatched(t *testing.T) {
	resultChan := make(chan map[string]interface{}, 2)
	resultChan <- map[string]interface{}{"type": "debug_result", "matched": true, "template_id": "poc-demo", "matched_at": "http://target.local/"}
	resultChan <- map[string]interface{}{"type": "debug_complete", "matched": false}

	result, err := waitMCPDebugResult(resultChan, 20*time.Millisecond)
	if err != nil {
		t.Fatalf("wait result: %v", err)
	}
	if !result.Matched || result.Complete["matched"] != true || result.ExecutionResult["matched"] != true || result.ExecutionResult["success"] != true {
		t.Fatalf("expected complete.matched to follow result.matched: %#v", result)
	}
	if _, hasWarn := result.ExecutionResult["warnings"]; hasWarn {
		t.Fatalf("reconciled complete should not warn: %#v", result.ExecutionResult)
	}
}

func TestMCPRuleSaveWorkflowDraftWritesRiskLevelWithoutRewritingSiblings(t *testing.T) {
	store := setupAITestDB(t)
	oldContent := "KeepMe:\n  type:\n    - root\n  pocs:\n    - keep.yaml\n  risk_level: high\n"
	if err := store.Create(&db.Arsenal{
		ID:       db.BuildTenantArsenalID("default", "workflow", "workflow.yaml"),
		TenantID: "default",
		Type:     "workflow",
		FileName: "workflow.yaml",
		Content:  oldContent,
		Hash:     "old-hash",
		Version:  1,
		State:    "Approved",
	}).Error; err != nil {
		t.Fatalf("seed workflow arsenal: %v", err)
	}

	body := `{"rule_type":"workflow","product_name":"ArgusMCP","workflow_types":["root"],"workflow_pocs":["argus-mcp-poc.yaml"],"risk_level":"info"}`
	ctx, recorder := newTenantContextWithRole(http.MethodPost, "/mcp/tools/rule/save", "operator", "9")
	ctx.Request = httptest.NewRequest(http.MethodPost, "/mcp/tools/rule/save", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")
	mcpRuleSave(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var arsenal db.Arsenal
	if err := store.Where("tenant_id = ? AND type = ? AND file_name = ?", "default", "workflow", "workflow.yaml").First(&arsenal).Error; err != nil {
		t.Fatalf("load workflow arsenal: %v", err)
	}
	if !strings.Contains(arsenal.Content, "KeepMe:") || !strings.Contains(arsenal.Content, "risk_level: high") {
		t.Fatalf("workflow save rewrote sibling risk_level:\n%s", arsenal.Content)
	}
	if !strings.Contains(arsenal.Content, "ArgusMCP:") || !strings.Contains(arsenal.Content, "risk_level: info") {
		t.Fatalf("workflow save did not write risk_level:\n%s", arsenal.Content)
	}
}

func TestDebugSessionManagerLocksPerAgent(t *testing.T) {
	manager := &debugSessionManager{
		sessions:    make(map[string]*debugSession),
		activeAgent: make(map[string]string),
	}
	first, ok := manager.start("tenant-a", "agent-1", time.Second, nil)
	if !ok || first == nil {
		t.Fatal("first debug session should start")
	}
	if _, ok := manager.start("tenant-a", "agent-2", time.Second, nil); !ok {
		t.Fatal("same tenant different agent should not 409")
	}
	if _, ok := manager.start("tenant-b", "agent-1", time.Second, nil); ok {
		t.Fatal("same agent should still 409 even across tenants")
	}
	manager.finish(first.SessionID)
	if _, ok := manager.start("tenant-a", "agent-1", time.Second, nil); !ok {
		t.Fatal("agent should accept a new session after finish")
	}
}

func strconvQuote(s string) string {
	data, _ := json.Marshal(s)
	return string(data)
}

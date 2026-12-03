package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/gin-gonic/gin"

	"gorm.io/gorm"
)

func mcpContextResource(c *gin.Context, uri string) {
	resource, ok := mcpResourceByURI(uri)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown resource uri"})
		return
	}
	c.JSON(http.StatusOK, mcpResourceResponse{URI: resource.URI, MIMEType: resource.MIMEType, Text: resource.Text})
}

func mcpContextResources(c *gin.Context) {
	resources := make([]gin.H, 0, len(mcpResourceDocs))
	for _, resource := range mcpResourceDocs {
		resources = append(resources, gin.H{
			"uri":         resource.URI,
			"name":        resource.Name,
			"description": resource.Description,
			"mime_type":   resource.MIMEType,
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"status":                    "success",
		"resources":                 resources,
		"recommended_reading_order": []string{"argus://argus-mcp/quickstart", "argus://argus-mcp/tool-guide", "argus://fingerprint/spec", "argus://dir/spec", "argus://behavior-probe/spec", "argus://poc/spec", "argus://workflow/spec", "argus://examples/fingerprint-poc-workflow"},
	})
}

func mcpContextHelp(c *gin.Context) {
	resources := make([]gin.H, 0, len(mcpResourceDocs))
	for _, resource := range mcpResourceDocs {
		resources = append(resources, gin.H{
			"uri":         resource.URI,
			"name":        resource.Name,
			"description": resource.Description,
			"mime_type":   resource.MIMEType,
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"status":   "success",
		"audience": "source-less MCP client",
		"start_here": []string{
			"Call argus_help first. Do not guess YAML or REST paths.",
			"Fetch specs/templates with argus_resource and uri from resources[].",
			"Debug only on a user-authorized target with an Alive Agent from argus_agents.",
			"Save creates a Draft. Publish only as admin with exact stable_ref hash/version.",
			"Verify with argus_rule_get. Dict types return product names as a string array and omit YAML. Pass product_name for one mapping.",
			"Catalog coverage (fingerprint vs workflow POC) is argus_coverage; query is a product-name substring (hyphens are literal, not a range). Names are a compact string array.",
		},
		"workflow": []string{
			"argus_help -> argus_resource(spec) -> argus_resource(template) -> argus_agents -> argus_debug_* -> argus_save_* Draft -> (admin) argus_rule_apply publish -> argus_rule_get",
		},
		"rule_kinds": []gin.H{
			{"rule_type": "fingerprint", "spec": "argus://fingerprint/spec", "template": "argus://fingerprint/template", "save": "product_name + rules, or content YAML mapping", "debug": "agent_id, target_url, product_name, rule"},
			{"rule_type": "dir", "spec": "argus://dir/spec", "template": "argus://dir/template", "save": "product_name + paths, or content YAML mapping; unique file_name for isolated drafts", "debug": "agent_id, target_url, product_name, paths"},
			{"rule_type": "behavior_probe", "spec": "argus://behavior-probe/spec", "template": "argus://behavior-probe/template", "save": "file_name + complete Nuclei YAML (info.author required)", "debug": "agent_id, target_url, file_name, content; operator confirmation if controlled (elicitation when available, otherwise risk_confirmed=true)"},
			{"rule_type": "poc", "spec": "argus://poc/spec", "template": "argus://poc/template", "save": "file_name ending .yaml + complete Nuclei YAML (info.author required)", "debug": "agent_id, target_url, poc_content"},
			{"rule_type": "workflow", "spec": "argus://workflow/spec", "template": "argus://workflow/template", "save": "product_name + workflow_types + workflow_pocs + optional risk_level, or content YAML", "debug": "agent_id, target_url, workflow_product, workflow_types, workflow_pocs, optional poc_content"},
		},
		"verify":                    "argus_rule_get with rule_type and file_name or artifact_id; products is a name array; product_name extracts one mapping; include_content only for small files. Coverage is argus_coverage.",
		"resources":                 resources,
		"recommended_reading_order": []string{"argus://argus-mcp/quickstart", "argus://argus-mcp/tool-guide", "argus://fingerprint/spec", "argus://dir/spec", "argus://behavior-probe/spec", "argus://poc/spec", "argus://workflow/spec", "argus://examples/fingerprint-poc-workflow"},
		"minimum_tools":             []string{"argus_help", "argus_resource", "argus_agents", "argus_debug_fingerprint", "argus_save_fingerprint", "argus_rule_apply"},
		"constraints":               []string{"tenant/RBAC/approval stay on the Server", "do not debug unapproved targets", "do not publish test_only drafts unless the user asked", "Nuclei YAML requires info.author"},
	})
}

func mcpContextQuickstart(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status": "success",
		"workflow": []string{
			"If the host has no Argus source, call argus_help first.",
			"Read specs/templates with argus_resource (or resources/read).",
			"Use argus_agents to select an Alive Agent.",
			"Use argus_debug_* before saving rules whenever a target is available.",
			"Use argus_save_* to create Draft artifacts and capture hash/version.",
			"Use argus_rule_apply action=publish as admin with hash/version guard.",
			"Use argus_rule_get to verify the saved artifact; dict types return product names only. Pass product_name for one mapping. Use argus_coverage for fingerprint vs workflow POC counts.",
			"Treat General-Poc-* workflow names as reserved general POC groups, not real fingerprint products or aliases.",
		},
		"minimum_tools": []string{"argus_help", "argus_resource", "argus_agents", "argus_debug_fingerprint", "argus_save_fingerprint", "argus_rule_apply"},
		"next_steps":    []string{"argus_help", "argus_resource", "argus_debug_*", "argus_save_*", "argus_rule_apply", "argus_rule_get"},
	})
}

func mcpContextLifecyclePolicy(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status": "success",
		"intents": []gin.H{
			{"name": "test_only", "meaning": "temporary validation artifact; cleanup is situational and recommended when the test should not remain reusable"},
			{"name": "production_candidate", "meaning": "default intent for rules being prepared for review or reuse"},
			{"name": "approved_reusable", "meaning": "rule is expected to remain available after successful validation"},
		},
		"cleanup_policy": "cleanup is situational: remove test_only artifacts when they were created only to prove the MCP flow; do not auto-delete rules that passed validation and should be reused.",
	})
}

func mcpContextAgents(c *gin.Context, tenantID string) {
	var nodes []db.Node
	scopedNodeQuery(tenantID).Order("agent_id asc").Find(&nodes)
	out := make([]gin.H, 0, len(nodes))
	for _, node := range nodes {
		tags := map[string]string{}
		_ = json.Unmarshal([]byte(node.Tags), &tags)
		out = append(out, gin.H{
			"agent_id":       node.AgentID,
			"status":         node.Status,
			"version":        node.Version,
			"os":             node.OS,
			"arch":           node.Arch,
			"running_tasks":  node.RunningTasks,
			"capacity":       node.Capacity,
			"rule_version":   node.RuleVersion,
			"native_egress":  tags["native_egress"],
			"behavior_probe": tags["behavior_probe"],
		})
	}
	c.JSON(http.StatusOK, gin.H{"status": "success", "agents": out})
}

func mcpContextCoverage(c *gin.Context, tenantID string, req mcpRuleContextRequest) {
	missing := strings.ToLower(strings.TrimSpace(req.Missing))
	if missing == "" {
		missing = "fingerprint_without_poc"
	}
	if missing != "fingerprint_without_poc" && missing != "workflow_without_fingerprint" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing must be fingerprint_without_poc or workflow_without_fingerprint"})
		return
	}

	fpCount, err := mcpCountDistinctEnabledProducts(&db.FingerprintRule{}, tenantID, nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	wfCount, err := mcpCountDistinctEnabledProducts(&db.WorkflowRule{}, tenantID, func(q *gorm.DB) *gorm.DB {
		return q.Where("LOWER(product_name) NOT LIKE ?", "general-poc-%")
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	generalCount, err := mcpCountDistinctEnabledProducts(&db.WorkflowRule{}, tenantID, func(q *gorm.DB) *gorm.DB {
		return q.Where("LOWER(product_name) LIKE ?", "general-poc-%")
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var pocCount int64
	if err := db.DB.Model(&db.PocRule{}).Where("tenant_id = ? AND enabled = ?", tenantID, true).Count(&pocCount).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	fpWithout, err := mcpListFingerprintWithoutPOC(tenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	wfWithout, err := mcpListWorkflowWithoutFingerprint(tenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	names := fpWithout
	if missing == "workflow_without_fingerprint" {
		names = wfWithout
	}
	query := strings.ToLower(strings.TrimSpace(req.Query))
	if query != "" {
		filtered := make([]string, 0, len(names))
		for _, name := range names {
			if strings.Contains(strings.ToLower(name), query) {
				filtered = append(filtered, name)
			}
		}
		names = filtered
	}
	total := len(names)
	start, end := req.RangeStart, req.RangeEnd
	paged := start > 0 || end > 0
	if req.RangeStart > 0 && req.RangeEnd > 0 && req.RangeEnd < req.RangeStart {
		c.JSON(http.StatusBadRequest, gin.H{"error": "range_end must be greater than or equal to range_start"})
		return
	}
	if start <= 0 {
		start = 1
	}
	if end <= 0 || end > total {
		end = total
	}
	window := names
	if total == 0 {
		window = []string{}
		start, end = 0, 0
	} else if paged {
		if start > total {
			window = []string{}
		} else {
			if end < start {
				end = total
			}
			window = names[start-1 : end]
		}
	}

	includeNames := true
	if req.IncludeNames != nil {
		includeNames = *req.IncludeNames
	}

	out := gin.H{
		"status":                       "success",
		"action":                       "coverage",
		"binding":                      "A fingerprint product has a POC when enabled workflow_rules contain that product_name. General-Poc-* groups are excluded. Counts come from the tenant catalog, not by echoing arsenal YAML.",
		"fingerprint_products":         fpCount,
		"workflow_products_with_poc":   wfCount,
		"fingerprint_without_poc":      len(fpWithout),
		"workflow_without_fingerprint": len(wfWithout),
		"general_poc_groups":           generalCount,
		"poc_files":                    pocCount,
		"missing":                      missing,
		"total":                        total,
		"returned":                     0,
	}
	if query != "" {
		out["query"] = query
	}
	if includeNames {
		out["products"] = window
		out["returned"] = len(window)
		if paged {
			out["range_start"] = start
			out["range_end"] = end
			out["has_more"] = end < total
		}
	}
	c.JSON(http.StatusOK, out)
}

func mcpCountDistinctEnabledProducts(model interface{}, tenantID string, extra func(*gorm.DB) *gorm.DB) (int64, error) {
	query := db.DB.Model(model).Where("tenant_id = ? AND enabled = ?", tenantID, true)
	if extra != nil {
		query = extra(query)
	}
	var n int64
	if err := query.Distinct("product_name").Count(&n).Error; err != nil {
		return 0, err
	}
	return n, nil
}

func mcpListFingerprintWithoutPOC(tenantID string) ([]string, error) {
	sql := `
SELECT f.product_name
FROM (
  SELECT DISTINCT product_name FROM fingerprint_rules WHERE tenant_id = ? AND enabled = ?
) f
LEFT JOIN (
  SELECT DISTINCT product_name FROM workflow_rules WHERE tenant_id = ? AND enabled = ? AND LOWER(product_name) NOT LIKE ?
) w ON w.product_name = f.product_name
WHERE w.product_name IS NULL
ORDER BY f.product_name`
	var names []string
	if err := db.DB.Raw(sql, tenantID, true, tenantID, true, "general-poc-%").Scan(&names).Error; err != nil {
		return nil, err
	}
	if names == nil {
		names = []string{}
	}
	return names, nil
}

func mcpListWorkflowWithoutFingerprint(tenantID string) ([]string, error) {
	sql := `
SELECT w.product_name
FROM (
  SELECT DISTINCT product_name FROM workflow_rules WHERE tenant_id = ? AND enabled = ? AND LOWER(product_name) NOT LIKE ?
) w
LEFT JOIN (
  SELECT DISTINCT product_name FROM fingerprint_rules WHERE tenant_id = ? AND enabled = ?
) f ON f.product_name = w.product_name
WHERE f.product_name IS NULL
ORDER BY w.product_name`
	var names []string
	if err := db.DB.Raw(sql, tenantID, true, "general-poc-%", tenantID, true).Scan(&names).Error; err != nil {
		return nil, err
	}
	if names == nil {
		names = []string{}
	}
	return names, nil
}

func mcpContextWorkflowLinks(c *gin.Context, tenantID, productName, pocName string, limit int) {
	limit = clampToolLimit(limit, 12, 50)
	productFilter := strings.ToLower(strings.TrimSpace(productName))
	pocFilter := strings.ToLower(strings.TrimSpace(pocName))

	var fingerprints []db.FingerprintRule
	fpQuery := db.DB.Where("tenant_id = ?", tenantID)
	if productFilter != "" {
		fpQuery = fpQuery.Where("LOWER(product_name) LIKE ?", "%"+productFilter+"%")
	}
	fpQuery.Order("updated_at desc").Limit(limit).Find(&fingerprints)

	var pocs []db.PocRule
	pocQuery := db.DB.Where("tenant_id = ?", tenantID)
	if pocFilter != "" {
		pocQuery = pocQuery.Where("LOWER(name) LIKE ? OR LOWER(source_file) LIKE ?", "%"+pocFilter+"%", "%"+pocFilter+"%")
	}
	pocQuery.Order("updated_at desc").Limit(limit).Find(&pocs)

	var workflows []db.WorkflowRule
	wfQuery := db.DB.Where("tenant_id = ?", tenantID)
	if productFilter != "" {
		wfQuery = wfQuery.Where("LOWER(product_name) LIKE ?", "%"+productFilter+"%")
	}
	if pocFilter != "" {
		wfQuery = wfQuery.Where("LOWER(poc_name) LIKE ?", "%"+pocFilter+"%")
	}
	wfQuery.Order("updated_at desc").Limit(limit).Find(&workflows)

	var hits []db.FingerprintHit
	hitQuery := newCopilotToolScope(c, "mcp_rule").applyProjectScope(db.DB.Where("tenant_id = ? AND product_name <> ''", tenantID))
	if productFilter != "" {
		hitQuery = hitQuery.Where("LOWER(product_name) LIKE ?", "%"+productFilter+"%")
	}
	hitQuery.Order("created_at desc").Limit(limit).Find(&hits)

	c.JSON(http.StatusOK, gin.H{
		"status":       "success",
		"fingerprints": summarizeMCPFingerprintRules(fingerprints),
		"pocs":         summarizePocRules(pocs),
		"workflows":    summarizeWorkflowRules(workflows),
		"recent_hits":  summarizeMCPFingerprintHits(hits),
	})
}

func mcpContextWorkflowTool(c *gin.Context, execute func(context.Context, json.RawMessage) (interface{}, error), req mcpRuleContextRequest) {
	payload, _ := json.Marshal(map[string]interface{}{"product_name": req.ProductName, "poc_name": req.PocName, "limit": req.Limit})
	result, err := execute(c.Request.Context(), payload)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

func mcpRuleDebugFingerprint(c *gin.Context, req mcpRuleDebugRequest) {
	if routerRuntime().NotifyHub == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "agent notify hub is not ready"})
		return
	}
	tenantID := currentTenantID(c)
	req.AgentID = strings.TrimSpace(req.AgentID)
	req.TargetURL = strings.TrimSpace(req.TargetURL)
	req.Proxy = strings.TrimSpace(req.Proxy)
	if req.AgentID == "" || req.TargetURL == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "agent_id and target_url are required"})
		return
	}
	if err := validateDebugTargetURL(req.TargetURL); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := validateDebugProxy(req.Proxy); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !mcpValidateFingerprintDebugAgent(c, tenantID, req.AgentID) {
		return
	}

	timeoutSec := normalizeMCPSyncTimeout(req.TimeoutSec)
	payload := gin.H{"include_dir": req.IncludeDir, "include_poc": req.IncludePoc}
	dirPaths := cleanStringSlice(req.Paths)
	if len(dirPaths) > 0 {
		payload["include_dir"] = true
		payload["custom_dir_paths"] = dirPaths
		if product := strings.TrimSpace(req.ProductName); product != "" {
			payload["custom_dir_product"] = product
		}
	}
	customRule := strings.TrimSpace(req.Rule)
	if customRule != "" {
		payload["custom_only"] = true
		if customProduct := strings.TrimSpace(req.ProductName); customProduct != "" {
			payload["custom_product"] = customProduct
		}
		payload["custom_rule"] = customRule
	}
	workflowProduct := strings.TrimSpace(req.WorkflowProduct)
	workflowPocs := cleanStringSlice(req.WorkflowPocs)
	if workflowProduct != "" && len(workflowPocs) > 0 {
		payload["custom_wf_product"] = workflowProduct
		payload["custom_wf_types"] = strings.Join(cleanStringSlice(req.WorkflowTypes), ",")
		payload["custom_wf_pocs"] = strings.Join(workflowPocs, ",")
	}
	if strings.TrimSpace(req.PocContent) != "" {
		if !req.IncludePoc || workflowProduct == "" || len(workflowPocs) != 1 || len(req.WorkflowTypes) == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "poc_content requires include_poc, one workflow_pocs entry, workflow_product and workflow_types"})
			return
		}
		if !safeDebugPocIDPattern.MatchString(workflowPocs[0]) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "workflow_pocs must contain a single safe POC id"})
			return
		}
		payload["custom_poc_content"] = req.PocContent
	}
	payloadJSON, _ := json.Marshal(payload)
	session, resultChan, status, err := startTrackedDebugSession(tenantID, req.AgentID, "start_fingerprint_debug", string(payloadJSON), req.TargetURL, req.Proxy, timeoutSec, 32)
	if err != nil {
		if status == http.StatusServiceUnavailable {
			c.JSON(status, gin.H{"error": "failed to send fingerprint debug command to agent"})
			return
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	waited, err := waitMCPDebugTranscript(resultChan, time.Duration(timeoutSec+15)*time.Second)
	if err != nil {
		abortDebugSession(session)
		c.JSON(http.StatusGatewayTimeout, gin.H{"error": err.Error()})
		return
	}
	guidanceType := "fingerprint"
	if len(dirPaths) > 0 {
		guidanceType = "dir"
	}
	waited.MCPGuidance = mcpDebugGuidance(guidanceType)
	c.JSON(http.StatusOK, waited)
}

func mcpValidateFingerprintDebugAgent(c *gin.Context, tenantID, agentID string) bool {
	if status, err := validateOnlineDebugNode(tenantID, agentID, func(node db.Node) error {
		if !isFingerprintDebugCapableAgent(node.Version) {
			return errString("agent does not support fingerprint debug; please upgrade agent to v2.3.0+")
		}
		return nil
	}); err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return false
	}
	return true
}

func waitMCPDebugTranscript(resultChan <-chan map[string]interface{}, timeout time.Duration) (mcpDebugTranscript, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	out := mcpDebugTranscript{Status: "completed"}
	productSeen := map[string]bool{}
	for {
		select {
		case msg := <-resultChan:
			switch msg["type"] {
			case "debug_log":
				out.Logs = append(out.Logs, msg)
			case "debug_result":
				out.Results = append(out.Results, msg)
				if boolFromMCPMap(msg, "matched") {
					out.Matched = true
				}
				templateID, _ := msg["template_id"].(string)
				if templateID == "Finger" || templateID == "Active-Finger" || templateID == "Dir-Probe" {
					for _, product := range stringSliceFromInterface(msg["extracted"]) {
						product = strings.TrimPrefix(product, "[custom]")
						if product != "" && !productSeen[product] {
							productSeen[product] = true
							out.MatchedProducts = append(out.MatchedProducts, product)
						}
					}
				}
				if strings.HasPrefix(templateID, "Nuclei:") || strings.HasPrefix(templateID, "GoPoc:") {
					out.PocHits = append(out.PocHits, msg)
				}
			case "debug_complete":
				if out.Matched {
					msg["matched"] = true
				} else {
					out.Matched = boolFromMCPMap(msg, "matched")
				}
				out.Complete = msg
				return out, nil
			}
		case <-timer.C:
			return mcpDebugTranscript{}, fmt.Errorf("debug execution timeout after %s", timeout)
		}
	}
}

func summarizeMCPFingerprintRules(rules []db.FingerprintRule) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(rules))
	for _, rule := range rules {
		out = append(out, map[string]interface{}{
			"product_name": rule.ProductName,
			"rule_expr":    rule.RuleExpr,
			"source_file":  rule.SourceFile,
			"state":        rule.State,
			"enabled":      rule.Enabled,
		})
	}
	return out
}

func summarizeMCPFingerprintHits(hits []db.FingerprintHit) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(hits))
	for _, hit := range hits {
		out = append(out, map[string]interface{}{
			"target":       hit.Target,
			"product_name": hit.ProductName,
			"created_at":   hit.CreatedAt,
		})
	}
	return out
}

func normalizeMCPRuleType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "finger", "fingerprint":
		return "finger"
	case "poc":
		return "poc"
	case "workflow":
		return "workflow"
	case "behavior_probe", "active_fingerprint", "active-fingerprint":
		return "active_fingerprint"
	case "dir":
		return "dir"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func publicMCPRuleType(typ string) string {
	if typ == "finger" {
		return "fingerprint"
	}
	if typ == "active_fingerprint" {
		return "behavior_probe"
	}
	return typ
}

func normalizeMCPIntent(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "test_only", "production_candidate", "approved_reusable":
		return strings.ToLower(strings.TrimSpace(raw))
	case "":
		return "production_candidate"
	default:
		return "production_candidate"
	}
}

func mcpSaveGuidance(ruleType, intent string) gin.H {
	next := []string{"debug against a representative target if not already done", "publish with argus_rule_apply using the returned file_name, hash and version", "verify with argus_rule_get using file_name and optional product_name"}
	guidance := gin.H{
		"next_steps":       next,
		"requires_admin":   false,
		"lifecycle_hint":   intent,
		"warnings":         []string{"save creates or updates a Draft only; it does not publish or sync rules to Agents as active rules"},
		"publish_boundary": "argus_rule_apply action=publish requires admin and exact hash/version",
	}
	if intent == "test_only" {
		guidance["cleanup_hint"] = "cleanup is situational: remove this artifact if it was created only to prove a test flow; keep it if validation made it reusable"
	} else {
		guidance["cleanup_hint"] = "do not auto-delete; cleanup depends on whether the rule should remain reusable"
	}
	return guidance
}

func mcpPublishGuidance(ruleType string) gin.H {
	return gin.H{
		"next_steps":     []string{"verify active rule state", "for fingerprint/workflow/dir changes, call argus_rule_get with product_name", "for test-only work, decide whether cleanup is appropriate"},
		"requires_admin": true,
		"warnings":       []string{"publish changes active rule catalog and may be synced to Agents", "hash/version guards prevent publishing stale Draft content"},
		"cleanup_hint":   "cleanup is situational: delete temporary test rules only when they should not remain reusable",
		"rule_type":      ruleType,
	}
}

func mcpDebugGuidance(ruleType string) gin.H {
	return gin.H{
		"next_steps":     []string{"if the result is correct, call the matching argus_save_* tool with the complete rule source", "if saving for temporary validation, set intent=test_only"},
		"requires_admin": false,
		"warnings":       []string{"debug does not save or publish rules"},
		"rule_type":      ruleType,
	}
}

func defaultMCPRuleFileName(typ string) string {
	switch typ {
	case "finger":
		return "finger.yaml"
	case "workflow":
		return "workflow.yaml"
	case "dir":
		return "dir.yaml"
	default:
		return ""
	}
}

func cleanStringSlice(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func firstNonEmptyStringSlice(first, second []string) []string {
	if len(first) > 0 {
		return first
	}
	return second
}

func stringSliceFromInterface(raw interface{}) []string {
	switch values := raw.(type) {
	case []string:
		return values
	case []interface{}:
		out := make([]string, 0, len(values))
		for _, value := range values {
			if s, ok := value.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func resetJSONBody(c *gin.Context, body []byte) {
	c.Request.Body = io.NopCloser(bytes.NewReader(body))
	c.Request.ContentLength = int64(len(body))
	c.Request.Header.Set("Content-Type", "application/json")
}

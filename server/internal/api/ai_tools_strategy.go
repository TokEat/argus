package api

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
)

type SuggestDictionaryStrategyTool struct {
	TenantID string
	Scope    CopilotToolScope
}

func (t *SuggestDictionaryStrategyTool) Name() string {
	return "SuggestDictionaryStrategy"
}

func (t *SuggestDictionaryStrategyTool) Description() string {
	return "只读生成字典/目录探测策略建议，结合资产服务、指纹命中、目录规则和 POC/Workflow 覆盖情况。"
}

func (t *SuggestDictionaryStrategyTool) InputSchema() map[string]interface{} {
	return map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"product_name": map[string]interface{}{
				"type":        "string",
				"description": "产品名或服务名，可为空",
			},
			"target": map[string]interface{}{
				"type":        "string",
				"description": "资产目标模糊查询，可为空",
			},
			"limit": map[string]interface{}{
				"type":        "integer",
				"description": "返回数量，默认 8，最大 20",
			},
		},
	}
}

func (t *SuggestDictionaryStrategyTool) Execute(ctx context.Context, input json.RawMessage) (interface{}, error) {
	var args struct {
		ProductName string `json:"product_name"`
		Target      string `json:"target"`
		Limit       int    `json:"limit"`
	}
	if err := json.Unmarshal(input, &args); err != nil {
		return nil, err
	}
	limit := clampToolLimit(args.Limit, 8, 20)
	product := strings.TrimSpace(args.ProductName)
	target := strings.TrimSpace(args.Target)

	tenantID := t.Scope.effectiveTenantID(t.TenantID)
	assets := loadAssetStrategySamples(ctx, tenantID, t.Scope, product, target, limit)
	fingerprints := loadFingerprintProducts(ctx, tenantID, t.Scope, product, target, limit)
	dirRules := loadDirRuleSamples(ctx, tenantID, product, limit)
	pocRules := loadPocStrategySamples(ctx, tenantID, product, limit)
	workflowRules := loadWorkflowStrategySamples(ctx, tenantID, product, limit)
	suggestions := buildDictionarySuggestions(product, assets, fingerprints, dirRules, pocRules, workflowRules)

	return map[string]interface{}{
		"status":               "success",
		"asset_samples":        assets,
		"fingerprint_products": fingerprints,
		"dir_rules":            dirRules,
		"poc_candidates":       pocRules,
		"workflow_rules":       workflowRules,
		"suggestions":          suggestions,
	}, nil
}

type DetectWorkflowConflictsTool struct {
	TenantID string
}

func (t *DetectWorkflowConflictsTool) Name() string {
	return "DetectWorkflowConflicts"
}

func (t *DetectWorkflowConflictsTool) Description() string {
	return "只读检测 Workflow 配置风险，包括重复挂载、同一产品多 match_type、引用不存在或禁用的 POC，以及缺少指纹支撑的产品。"
}

func (t *DetectWorkflowConflictsTool) InputSchema() map[string]interface{} {
	return map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"product_name": map[string]interface{}{
				"type":        "string",
				"description": "产品名过滤，可为空",
			},
			"poc_name": map[string]interface{}{
				"type":        "string",
				"description": "POC 名称过滤，可为空",
			},
			"limit": map[string]interface{}{
				"type":        "integer",
				"description": "返回风险数量，默认 20，最大 50",
			},
		},
	}
}

func (t *DetectWorkflowConflictsTool) Execute(ctx context.Context, input json.RawMessage) (interface{}, error) {
	var args struct {
		ProductName string `json:"product_name"`
		PocName     string `json:"poc_name"`
		Limit       int    `json:"limit"`
	}
	if err := json.Unmarshal(input, &args); err != nil {
		return nil, err
	}
	limit := clampToolLimit(args.Limit, 20, 50)
	productFilter := strings.TrimSpace(strings.ToLower(args.ProductName))
	pocFilter := strings.TrimSpace(strings.ToLower(args.PocName))

	var workflows []db.WorkflowRule
	query := db.DB.WithContext(ctx).Where("tenant_id = ?", t.TenantID)
	if productFilter != "" {
		query = query.Where("LOWER(product_name) LIKE ?", "%"+productFilter+"%")
	}
	if pocFilter != "" {
		query = query.Where("LOWER(poc_name) LIKE ?", "%"+pocFilter+"%")
	}
	if err := query.Order("product_name asc, poc_name asc").Limit(limit * 4).Find(&workflows).Error; err != nil {
		return nil, err
	}

	pocState := loadPocStateMap(ctx, t.TenantID)
	fingerprintProducts := loadFingerprintProductSet(ctx, t.TenantID)
	conflicts := detectWorkflowConflicts(workflows, pocState, fingerprintProducts, limit)

	return map[string]interface{}{
		"status":          "success",
		"checked_rules":   len(workflows),
		"conflict_count":  len(conflicts),
		"conflicts":       conflicts,
		"safe_next_steps": []string{"先修复 missing_poc 和 disabled_poc，再处理重复挂载或 match_type 分歧。", "发布前建议用样本资产验证产品指纹能否稳定命中。"},
	}, nil
}

func loadAssetStrategySamples(ctx context.Context, tenantID string, scope CopilotToolScope, product, target string, limit int) []map[string]interface{} {
	query := scope.applyProjectScope(db.DB.WithContext(ctx).Where("tenant_id = ?", tenantID))
	if product != "" {
		like := "%" + strings.ToLower(product) + "%"
		query = query.Where("LOWER(service) LIKE ? OR LOWER(title) LIKE ? OR LOWER(tags) LIKE ?", like, like, like)
	}
	if target != "" {
		like := "%" + strings.ToLower(target) + "%"
		query = query.Where("LOWER(target) LIKE ? OR LOWER(url) LIKE ?", like, like)
	}
	var assets []db.Asset
	if err := query.Order("updated_at desc").Limit(limit).Find(&assets).Error; err != nil {
		return nil
	}
	out := make([]map[string]interface{}, 0, len(assets))
	for _, asset := range assets {
		out = append(out, map[string]interface{}{
			"target":   asset.Target,
			"url":      asset.URL,
			"protocol": asset.Protocol,
			"port":     asset.Port,
			"title":    truncateString(asset.Title, 120),
			"service":  truncateString(asset.Service, 100),
			"status":   asset.Status,
		})
	}
	return out
}

func loadFingerprintProducts(ctx context.Context, tenantID string, scope CopilotToolScope, product, target string, limit int) []string {
	query := scope.applyProjectScope(db.DB.WithContext(ctx).Model(&db.FingerprintHit{}).Where("tenant_id = ? AND product_name <> ''", tenantID))
	if product != "" {
		query = query.Where("LOWER(product_name) LIKE ?", "%"+strings.ToLower(product)+"%")
	}
	if target != "" {
		query = query.Where("LOWER(target) LIKE ?", "%"+strings.ToLower(target)+"%")
	}
	var products []string
	if err := query.Distinct("product_name").Limit(limit).Pluck("product_name", &products).Error; err != nil {
		return nil
	}
	return products
}

func loadDirRuleSamples(ctx context.Context, tenantID, product string, limit int) []map[string]interface{} {
	query := db.DB.WithContext(ctx).Where("tenant_id = ? AND enabled = ?", tenantID, true)
	if product != "" {
		query = query.Where("LOWER(product_name) LIKE ?", "%"+strings.ToLower(product)+"%")
	}
	var rules []db.DirRule
	if err := query.Order("updated_at desc").Limit(limit).Find(&rules).Error; err != nil {
		return nil
	}
	out := make([]map[string]interface{}, 0, len(rules))
	for _, rule := range rules {
		out = append(out, map[string]interface{}{
			"product_name": rule.ProductName,
			"path":         rule.Path,
			"source_file":  rule.SourceFile,
			"state":        rule.State,
		})
	}
	return out
}

func loadPocStrategySamples(ctx context.Context, tenantID, product string, limit int) []map[string]interface{} {
	query := db.DB.WithContext(ctx).Where("tenant_id = ? AND enabled = ?", tenantID, true)
	if product != "" {
		like := "%" + strings.ToLower(product) + "%"
		query = query.Where("LOWER(name) LIKE ? OR LOWER(tags) LIKE ? OR LOWER(description) LIKE ?", like, like, like)
	}
	var pocs []db.PocRule
	if err := query.Order("updated_at desc").Limit(limit).Find(&pocs).Error; err != nil {
		return nil
	}
	return summarizePocRules(pocs)
}

func loadWorkflowStrategySamples(ctx context.Context, tenantID, product string, limit int) []map[string]interface{} {
	query := db.DB.WithContext(ctx).Where("tenant_id = ? AND enabled = ?", tenantID, true)
	if product != "" {
		query = query.Where("LOWER(product_name) LIKE ?", "%"+strings.ToLower(product)+"%")
	}
	var workflows []db.WorkflowRule
	if err := query.Order("updated_at desc").Limit(limit).Find(&workflows).Error; err != nil {
		return nil
	}
	return summarizeWorkflowRules(workflows)
}

func buildDictionarySuggestions(product string, assets []map[string]interface{}, fingerprints []string, dirs, pocs, workflows []map[string]interface{}) []string {
	var suggestions []string
	if product != "" {
		suggestions = append(suggestions, fmt.Sprintf("围绕 %s 优先复用已有指纹命中和目录规则，先验证常见管理后台、API 文档、静态资源目录。", product))
	} else {
		suggestions = append(suggestions, "先按资产标题、服务和指纹命中聚类，再为高频产品维护小而准确的目录字典。")
	}
	if len(assets) > 0 && len(fingerprints) == 0 {
		suggestions = append(suggestions, "当前资产样本有服务信息但缺少指纹产品命中，建议先补强 Fingerprint 规则，再扩目录字典。")
	}
	if len(dirs) == 0 {
		suggestions = append(suggestions, "当前缺少匹配的目录规则，可先添加低风险只读路径，如 /login、/admin、/api、/swagger、/actuator。")
	}
	if len(pocs) > 0 && len(workflows) == 0 {
		suggestions = append(suggestions, "已有候选 POC 但缺少 Workflow 挂载，建议先建立产品到 POC 的草稿映射并用样本资产验证。")
	}
	if len(suggestions) == 1 {
		suggestions = append(suggestions, "保持字典小步迭代：先覆盖高置信产品，再根据任务结果补充路径，避免一次性加入过宽路径造成噪音。")
	}
	return suggestions
}

type pocRuleState struct {
	Exists         bool
	Enabled        bool
	State          string
	ExecutionClass string
	RiskLevel      string
}

func loadPocStateMap(ctx context.Context, tenantID string) map[string]pocRuleState {
	var pocs []db.PocRule
	if err := db.DB.WithContext(ctx).Where("tenant_id = ?", tenantID).Find(&pocs).Error; err != nil {
		return map[string]pocRuleState{}
	}
	out := make(map[string]pocRuleState, len(pocs))
	for _, poc := range pocs {
		state := pocRuleState{
			Exists: true, Enabled: poc.Enabled, State: poc.State,
			ExecutionClass: poc.ExecutionClass, RiskLevel: poc.RiskLevel,
		}
		out[strings.ToLower(poc.Name)] = state
		if poc.SourceFile != "" {
			out[strings.ToLower(poc.SourceFile)] = state
		}
	}
	return out
}

func loadFingerprintProductSet(ctx context.Context, tenantID string) map[string]bool {
	var products []string
	if err := db.DB.WithContext(ctx).Model(&db.FingerprintRule{}).
		Where("tenant_id = ? AND enabled = ?", tenantID, true).
		Distinct("product_name").Pluck("product_name", &products).Error; err != nil {
		return map[string]bool{}
	}
	out := make(map[string]bool, len(products))
	for _, product := range products {
		out[strings.ToLower(strings.TrimSpace(product))] = true
	}
	return out
}

func detectWorkflowConflicts(workflows []db.WorkflowRule, pocState map[string]pocRuleState, fingerprintProducts map[string]bool, limit int) []map[string]interface{} {
	byProductPoc := make(map[string][]db.WorkflowRule)
	byExact := make(map[string]int)
	for _, rule := range workflows {
		product := strings.ToLower(strings.TrimSpace(rule.ProductName))
		poc := strings.ToLower(strings.TrimSpace(rule.PocName))
		matchType := strings.ToLower(strings.TrimSpace(rule.MatchType))
		byProductPoc[product+"|"+poc] = append(byProductPoc[product+"|"+poc], rule)
		byExact[product+"|"+poc+"|"+matchType]++
	}

	var conflicts []map[string]interface{}
	add := func(kind, severity, message string, rule db.WorkflowRule) {
		if len(conflicts) >= limit {
			return
		}
		conflicts = append(conflicts, map[string]interface{}{
			"type":         kind,
			"severity":     severity,
			"message":      message,
			"product_name": rule.ProductName,
			"poc_name":     rule.PocName,
			"match_type":   rule.MatchType,
			"source_file":  rule.SourceFile,
			"enabled":      rule.Enabled,
			"state":        rule.State,
		})
	}

	reportedProductPoc := make(map[string]bool)
	for _, rule := range workflows {
		product := strings.ToLower(strings.TrimSpace(rule.ProductName))
		poc := strings.ToLower(strings.TrimSpace(rule.PocName))
		matchType := strings.ToLower(strings.TrimSpace(rule.MatchType))
		if product == "" || poc == "" || matchType == "" {
			add("incomplete_rule", "medium", "Workflow 存在空 product、poc 或 match_type 字段。", rule)
			continue
		}
		if byExact[product+"|"+poc+"|"+matchType] > 1 {
			add("duplicate_rule", "medium", "同一 product/poc/match_type 出现重复挂载。", rule)
		}
		key := product + "|" + poc
		if !reportedProductPoc[key] && len(byProductPoc[key]) > 1 {
			matchTypes := make(map[string]bool)
			for _, candidate := range byProductPoc[key] {
				matchTypes[strings.ToLower(candidate.MatchType)] = true
			}
			if len(matchTypes) > 1 {
				add("match_type_divergence", "low", "同一 product/poc 存在多个 match_type，请确认是否必要。", rule)
			}
			reportedProductPoc[key] = true
		}
		state, ok := pocState[poc]
		if !ok {
			add("missing_poc", "high", "Workflow 引用了不存在的 POC。", rule)
		} else if !state.Enabled {
			add("disabled_poc", "high", "Workflow 引用了已禁用的 POC。", rule)
		} else if db.PocRequiresSecondConfirmation(state.RiskLevel) {
			add("poc_requires_second_confirmation", "high", "Workflow 引用的 POC 为高风险或未分类执行风险，执行时必须二次确认。", rule)
		}
		if !isGeneralPOCWorkflowProduct(rule.ProductName) && !fingerprintProducts[product] {
			add("missing_fingerprint", "medium", "Workflow 产品缺少启用的 FingerprintRule 支撑，可能无法稳定命中。", rule)
		}
		if len(conflicts) >= limit {
			break
		}
	}
	return conflicts
}

type RunSandboxDebugTool struct {
	TenantID string
}

func (t *RunSandboxDebugTool) Name() string {
	return "RunSandboxDebug"
}

func (t *RunSandboxDebugTool) Description() string {
	return "将修改后的 POC 代码丢入沙箱运行，并同步等待运行结果。如果你修改了代码，必须调用此工具进行验证。如果返回失败，请读取日志继续修复。"
}

func (t *RunSandboxDebugTool) InputSchema() map[string]interface{} {
	return map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"agent_id": map[string]interface{}{
				"type":        "string",
				"description": "调试节点的 AgentID",
			},
			"target_url": map[string]interface{}{
				"type":        "string",
				"description": "目标 URL，如 https://example.com",
			},
			"poc_content": map[string]interface{}{
				"type":        "string",
				"description": "完整的 POC YAML 代码",
			},
			"proxy": map[string]interface{}{
				"type":        "string",
				"description": "代理配置（可选）",
			},
		},
		"required": []string{"agent_id", "target_url", "poc_content"},
	}
}

func (t *RunSandboxDebugTool) Execute(ctx context.Context, input json.RawMessage) (interface{}, error) {
	if routerRuntime().NotifyHub == nil {
		return nil, fmt.Errorf("agent notify hub is not ready")
	}

	var args struct {
		AgentID    string `json:"agent_id"`
		TargetURL  string `json:"target_url"`
		PocContent string `json:"poc_content"`
		Proxy      string `json:"proxy"`
	}
	if err := json.Unmarshal(input, &args); err != nil {
		return nil, err
	}
	args.AgentID = strings.TrimSpace(args.AgentID)
	args.TargetURL = strings.TrimSpace(args.TargetURL)
	args.PocContent = strings.TrimSpace(args.PocContent)
	args.Proxy = strings.TrimSpace(args.Proxy)

	if args.AgentID == "" || args.TargetURL == "" || args.PocContent == "" {
		return nil, fmt.Errorf("agent_id, target_url and poc_content are required")
	}
	if len(args.PocContent) > 256*1024 {
		return nil, fmt.Errorf("poc_content is too large")
	}
	if err := validateDebugTargetURL(args.TargetURL); err != nil {
		return nil, err
	}
	if err := validateDebugProxy(args.Proxy); err != nil {
		return nil, err
	}

	if _, err := validateOnlineDebugNode(t.TenantID, args.AgentID, func(node db.Node) error {
		if !isDebugCapableAgent(node.Version) {
			return errString("agent does not support poc debug; please upgrade agent")
		}
		return nil
	}); err != nil {
		return nil, err
	}

	session, resultChan, _, err := startTrackedDebugSession(t.TenantID, args.AgentID, "start_debug", args.PocContent, args.TargetURL, args.Proxy, 30, 10)
	if err != nil {
		return nil, err
	}
	defer pocDebugSessions.finish(session.SessionID)

	// 等待完成
	timer := time.NewTimer(35 * time.Second)
	defer timer.Stop()
	var latestResult map[string]interface{}
	var completeEvent map[string]interface{}

	for {
		select {
		case msg := <-resultChan:
			if msg["type"] == "debug_result" {
				latestResult = msg
			} else if msg["type"] == "debug_complete" {
				completeEvent = msg
				goto Done
			}
		case <-timer.C:
			abortDebugSession(session)
			return nil, fmt.Errorf("sandbox execution timeout after 35s")
		case <-ctx.Done():
			abortDebugSession(session)
			return nil, fmt.Errorf("context cancelled")
		}
	}

Done:
	if errStr, ok := completeEvent["error"].(string); ok && errStr != "" {
		return map[string]interface{}{
			"status": "failed",
			"error":  errStr,
		}, nil
	}

	if latestResult != nil {
		return map[string]interface{}{
			"status":    "hit",
			"matched":   true,
			"request":   latestResult["request"],
			"response":  latestResult["response"],
			"extracted": latestResult["extracted"],
		}, nil
	}

	return map[string]interface{}{
		"status":  "miss",
		"matched": false,
		"message": "POC 执行完成，但未匹配目标特征",
	}, nil
}

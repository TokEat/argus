package api

import (
	"context"

	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"github.com/TokEat/argus/server/internal/db"

	"gopkg.in/yaml.v3"
)

func taskAttemptIDs(ctx context.Context, tenantID, taskID string) ([]string, error) {
	var ids []string
	if err := db.DB.WithContext(ctx).Model(&db.SubTask{}).Where("tenant_id = ? AND root_task_id = ?", tenantID, taskID).Pluck("id", &ids).Error; err != nil {
		return nil, fmt.Errorf("load task attempts: %w", err)
	}
	return ids, nil
}

func uniqueRiskValidationHits(hits []db.FingerprintHit) []db.FingerprintHit {
	seen := make(map[string]struct{}, len(hits))
	out := make([]db.FingerprintHit, 0, len(hits))
	for _, hit := range hits {
		target := strings.TrimSpace(hit.Target)
		product := strings.TrimSpace(hit.ProductName)
		if target == "" || product == "" {
			continue
		}
		key := strings.ToLower(target) + "\x00" + strings.ToLower(product)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		hit.Target = target
		hit.ProductName = product
		out = append(out, hit)
	}
	return out
}

func pocReferenceAliases(raw string) []string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return nil
	}
	aliases := map[string]struct{}{value: {}}
	base := strings.ToLower(filepath.Base(value))
	aliases[base] = struct{}{}
	ext := strings.ToLower(filepath.Ext(base))
	withoutExt := strings.TrimSuffix(base, ext)
	aliases[withoutExt] = struct{}{}
	if ext == "" {
		aliases[base+".yaml"] = struct{}{}
		aliases[base+".yml"] = struct{}{}
	}
	return sortedSetKeys(aliases)
}

func pocRuleAliases(rule db.PocRule) []string {
	aliases := make(map[string]struct{})
	for _, value := range []string{rule.Name, rule.SourceFile} {
		for _, alias := range pocReferenceAliases(value) {
			aliases[alias] = struct{}{}
		}
	}
	return sortedSetKeys(aliases)
}

func findPocRuleByReference(byAlias map[string]db.PocRule, raw string) (db.PocRule, bool) {
	for _, alias := range pocReferenceAliases(raw) {
		if rule, exists := byAlias[alias]; exists {
			return rule, true
		}
	}
	return db.PocRule{}, false
}

func appendRiskValidationExcluded(items *[]riskValidationExcluded, seen map[string]struct{}, workflow db.WorkflowRule, reason string) {
	key := strings.ToLower(workflow.ProductName) + "\x00" + strings.ToLower(workflow.PocName) + "\x00" + reason
	if _, exists := seen[key]; exists {
		return
	}
	seen[key] = struct{}{}
	*items = append(*items, riskValidationExcluded{
		Product: strings.TrimSpace(workflow.ProductName), PocName: strings.TrimSpace(workflow.PocName),
		Reason: reason, Workflow: strings.TrimSpace(workflow.SourceFile),
	})
}

func appendSpecifiedRiskValidationExcluded(items *[]riskValidationExcluded, seen map[string]struct{}, pocReference, reason string) {
	key := "specified\x00" + strings.ToLower(strings.TrimSpace(pocReference)) + "\x00" + reason
	if _, exists := seen[key]; exists {
		return
	}
	seen[key] = struct{}{}
	*items = append(*items, riskValidationExcluded{
		Product: "specified", PocName: strings.TrimSpace(pocReference), Reason: reason,
	})
}

func isSafeRiskValidationPocFile(fileName string) bool {
	fileName = strings.TrimSpace(fileName)
	ext := strings.ToLower(filepath.Ext(fileName))
	return fileName != "" && fileName == filepath.Base(fileName) &&
		!strings.ContainsAny(fileName, "/\\\r\n\x00") && (ext == ".yaml" || ext == ".yml")
}

func isSupportedWorkflowMatchType(matchType string) bool {
	switch strings.ToLower(strings.TrimSpace(matchType)) {
	case "root", "base", "dir":
		return true
	default:
		return false
	}
}

func riskValidationEndpoints(target, matchType string) []string {
	target = strings.TrimSpace(target)
	matchType = strings.ToLower(strings.TrimSpace(matchType))
	if target == "" || !isSupportedWorkflowMatchType(matchType) {
		return nil
	}
	if !strings.Contains(target, "://") {
		if matchType == "root" {
			return []string{target}
		}
		return nil
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil
	}
	root := parsed.Scheme + "://" + parsed.Host
	switch matchType {
	case "root":
		return []string{root}
	case "base":
		if parsed.Path != "" && parsed.Path != "/" {
			return []string{target}
		}
	case "dir":
		if parsed.Path == "" || parsed.Path == "/" {
			return nil
		}
		parts := strings.Split(parsed.Path, "/")
		seen := make(map[string]struct{})
		endpoints := make([]string, 0, len(parts)-1)
		for i := 1; i < len(parts); i++ {
			endpoint := root + strings.Join(parts[:i], "/")
			if _, exists := seen[endpoint]; exists {
				continue
			}
			seen[endpoint] = struct{}{}
			endpoints = append(endpoints, endpoint)
		}
		return endpoints
	}
	return nil
}

func loadPocArsenalContent(ctx context.Context, tenantID string, pocs map[uint]db.PocRule) (map[string]string, error) {
	artifactSet := make(map[string]struct{})
	for _, poc := range pocs {
		if strings.TrimSpace(poc.ArtifactID) != "" {
			artifactSet[poc.ArtifactID] = struct{}{}
		}
	}
	artifactIDs := sortedSetKeys(artifactSet)
	out := make(map[string]string, len(artifactIDs))
	if len(artifactIDs) == 0 {
		return out, nil
	}
	var arsenals []db.Arsenal
	if err := db.DB.WithContext(ctx).Select("id", "content").Where("tenant_id = ? AND id IN ?", tenantID, artifactIDs).Find(&arsenals).Error; err != nil {
		return nil, fmt.Errorf("load POC template content: %w", err)
	}
	for _, arsenal := range arsenals {
		out[arsenal.ID] = arsenal.Content
	}
	return out, nil
}

func estimateNucleiTemplateRequests(content string) (int64, string) {
	if strings.TrimSpace(content) == "" {
		return 1, "fallback_one_request"
	}
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(content), &document); err != nil || len(document.Content) == 0 {
		return 1, "fallback_one_request"
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return 1, "fallback_one_request"
	}
	protocolKeys := map[string]struct{}{
		"http": {}, "requests": {}, "dns": {}, "tcp": {}, "network": {},
		"ssl": {}, "websocket": {}, "headless": {}, "code": {},
	}
	var total int64
	for i := 0; i+1 < len(root.Content); i += 2 {
		key := strings.ToLower(strings.TrimSpace(root.Content[i].Value))
		if _, supported := protocolKeys[key]; !supported {
			continue
		}
		total = saturatingAdd(total, estimateNucleiProtocolNode(root.Content[i+1]))
	}
	if total <= 0 {
		return 1, "fallback_one_request"
	}
	return total, "template_upper_bound"
}

func estimateNucleiProtocolNode(node *yaml.Node) int64 {
	if node == nil {
		return 0
	}
	if node.Kind != yaml.SequenceNode {
		return estimateNucleiRequestBlock(node)
	}
	var total int64
	for _, block := range node.Content {
		total = saturatingAdd(total, estimateNucleiRequestBlock(block))
	}
	return total
}

func estimateNucleiRequestBlock(node *yaml.Node) int64 {
	if node == nil || node.Kind != yaml.MappingNode {
		return 1
	}
	base := int64(1)
	attack := ""
	payloadSizes := make([]int64, 0)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := strings.ToLower(strings.TrimSpace(node.Content[i].Value))
		value := node.Content[i+1]
		switch key {
		case "path", "raw", "inputs":
			if size := yamlNodeCardinality(value); size > base {
				base = size
			}
		case "attack", "attack-type":
			attack = strings.ToLower(strings.TrimSpace(value.Value))
		case "payloads":
			if value.Kind == yaml.MappingNode {
				for payloadIndex := 1; payloadIndex < len(value.Content); payloadIndex += 2 {
					payloadSizes = append(payloadSizes, yamlNodeCardinality(value.Content[payloadIndex]))
				}
			}
		}
	}
	multiplier := int64(1)
	if len(payloadSizes) > 0 {
		switch attack {
		case "clusterbomb":
			for _, size := range payloadSizes {
				multiplier = saturatingMultiply(multiplier, size)
			}
		default:
			for _, size := range payloadSizes {
				if size > multiplier {
					multiplier = size
				}
			}
		}
	}
	return saturatingMultiply(base, multiplier)
}

func yamlNodeCardinality(node *yaml.Node) int64 {
	if node == nil {
		return 1
	}
	if node.Kind == yaml.SequenceNode {
		if len(node.Content) == 0 {
			return 1
		}
		return int64(len(node.Content))
	}
	return 1
}

func normalizePreviewSeverity(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return "unknown"
	}
	return value
}

func saturatingAdd(left, right int64) int64 {
	if left >= maxEstimatedTemplateRequests || right >= maxEstimatedTemplateRequests-left {
		return maxEstimatedTemplateRequests
	}
	return left + right
}

func saturatingMultiply(left, right int64) int64 {
	if left <= 0 || right <= 0 {
		return 0
	}
	if left >= maxEstimatedTemplateRequests/right {
		return maxEstimatedTemplateRequests
	}
	return left * right
}

func sortedSetKeys(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func sortedStringMapKeys(values map[string]string) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func riskValidationPlanHash(tenantID string, preview riskValidationPreview) string {
	type hashCandidate struct {
		Endpoint                   string   `json:"endpoint"`
		Products                   []string `json:"products"`
		MatchTypes                 []string `json:"match_types"`
		PocName                    string   `json:"poc_name"`
		PocFile                    string   `json:"poc_file"`
		PocContentHash             string   `json:"poc_content_hash"`
		Severity                   string   `json:"severity"`
		ExecutionClass             string   `json:"execution_class"`
		RiskLevel                  string   `json:"risk_level"`
		RequiresSecondConfirmation bool     `json:"requires_second_confirmation"`
		RequestEstimate            int64    `json:"request_estimate"`
	}
	payload := struct {
		TenantID      string          `json:"tenant_id"`
		ProjectID     string          `json:"project_id"`
		TaskID        string          `json:"task_id"`
		RuleVersion   string          `json:"rule_version"`
		ConfigVersion int             `json:"config_version"`
		Candidates    []hashCandidate `json:"candidates"`
	}{
		TenantID: tenantID, ProjectID: preview.ProjectID, TaskID: preview.TaskID,
		RuleVersion: preview.RuleVersion, ConfigVersion: preview.ConfigVersion,
		Candidates: make([]hashCandidate, 0, len(preview.Candidates)),
	}
	for _, candidate := range preview.Candidates {
		payload.Candidates = append(payload.Candidates, hashCandidate{
			Endpoint: candidate.Endpoint, Products: candidate.Products, MatchTypes: candidate.MatchTypes,
			PocName: candidate.PocName, PocFile: candidate.PocFile,
			PocContentHash: candidate.PocContentHash, Severity: candidate.Severity,
			ExecutionClass: candidate.ExecutionClass, RiskLevel: candidate.RiskLevel,
			RequiresSecondConfirmation: candidate.RequiresSecondConfirmation,
			RequestEstimate:            candidate.EstimatedRequests,
		})
	}
	encoded, _ := json.Marshal(payload)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

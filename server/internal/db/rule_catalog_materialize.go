package db

import (
	"crypto/md5"
	"encoding/json"

	"fmt"

	"path/filepath"

	"sort"
	"strconv"
	"strings"

	"github.com/TokEat/argus/shared/proto/go/activefingerprint"
	"gopkg.in/yaml.v3"
)

type materializedRuleCatalog struct {
	fingerprints  []FingerprintRule
	workflows     []WorkflowRule
	dirs          []DirRule
	activeFingers []ActiveFingerprintRule
	pocs          []PocRule
	errors        []string
}

func materializeRuleCatalog(arsenals []Arsenal) materializedRuleCatalog {
	var out materializedRuleCatalog

	for _, arsenal := range arsenals {
		sanitizeArsenalTextFields(&arsenal)
		switch CanonicalArsenalType(arsenal.Type) {
		case "finger":
			rows, err := materializeFingerprintRules(arsenal)
			if err != nil {
				out.errors = append(out.errors, err.Error())
				continue
			}
			out.fingerprints = append(out.fingerprints, rows...)
		case "workflow":
			rows, err := materializeWorkflowRules(arsenal)
			if err != nil {
				out.errors = append(out.errors, err.Error())
				continue
			}
			out.workflows = append(out.workflows, rows...)
		case "dir":
			rows, err := materializeDirRules(arsenal)
			if err != nil {
				out.errors = append(out.errors, err.Error())
				continue
			}
			out.dirs = append(out.dirs, rows...)
		case "poc":
			rule, err := materializePocRule(arsenal)
			if err != nil {
				out.errors = append(out.errors, err.Error())
				continue
			}
			out.pocs = append(out.pocs, rule)
		case "active_fingerprint":
			rule, err := materializeActiveFingerprintRule(arsenal)
			if err != nil {
				out.errors = append(out.errors, err.Error())
				continue
			}
			out.activeFingers = append(out.activeFingers, rule)
		}
	}

	return out
}

func materializeActiveFingerprintRule(arsenal Arsenal) (ActiveFingerprintRule, error) {
	classification, err := activefingerprint.Inspect(arsenal.FileName, []byte(sanitizePostgresText(arsenal.Content)))
	if err != nil {
		return ActiveFingerprintRule{}, fmt.Errorf("active fingerprint %s is invalid: %w", arsenal.FileName, err)
	}
	reasons, _ := json.Marshal(classification.Reasons)
	return ActiveFingerprintRule{
		TenantID: arsenal.TenantID, ArtifactID: arsenal.ID, SourceFile: arsenal.FileName,
		Name: classification.ID, ProductName: classification.Product, ContentHash: arsenal.Hash,
		Version: arsenal.Version, State: arsenal.State, Enabled: arsenal.State == "Approved",
		DeclaredAutoProfile: classification.DeclaredProfile, ComputedAutoProfile: classification.ComputedProfile,
		AutoEligible: classification.AutoEligible, MaxRequests: classification.MaxRequests,
		ClassificationReason: string(reasons),
	}, nil
}

func materializeFingerprintRules(arsenal Arsenal) ([]FingerprintRule, error) {
	content := sanitizePostgresText(arsenal.Content)

	var single struct {
		Category string      `json:"category"`
		Product  string      `json:"product"`
		Rule     string      `json:"rule"`
		Tags     interface{} `json:"tags"`
	}
	if err := json.Unmarshal([]byte(content), &single); err == nil && strings.TrimSpace(single.Product) != "" && strings.TrimSpace(single.Rule) != "" {
		category := strings.TrimSpace(single.Category)
		if category == "" {
			category = "web"
		}
		return []FingerprintRule{{
			TenantID:    arsenal.TenantID,
			ArtifactID:  arsenal.ID,
			SourceFile:  arsenal.FileName,
			ProductName: strings.TrimSpace(single.Product),
			RuleExpr:    strings.TrimSpace(single.Rule),
			Category:    category,
			ContentHash: arsenal.Hash,
			Version:     arsenal.Version,
			State:       arsenal.State,
			Enabled:     arsenal.State == "Approved",
		}}, nil
	}

	var raw map[string]interface{}
	if err := yaml.Unmarshal([]byte(content), &raw); err != nil {
		return nil, fmt.Errorf("finger yaml parse failed for %s: %w", arsenal.FileName, err)
	}

	rows := make([]FingerprintRule, 0)
	for productName, value := range raw {
		rules := toStringSlice(value)
		for _, ruleExpr := range rules {
			ruleExpr = strings.TrimSpace(ruleExpr)
			if ruleExpr == "" {
				continue
			}
			rows = append(rows, FingerprintRule{
				TenantID:    arsenal.TenantID,
				ArtifactID:  arsenal.ID,
				SourceFile:  arsenal.FileName,
				ProductName: strings.TrimSpace(productName),
				RuleExpr:    ruleExpr,
				Category:    "web",
				ContentHash: arsenal.Hash,
				Version:     arsenal.Version,
				State:       arsenal.State,
				Enabled:     arsenal.State == "Approved",
			})
		}
	}
	return rows, nil
}

func materializeWorkflowRules(arsenal Arsenal) ([]WorkflowRule, error) {
	content := sanitizePostgresText(arsenal.Content)

	var single struct {
		MatchType string `json:"match_type"`
		Poc       string `json:"poc"`
		Product   string `json:"product"`
	}
	if err := json.Unmarshal([]byte(content), &single); err == nil && strings.TrimSpace(single.Product) != "" && strings.TrimSpace(single.Poc) != "" {
		matchType := strings.ToLower(strings.TrimSpace(single.MatchType))
		if matchType == "" {
			matchType = "root"
		}
		return []WorkflowRule{{
			TenantID:    arsenal.TenantID,
			ArtifactID:  arsenal.ID,
			SourceFile:  arsenal.FileName,
			ProductName: strings.TrimSpace(single.Product),
			PocName:     strings.TrimSpace(single.Poc),
			MatchType:   matchType,
			ContentHash: arsenal.Hash,
			Version:     arsenal.Version,
			State:       arsenal.State,
			Enabled:     arsenal.State == "Approved",
		}}, nil
	}

	type workflowEntry struct {
		Type []string `yaml:"type"`
		Pocs []string `yaml:"pocs"`
	}

	var raw map[string]workflowEntry
	if err := yaml.Unmarshal([]byte(content), &raw); err != nil {
		return nil, fmt.Errorf("workflow yaml parse failed for %s: %w", arsenal.FileName, err)
	}

	rows := make([]WorkflowRule, 0)
	for productName, entry := range raw {
		for _, pocName := range entry.Pocs {
			pocName = strings.TrimSpace(pocName)
			if pocName == "" {
				continue
			}
			for _, matchType := range entry.Type {
				matchType = strings.ToLower(strings.TrimSpace(matchType))
				if matchType == "" {
					continue
				}
				rows = append(rows, WorkflowRule{
					TenantID:    arsenal.TenantID,
					ArtifactID:  arsenal.ID,
					SourceFile:  arsenal.FileName,
					ProductName: strings.TrimSpace(productName),
					PocName:     pocName,
					MatchType:   matchType,
					ContentHash: arsenal.Hash,
					Version:     arsenal.Version,
					State:       arsenal.State,
					Enabled:     arsenal.State == "Approved",
				})
			}
		}
	}
	return rows, nil
}

func materializeDirRules(arsenal Arsenal) ([]DirRule, error) {
	content := sanitizePostgresText(arsenal.Content)

	var single struct {
		Path    string `json:"path"`
		Product string `json:"product"`
	}
	if err := json.Unmarshal([]byte(content), &single); err == nil && strings.TrimSpace(single.Product) != "" && strings.TrimSpace(single.Path) != "" {
		return []DirRule{{
			TenantID:    arsenal.TenantID,
			ArtifactID:  arsenal.ID,
			SourceFile:  arsenal.FileName,
			Path:        strings.TrimSpace(single.Path),
			ProductName: strings.TrimSpace(single.Product),
			ContentHash: arsenal.Hash,
			Version:     arsenal.Version,
			State:       arsenal.State,
			Enabled:     arsenal.State == "Approved",
		}}, nil
	}

	var raw map[string]interface{}
	if err := yaml.Unmarshal([]byte(content), &raw); err != nil {
		return nil, fmt.Errorf("dir yaml parse failed for %s: %w", arsenal.FileName, err)
	}

	rows := make([]DirRule, 0)
	for productName, value := range raw {
		paths := toStringSlice(value)
		for _, probePath := range paths {
			probePath = strings.TrimSpace(probePath)
			if probePath == "" {
				continue
			}
			rows = append(rows, DirRule{
				TenantID:    arsenal.TenantID,
				ArtifactID:  arsenal.ID,
				SourceFile:  arsenal.FileName,
				Path:        probePath,
				ProductName: strings.TrimSpace(productName),
				ContentHash: arsenal.Hash,
				Version:     arsenal.Version,
				State:       arsenal.State,
				Enabled:     arsenal.State == "Approved",
			})
		}
	}
	return rows, nil
}

func materializePocRule(arsenal Arsenal) (PocRule, error) {
	meta := parsePocMeta([]byte(arsenal.Content))
	executionClass, err := NormalizePocExecutionClass(meta.executionClass)
	if err != nil {
		return PocRule{}, fmt.Errorf("poc governance metadata invalid for %s: %w", arsenal.FileName, err)
	}
	riskLevel, err := NormalizePocRiskLevel(meta.riskLevel)
	if err != nil {
		return PocRule{}, fmt.Errorf("poc governance metadata invalid for %s: %w", arsenal.FileName, err)
	}
	name := meta.id
	if name == "" {
		ext := filepath.Ext(arsenal.FileName)
		name = strings.TrimSuffix(arsenal.FileName, ext)
	}

	return PocRule{
		TenantID:            arsenal.TenantID,
		ArtifactID:          arsenal.ID,
		SourceFile:          arsenal.FileName,
		Name:                name,
		TargetProduct:       meta.targetProduct,
		CVE:                 meta.cve,
		CompatibilityStatus: meta.compatibilityStatus,
		SourceVersion:       meta.sourceVersion,
		ContentHash:         arsenal.Hash,
		Severity:            meta.severity,
		ExecutionClass:      executionClass,
		RiskLevel:           riskLevel,
		Tags:                meta.tags,
		Author:              meta.author,
		Description:         meta.description,
		Version:             arsenal.Version,
		State:               arsenal.State,
		Enabled:             arsenal.State == "Approved",
	}, nil
}

type pocMeta struct {
	id                  string
	severity            string
	tags                string
	author              string
	description         string
	targetProduct       string
	cve                 string
	compatibilityStatus string
	sourceVersion       string
	executionClass      string
	riskLevel           string
}

func parsePocMeta(content []byte) pocMeta {
	text := sanitizePostgresText(string(content))
	content = []byte(text)
	meta := pocMeta{
		compatibilityStatus: "unknown",
		executionClass:      PocExecutionClassDetection,
		riskLevel:           PocRiskLevelUnknown,
	}
	type nucleiYAML struct {
		ID   string `yaml:"id"`
		Info struct {
			Name           string      `yaml:"name"`
			Severity       string      `yaml:"severity"`
			Author         interface{} `yaml:"author"`
			Tags           interface{} `yaml:"tags"`
			Description    string      `yaml:"description"`
			Classification struct {
				CVEID interface{} `yaml:"cve-id"`
			} `yaml:"classification"`
			Metadata map[string]interface{} `yaml:"metadata"`
		} `yaml:"info"`
	}
	var parsed nucleiYAML
	if err := yaml.Unmarshal(content, &parsed); err == nil {
		meta.id = strings.TrimSpace(parsed.ID)
		meta.severity = strings.ToLower(strings.TrimSpace(parsed.Info.Severity))
		meta.tags = stringifyPocMetaValue(parsed.Info.Tags)
		meta.author = stringifyPocMetaValue(parsed.Info.Author)
		meta.description = truncatePocDescription(parsed.Info.Description)
		meta.cve = normalizePocCVE(stringifyPocMetaValue(parsed.Info.Classification.CVEID))
		meta.targetProduct = strings.TrimSpace(firstPocMetadataValue(parsed.Info.Metadata, "product", "vendor", "fofa-query", "shodan-query"))
		meta.sourceVersion = strings.TrimSpace(firstPocMetadataValue(parsed.Info.Metadata, "version", "source_version", "template-version"))
		meta.executionClass = strings.TrimSpace(firstPocMetadataValue(parsed.Info.Metadata, "argus-execution-class", "argus_execution_class", "execution-class", "execution_class"))
		if meta.executionClass == "" {
			meta.executionClass = PocExecutionClassDetection
		}
		if meta.id != "" || strings.TrimSpace(parsed.Info.Name) != "" {
			meta.compatibilityStatus = "indexed"
		}
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "id:"):
			if meta.id == "" {
				meta.id = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
			}
		case strings.HasPrefix(line, "severity:"):
			if meta.severity == "" || meta.severity == "info" {
				meta.severity = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "severity:")))
			}
		case strings.HasPrefix(line, "tags:"):
			if meta.tags == "" {
				meta.tags = strings.TrimSpace(strings.TrimPrefix(line, "tags:"))
			}
		case strings.HasPrefix(line, "author:"):
			if meta.author == "" {
				meta.author = strings.TrimSpace(strings.TrimPrefix(line, "author:"))
			}
		case strings.HasPrefix(line, "description:"):
			if meta.description == "" {
				meta.description = truncatePocDescription(strings.TrimSpace(strings.TrimPrefix(line, "description:")))
			}
		case strings.HasPrefix(line, "cve-id:"):
			if meta.cve == "" {
				meta.cve = normalizePocCVE(strings.TrimSpace(strings.TrimPrefix(line, "cve-id:")))
			}
		}
	}
	meta.riskLevel = PocRiskLevelFromNucleiSeverity(meta.severity)
	if meta.severity == "" {
		meta.severity = "info"
	}
	return meta
}

func stringifyPocMetaValue(value interface{}) string {
	if value == nil {
		return ""
	}
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(sanitizePostgresText(v))
	case []interface{}:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if s := stringifyPocMetaValue(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	case []string:
		return sanitizePostgresText(strings.Join(v, ","))
	default:
		return strings.TrimSpace(sanitizePostgresText(fmt.Sprint(v)))
	}
}

func firstPocMetadataValue(metadata map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if metadata == nil {
			return ""
		}
		for actualKey, value := range metadata {
			if strings.EqualFold(actualKey, key) {
				return stringifyPocMetaValue(value)
			}
		}
	}
	return ""
}

func normalizePocCVE(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "nil") || strings.EqualFold(value, "<nil>") {
		return ""
	}
	return strings.ToUpper(value)
}

func truncatePocDescription(desc string) string {
	return truncateUTF8Runes(strings.TrimSpace(desc), maxPocDescriptionRunes)
}

func toStringSlice(value interface{}) []string {
	switch v := value.(type) {
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []string{v}
	default:
		return nil
	}
}

func normalizeStringSlice(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(sanitizePostgresText(item))
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func marshalJSONText(v interface{}) string {
	if v == nil {
		return "[]"
	}
	data, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(data)
}

func buildArsenalAggregateHash(arsenals []Arsenal) string {
	if len(arsenals) == 0 {
		return ""
	}

	parts := make([]string, 0, len(arsenals))
	for _, arsenal := range arsenals {
		parts = append(parts,
			arsenal.TenantID+"|"+
				CanonicalArsenalType(arsenal.Type)+"|"+
				arsenal.FileName+"|"+
				arsenal.Hash+"|"+
				arsenal.State+"|"+
				strconv.Itoa(arsenal.Version),
		)
	}
	sort.Strings(parts)
	return fmt.Sprintf("%x", md5.Sum([]byte(strings.Join(parts, "\n"))))
}

func summarizeRuleCatalogErrors(items []string) string {
	if len(items) == 0 {
		return ""
	}
	message := strings.Join(items, " | ")
	return truncateUTF8Runes(message, maxRuleCatalogErrorMessage)
}

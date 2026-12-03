package api

import (
	"encoding/json"
	"fmt"

	"net/http"
	"strings"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

type mcpRuleContextRequest struct {
	Action       string `json:"action"`
	URI          string `json:"uri"`
	AgentID      string `json:"agent_id"`
	ProductName  string `json:"product_name"`
	PocName      string `json:"poc_name"`
	Limit        int    `json:"limit"`
	Query        string `json:"query"`
	RangeStart   int    `json:"range_start"`
	RangeEnd     int    `json:"range_end"`
	Missing      string `json:"missing"`
	IncludeNames *bool  `json:"include_names"`
}

type mcpRuleDebugRequest struct {
	RuleType        string   `json:"rule_type"`
	AgentID         string   `json:"agent_id"`
	TargetURL       string   `json:"target_url"`
	Proxy           string   `json:"proxy"`
	TimeoutSec      int32    `json:"timeout_sec"`
	ProductName     string   `json:"product_name"`
	Rule            string   `json:"rule"`
	IncludeDir      bool     `json:"include_dir"`
	IncludePoc      bool     `json:"include_poc"`
	WorkflowProduct string   `json:"workflow_product"`
	WorkflowTypes   []string `json:"workflow_types"`
	WorkflowPocs    []string `json:"workflow_pocs"`
	PocContent      string   `json:"poc_content"`
	FileName        string   `json:"file_name"`
	Content         string   `json:"content"`
	Paths           []string `json:"paths"`
	RiskConfirmed   bool     `json:"risk_confirmed"`
}

type mcpRuleSaveRequest struct {
	RuleType      string   `json:"rule_type"`
	FileName      string   `json:"file_name"`
	Content       string   `json:"content"`
	ProductName   string   `json:"product_name"`
	Rules         []string `json:"rules"`
	WorkflowTypes []string `json:"workflow_types"`
	WorkflowPocs  []string `json:"workflow_pocs"`
	Type          []string `json:"type"`
	Pocs          []string `json:"pocs"`
	Paths         []string `json:"paths"`
	RiskLevel     string   `json:"risk_level"`
	Intent        string   `json:"intent"`
}

type mcpRuleApplyRequest struct {
	Action     string `json:"action"`
	RuleType   string `json:"rule_type"`
	FileName   string `json:"file_name"`
	Hash       string `json:"hash"`
	Version    int    `json:"version"`
	ArtifactID string `json:"artifact_id"`
}

type mcpDebugTranscript struct {
	Status          string                   `json:"status"`
	Matched         bool                     `json:"matched"`
	Logs            []map[string]interface{} `json:"logs,omitempty"`
	Results         []map[string]interface{} `json:"results,omitempty"`
	Complete        map[string]interface{}   `json:"complete,omitempty"`
	MatchedProducts []string                 `json:"matched_products,omitempty"`
	PocHits         []map[string]interface{} `json:"poc_hits,omitempty"`
	MCPGuidance     gin.H                    `json:"mcp_guidance,omitempty"`
}

func mcpRuleContext(c *gin.Context) {
	tenantID := currentTenantID(c)
	var req mcpRuleContextRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	switch req.Action {
	case "help":
		mcpContextHelp(c)
	case "resources":
		mcpContextResources(c)
	case "quickstart":
		mcpContextQuickstart(c)
	case "lifecycle_policy":
		mcpContextLifecyclePolicy(c)
	case "resource":
		mcpContextResource(c, req.URI)
	case "agents":
		mcpContextAgents(c, tenantID)
	case "coverage":
		mcpContextCoverage(c, tenantID, req)
	case "workflow_links":
		mcpContextWorkflowLinks(c, tenantID, req.ProductName, req.PocName, req.Limit)
	case "workflow_recommend":
		scope := newCopilotToolScope(c, "mcp_rule")
		mcpContextWorkflowTool(c, (&RecommendWorkflowRulesTool{TenantID: tenantID, Scope: scope}).Execute, req)
	case "workflow_conflicts":
		mcpContextWorkflowTool(c, (&DetectWorkflowConflictsTool{TenantID: tenantID}).Execute, req)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported context action"})
	}
}

func mcpRuleDebug(c *gin.Context) {
	var req mcpRuleDebugRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	switch normalizeMCPRuleType(req.RuleType) {
	case "finger":
		mcpRuleDebugFingerprint(c, req)
	case "dir":
		req.IncludeDir = true
		mcpRuleDebugFingerprint(c, req)
	case "workflow":
		req.IncludePoc = true
		mcpRuleDebugFingerprint(c, req)
	case "poc":
		body, _ := json.Marshal(mcpPOCDebugRequest{
			AgentID:    req.AgentID,
			TargetURL:  req.TargetURL,
			PocContent: req.PocContent,
			Proxy:      req.Proxy,
			TimeoutSec: req.TimeoutSec,
		})
		resetJSONBody(c, body)
		mcpPOCDebug(c)
	case "active_fingerprint":
		mcpRuleDebugActiveFingerprint(c, req)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "rule_type must be fingerprint, behavior_probe, poc, workflow or dir"})
	}
}

func mcpRuleSave(c *gin.Context) {
	tenantID := currentTenantID(c)
	actorID := currentUserID(c)
	var req mcpRuleSaveRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	var (
		resp gin.H
		err  error
	)
	switch normalizeMCPRuleType(req.RuleType) {
	case "finger":
		resp, err = saveMCPFingerprintDraft(tenantID, req, actorID)
	case "workflow":
		resp, err = saveMCPWorkflowDraft(tenantID, req, actorID)
	case "dir":
		resp, err = saveMCPDirDraft(tenantID, req, actorID)
	case "poc":
		resp, err = saveMCPPOCDraft(tenantID, req, actorID)
	case "active_fingerprint":
		resp, err = saveMCPActiveFingerprintDraft(tenantID, req, actorID)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "rule_type must be fingerprint, behavior_probe, poc, workflow or dir"})
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	intent := normalizeMCPIntent(req.Intent)
	resp["intent"] = intent
	resp["mcp_guidance"] = mcpSaveGuidance(publicMCPRuleType(normalizeMCPRuleType(req.RuleType)), intent)
	c.JSON(http.StatusOK, resp)
}

func mcpRuleApply(c *gin.Context) {
	tenantID := currentTenantID(c)
	if !roleAtLeast(tenantID, c.GetString("role"), "admin") {
		c.JSON(http.StatusForbidden, gin.H{"error": "admin role required"})
		return
	}
	var req mcpRuleApplyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	if strings.TrimSpace(req.Hash) == "" || req.Version <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "hash and version are required for lifecycle actions"})
		return
	}
	switch req.Action {
	case "publish":
		mcpRulePublish(c, tenantID, req)
	case "deprecate":
		mcpRuleDeprecate(c, tenantID, req)
	case "rollback":
		mcpRuleRollback(c, tenantID, req)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "action must be publish, deprecate or rollback"})
	}
}

func saveMCPFingerprintDraft(tenantID string, req mcpRuleSaveRequest, actorID string) (gin.H, error) {
	fileName := strings.TrimSpace(req.FileName)
	if fileName == "" {
		fileName = "finger.yaml"
	}
	if err := validateDraftFileName(fileName, true); err != nil {
		return nil, err
	}
	arsenal, content, err := loadMCPDictArsenal(tenantID, "finger", fileName)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Content) != "" {
		data := map[string][]string{}
		if err := yaml.Unmarshal([]byte(req.Content), &data); err != nil {
			return nil, fmt.Errorf("content is not valid fingerprint YAML: %w", err)
		}
		content = req.Content
	}
	product := strings.TrimSpace(req.ProductName)
	if product != "" || len(req.Rules) > 0 {
		if product == "" || len(req.Rules) == 0 {
			return nil, fmt.Errorf("product_name and rules are required together")
		}
		rules := cleanStringSlice(req.Rules)
		if len(rules) == 0 {
			return nil, fmt.Errorf("rules must contain at least one entry")
		}
		content, err = upsertYAMLMappingKey(content, product, rules)
		if err != nil {
			return nil, err
		}
	}
	if err := validateMCPStringListDict(content, "fingerprint draft is empty"); err != nil {
		return nil, err
	}
	return saveMCPYAMLDraft(arsenal, content, "fingerprint", actorID)
}

func saveMCPWorkflowDraft(tenantID string, req mcpRuleSaveRequest, actorID string) (gin.H, error) {
	fileName := strings.TrimSpace(req.FileName)
	if fileName == "" {
		fileName = "workflow.yaml"
	}
	if err := validateDraftFileName(fileName, true); err != nil {
		return nil, err
	}
	arsenal, content, err := loadMCPDictArsenal(tenantID, "workflow", fileName)
	if err != nil {
		return nil, err
	}
	data := map[string]WorkflowEntry{}
	if strings.TrimSpace(content) != "" {
		if err := yaml.Unmarshal([]byte(content), &data); err != nil {
			return nil, fmt.Errorf("failed to parse existing workflow yaml: %w", err)
		}
	}
	if strings.TrimSpace(req.Content) != "" {
		if err := yaml.Unmarshal([]byte(req.Content), &data); err != nil {
			return nil, fmt.Errorf("content is not valid workflow YAML: %w", err)
		}
		content = req.Content
	}
	product := strings.TrimSpace(req.ProductName)
	types := cleanStringSlice(firstNonEmptyStringSlice(req.WorkflowTypes, req.Type))
	pocs := cleanStringSlice(firstNonEmptyStringSlice(req.WorkflowPocs, req.Pocs))
	if product != "" || len(types) > 0 || len(pocs) > 0 {
		if product == "" || len(types) == 0 || len(pocs) == 0 {
			return nil, fmt.Errorf("product_name, workflow_types and workflow_pocs are required together")
		}
		for _, trigger := range types {
			if !allowedWorkflowTrigger(trigger) {
				return nil, fmt.Errorf("unsupported workflow trigger stage %q", trigger)
			}
		}
		for _, poc := range pocs {
			if err := validateDraftFileName(poc, false); err != nil {
				return nil, fmt.Errorf("invalid poc reference %q: %w", poc, err)
			}
		}
		riskLevel, err := mcpWorkflowRiskLevel(req.RiskLevel, data[product].RiskLevel)
		if err != nil {
			return nil, err
		}
		content, err = upsertYAMLMappingKey(content, product, WorkflowEntry{Type: types, Pocs: pocs, RiskLevel: riskLevel})
		if err != nil {
			return nil, err
		}
	}
	if err := validateMCPWorkflowDict(content); err != nil {
		return nil, err
	}
	return saveMCPYAMLDraft(arsenal, content, "workflow", actorID)
}

func saveMCPDirDraft(tenantID string, req mcpRuleSaveRequest, actorID string) (gin.H, error) {
	fileName := strings.TrimSpace(req.FileName)
	if fileName == "" {
		fileName = "dir.yaml"
	}
	if err := validateDraftFileName(fileName, true); err != nil {
		return nil, err
	}
	arsenal, content, err := loadMCPDictArsenal(tenantID, "dir", fileName)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Content) != "" {
		data := map[string][]string{}
		if err := yaml.Unmarshal([]byte(req.Content), &data); err != nil {
			return nil, fmt.Errorf("content is not valid dir YAML: %w", err)
		}
		content = req.Content
	}
	product := strings.TrimSpace(req.ProductName)
	paths := cleanStringSlice(req.Paths)
	if product != "" || len(paths) > 0 {
		if product == "" || len(paths) == 0 {
			return nil, fmt.Errorf("product_name and paths are required together")
		}
		for _, path := range paths {
			if err := validateDirPath(path); err != nil {
				return nil, err
			}
		}
		content, err = upsertYAMLMappingKey(content, product, paths)
		if err != nil {
			return nil, err
		}
	}
	if err := validateMCPStringListDict(content, "dir draft is empty"); err != nil {
		return nil, err
	}
	return saveMCPYAMLDraft(arsenal, content, "dir", actorID)
}

func loadMCPDictArsenal(tenantID, typ, fileName string) (*db.Arsenal, string, error) {
	arsenal, err := db.FindTenantArsenalByTypeAndFile(tenantID, typ, fileName)
	if err != nil {
		return &db.Arsenal{ID: db.BuildTenantArsenalID(tenantID, typ, fileName), TenantID: tenantID, Type: typ, FileName: fileName}, "", nil
	}
	return arsenal, arsenal.Content, nil
}

func validateMCPStringListDict(content, emptyErr string) error {
	data := map[string][]string{}
	if err := yaml.Unmarshal([]byte(content), &data); err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("%s", emptyErr)
	}
	return nil
}

func validateMCPWorkflowDict(content string) error {
	data := map[string]WorkflowEntry{}
	if err := yaml.Unmarshal([]byte(content), &data); err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("workflow draft is empty")
	}
	return nil
}

func mcpWorkflowRiskLevel(requested, existing string) (string, error) {
	requested = strings.TrimSpace(requested)
	if requested == "" {
		if strings.TrimSpace(existing) == "" {
			return db.PocRiskLevelUnknown, nil
		}
		return db.NormalizePocRiskLevel(existing)
	}
	return db.NormalizePocRiskLevel(requested)
}

func saveMCPPOCDraft(tenantID string, req mcpRuleSaveRequest, actorID string) (gin.H, error) {
	result, err := executeCreatePOCDraftByActor(tenantID, actorID, map[string]interface{}{"file_name": req.FileName, "content": req.Content})
	if err != nil {
		return nil, err
	}
	fileName := strings.TrimSpace(req.FileName)
	resp := gin.H{
		"rule_type":   "poc",
		"artifact_id": db.BuildTenantArsenalID(tenantID, "poc", fileName),
	}
	for k, v := range result.Object {
		resp[k] = v
	}
	return resp, nil
}

func saveMCPYAMLDraft(arsenal *db.Arsenal, content, ruleType, actorID string) (gin.H, error) {
	out := []byte(content)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	saved, approvedChanged, err := saveTenantArsenalDraft(arsenal.TenantID, arsenal.Type, arsenal.FileName, string(out), actorID)
	if err != nil {
		return nil, err
	}
	*arsenal = saved
	resp := gin.H{
		"status":         "saved",
		"rule_type":      ruleType,
		"artifact_id":    arsenal.ID,
		"type":           arsenal.Type,
		"file_name":      arsenal.FileName,
		"state":          arsenal.State,
		"hash":           arsenal.Hash,
		"version":        arsenal.Version,
		"content_length": len(arsenal.Content),
	}
	if approvedChanged {
		resp["rule_version"] = BumpRuleVersion()
	}
	return resp, nil
}

func mcpRulePublish(c *gin.Context, tenantID string, req mcpRuleApplyRequest) {
	if strings.TrimSpace(req.Hash) == "" || req.Version <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "hash and version are required for publish"})
		return
	}
	switch normalizeMCPRuleType(req.RuleType) {
	case "finger", "poc", "workflow", "dir", "active_fingerprint":
		typ := normalizeMCPRuleType(req.RuleType)
		fileName := strings.TrimSpace(req.FileName)
		if fileName == "" {
			fileName = defaultMCPRuleFileName(typ)
		}
		mcpPublishArsenal(c, tenantID, typ, fileName, req.ArtifactID, req.Hash, req.Version)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "rule_type must be fingerprint, behavior_probe, poc, workflow or dir"})
	}
}

func mcpPublishArsenal(c *gin.Context, tenantID, typ, fileName, expectedArtifactID, expectedHash string, expectedVersion int) {
	if err := validateDraftFileName(fileName, true); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	arsenal, err := db.FindTenantArsenalByTypeAndFile(tenantID, typ, fileName)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Arsenal not found"})
		return
	}
	if !mcpArtifactGuardMatches(c, *arsenal, expectedArtifactID) {
		return
	}
	if !mcpDraftGuardMatches(c, *arsenal, expectedHash, expectedVersion) {
		return
	}
	ruleVersion, err := approveTenantArsenal(arsenal, c.GetString("user_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "approved", "rule_type": publicMCPRuleType(typ), "file_name": fileName, "hash": expectedHash, "version": expectedVersion, "rule_version": ruleVersion, "mcp_guidance": mcpPublishGuidance(publicMCPRuleType(typ))})
}

func mcpRuleDeprecate(c *gin.Context, tenantID string, req mcpRuleApplyRequest) {
	typ := normalizeMCPRuleType(req.RuleType)
	if typ != "finger" && typ != "poc" && typ != "workflow" && typ != "dir" && typ != "active_fingerprint" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported rule_type"})
		return
	}
	fileName := strings.TrimSpace(req.FileName)
	if fileName == "" {
		fileName = defaultMCPRuleFileName(typ)
	}
	arsenal, err := db.FindTenantArsenalByTypeAndFile(tenantID, typ, fileName)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Arsenal not found"})
		return
	}
	if !mcpDraftGuardMatches(c, *arsenal, req.Hash, req.Version) {
		return
	}
	if !mcpArtifactGuardMatches(c, *arsenal, req.ArtifactID) {
		return
	}
	ruleVersion, err := deprecateTenantArsenal(arsenal, c.GetString("user_id"), true)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "deprecated", "rule_type": publicMCPRuleType(typ), "file_name": arsenal.FileName, "hash": arsenal.Hash, "version": arsenal.Version, "rule_version": ruleVersion})
}

func mcpRuleRollback(c *gin.Context, tenantID string, req mcpRuleApplyRequest) {
	typ := normalizeMCPRuleType(req.RuleType)
	arsenal, err := db.FindTenantArsenalByTypeAndFile(tenantID, typ, strings.TrimSpace(req.FileName))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Arsenal not found"})
		return
	}
	if !mcpDraftGuardMatches(c, *arsenal, req.Hash, req.Version) {
		return
	}
	if !mcpArtifactGuardMatches(c, *arsenal, req.ArtifactID) {
		return
	}
	if arsenal.PreviousHash == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No previous version available for rollback"})
		return
	}
	arsenal.Content, arsenal.PreviousContent = arsenal.PreviousContent, arsenal.Content
	arsenal.Hash, arsenal.PreviousHash = arsenal.PreviousHash, arsenal.Hash
	arsenal.Version++
	arsenal.State = "Draft"
	if typ == "poc" || typ == "active_fingerprint" {
		if err := db.ValidateRuleCatalogCandidate(*arsenal); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	if err := db.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Save(arsenal).Error; err != nil {
			return err
		}
		return createArsenalEvent(tx, *arsenal, "rolled_back", c.GetString("user_id"), arsenal.Content, nil)
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := db.SyncRuleCatalogFromArsenal(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "rolled_back", "rule_type": publicMCPRuleType(typ), "file_name": arsenal.FileName, "hash": arsenal.Hash, "version": arsenal.Version, "rule_version": BumpRuleVersion()})
}

func mcpDraftGuardMatches(c *gin.Context, arsenal db.Arsenal, expectedHash string, expectedVersion int) bool {
	if arsenal.Hash != expectedHash || arsenal.Version != expectedVersion {
		c.JSON(http.StatusConflict, gin.H{
			"error":           "draft hash or version mismatch",
			"current_hash":    arsenal.Hash,
			"current_version": arsenal.Version,
			"state":           arsenal.State,
		})
		return false
	}
	return true
}

func mcpArtifactGuardMatches(c *gin.Context, arsenal db.Arsenal, expectedArtifactID string) bool {
	if expectedArtifactID != "" && expectedArtifactID != arsenal.ID {
		c.JSON(http.StatusConflict, gin.H{"error": "artifact_id mismatch"})
		return false
	}
	return true
}

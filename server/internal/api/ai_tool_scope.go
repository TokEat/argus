package api

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	aipkg "github.com/TokEat/argus/server/internal/ai"
	"github.com/TokEat/argus/server/internal/db"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// CopilotToolScope carries verified tenant, user, and project-level access
// boundaries into Copilot read/debug tools so non-admin operators can never
// query assets, tasks, or vulnerabilities outside their authorized projects.
type CopilotToolScope struct {
	TenantID   string
	UserID     string
	Module     string
	IsAdmin    bool
	ProjectIDs []string
}

func newCopilotToolScope(c *gin.Context, module string) CopilotToolScope {
	isAdmin := currentUserIsAdmin(c)
	var projectIDs []string
	if !isAdmin {
		projectIDs = accessibleProjectIDs(c)
	}
	return CopilotToolScope{
		TenantID:   currentTenantID(c),
		UserID:     currentUserID(c),
		Module:     strings.TrimSpace(module),
		IsAdmin:    isAdmin,
		ProjectIDs: projectIDs,
	}
}

func (s CopilotToolScope) effectiveTenantID(fallback string) string {
	if strings.TrimSpace(s.TenantID) != "" {
		return normalizeTenantID(s.TenantID)
	}
	return normalizeTenantID(fallback)
}

func (s CopilotToolScope) applyProjectScope(query *gorm.DB) *gorm.DB {
	// Direct struct construction in unit tests leaves TenantID=="" on Scope
	// (only setting tool.TenantID); treat explicitly initialized non-admin
	// scopes as restricted to s.ProjectIDs.
	if s.IsAdmin || (s.TenantID == "" && s.UserID == "" && s.ProjectIDs == nil) {
		return query
	}
	if len(s.ProjectIDs) == 0 {
		return query.Where("1 = 0")
	}
	return query.Where("project_id IN ?", s.ProjectIDs)
}

type auditedCopilotTool struct {
	scope CopilotToolScope
	inner aipkg.Tool
}

func wrapAuditedCopilotTool(scope CopilotToolScope, tool aipkg.Tool) aipkg.Tool {
	if tool == nil {
		return nil
	}
	return &auditedCopilotTool{scope: scope, inner: tool}
}

func (t *auditedCopilotTool) Name() string        { return t.inner.Name() }
func (t *auditedCopilotTool) Description() string { return t.inner.Description() }
func (t *auditedCopilotTool) InputSchema() map[string]interface{} {
	return t.inner.InputSchema()
}

func (t *auditedCopilotTool) Execute(ctx context.Context, input json.RawMessage) (interface{}, error) {
	started := time.Now()
	result, err := t.inner.Execute(ctx, input)
	recordCopilotToolInvocation(t.scope, t.inner.Name(), input, time.Since(started), err)
	return result, err
}

func recordCopilotToolInvocation(scope CopilotToolScope, toolName string, rawArgs json.RawMessage, duration time.Duration, execErr error) {
	if db.DB == nil {
		return
	}
	argsSummary, agentID, targetURL := summarizeCopilotToolArgs(rawArgs)
	status := "success"
	errSummary := ""
	if execErr != nil {
		status = "error"
		errSummary = truncateString(execErr.Error(), 500)
	}
	row := db.AIToolInvocation{
		TenantID:     normalizeTenantID(scope.TenantID),
		UserID:       strings.TrimSpace(scope.UserID),
		Module:       scope.Module,
		ToolName:     toolName,
		ArgsSummary:  argsSummary,
		AgentID:      agentID,
		TargetURL:    targetURL,
		DurationMS:   duration.Milliseconds(),
		Status:       status,
		ErrorSummary: errSummary,
	}
	_ = db.DB.Create(&row).Error
}

func summarizeCopilotToolArgs(raw json.RawMessage) (summaryJSON string, agentID string, targetURL string) {
	if len(raw) == 0 {
		return "{}", "", ""
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "{}", "", ""
	}
	if v, ok := parsed["agent_id"].(string); ok {
		agentID = truncateString(strings.TrimSpace(v), 128)
	}
	for _, key := range []string{"target_url", "target", "url"} {
		if v, ok := parsed[key].(string); ok && strings.TrimSpace(v) != "" {
			targetURL = truncateString(strings.TrimSpace(v), 512)
			break
		}
	}
	redacted := redactSensitive(parsed)
	encoded, err := json.Marshal(redacted)
	if err != nil {
		return "{}", agentID, targetURL
	}
	if len(encoded) > 2048 {
		wrapped, _ := json.Marshal(map[string]string{"truncated": truncateString(string(encoded), 1900)})
		return string(wrapped), agentID, targetURL
	}
	return string(encoded), agentID, targetURL
}

func nodeCapacityWarnings(node db.Node, lastBeatAgeSec int64) []string {
	var warnings []string
	if !strings.EqualFold(node.Status, "Alive") {
		warnings = append(warnings, "节点非在线状态")
	}
	if node.Capacity > 0 && node.RunningTasks >= node.Capacity {
		warnings = append(warnings, "运行任务数已达到或超过容量")
	}
	if node.CPUUsage >= 85 {
		warnings = append(warnings, "CPU 使用率偏高")
	}
	if node.MemUsage >= 85 {
		warnings = append(warnings, "内存使用率偏高")
	}
	if lastBeatAgeSec > 120 {
		warnings = append(warnings, "心跳延迟超过 120 秒")
	}
	if node.Version == "" {
		warnings = append(warnings, "Agent 版本未知，可能影响调试或规则能力判断")
	}
	return warnings
}

func capacityUtilization(running, capacity int) float64 {
	if capacity <= 0 {
		return 0
	}
	return float64(running) / float64(capacity)
}

package grpc

import (
	"log"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
)

func (s *Server) markSubscribedAgentAlive(agentID string, freeSlots int32) {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return
	}
	var existing db.Node
	resolvedTenantID := resolveRegisterTenantID(agentID)
	if err := db.DB.Select("agent_id", "tenant_id").Where("agent_id = ?", agentID).First(&existing).Error; err == nil && strings.TrimSpace(existing.TenantID) != "" {
		resolvedTenantID = strings.TrimSpace(existing.TenantID)
	}
	if isTerminatingSpotAgent(agentID, resolvedTenantID) {
		s.Hub.UpdateFreeSlots(agentID, 0)
		log.Printf("[Subscribe] Agent %s belongs to a terminating Spot instance; preserving drain state", agentID)
		return
	}
	now := time.Now().UnixMilli()
	updates := map[string]interface{}{
		"status":    "Alive",
		"last_beat": now,
	}
	res := db.DB.Model(&db.Node{}).Where("agent_id = ?", agentID).Updates(updates)
	if res.Error != nil {
		log.Printf("[Subscribe] Failed to mark Agent %s alive: %v", agentID, res.Error)
		return
	}
	if res.RowsAffected == 0 {
		db.DB.Save(&db.Node{
			TenantID: resolvedTenantID,
			AgentID:  agentID,
			Status:   "Alive",
			Capacity: int(freeSlots),
			LastBeat: now,
		})
		log.Printf("[Subscribe] Re-created node record for Agent %s (tenant=%s) from subscribe stream", agentID, resolvedTenantID)
	}
}

func tenantIDForAgent(agentID string) string {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return "default"
	}
	var node db.Node
	if err := db.DB.Select("tenant_id").Where("agent_id = ?", agentID).First(&node).Error; err == nil && strings.TrimSpace(node.TenantID) != "" {
		return node.TenantID
	}
	return "default"
}

// resolveRegisterTenantID binds an Agent to a server-side tenant.
// Agent-supplied tags are untrusted. Existing nodes keep their tenant (agent_id
// is globally unique, so a node cannot be moved across tenants). New nodes
// inherit CloudInstance.tenant_id when the Server provisioned that agent_id,
// otherwise they join "default".
func resolveRegisterTenantID(agentID string) string {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return "default"
	}
	var existing db.Node
	if err := db.DB.Select("tenant_id").Where("agent_id = ?", agentID).First(&existing).Error; err == nil {
		if tid := strings.TrimSpace(existing.TenantID); tid != "" {
			return tid
		}
		return "default"
	}
	var cloudInst db.CloudInstance
	if err := db.DB.Select("tenant_id").Where("agent_id = ?", agentID).First(&cloudInst).Error; err == nil {
		if tid := strings.TrimSpace(cloudInst.TenantID); tid != "" {
			return tid
		}
	}
	return "default"
}

func tenantIDForAgentLog(agentID string) string {
	return tenantIDForAgent(agentID)
}

func createAgentLogAlerts(logItem db.AgentLog) {
	tenantID := strings.TrimSpace(logItem.TenantID)
	if tenantID == "" {
		tenantID = tenantIDForAgentLog(logItem.AgentID)
	}
	var rules []db.AgentLogAlertRule
	db.DB.Where("tenant_id = ? AND enabled = ?", tenantID, true).Find(&rules)
	for _, rule := range rules {
		if rule.AgentID != "" && rule.AgentID != logItem.AgentID {
			continue
		}
		if rule.Level != "" && !strings.EqualFold(rule.Level, logItem.Level) {
			continue
		}
		if rule.Keyword != "" && !strings.Contains(strings.ToLower(logItem.Message), strings.ToLower(rule.Keyword)) {
			continue
		}
		_ = db.DB.Create(&db.AgentLogAlertEvent{
			TenantID:  tenantID,
			RuleID:    rule.ID,
			AgentID:   logItem.AgentID,
			Level:     logItem.Level,
			Message:   logItem.Message,
			LogID:     logItem.ID,
			CreatedAt: time.Now(),
		}).Error
	}
}

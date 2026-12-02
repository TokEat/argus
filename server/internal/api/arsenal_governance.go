package api

import (
	"crypto/md5"
	"fmt"
	"strings"

	"github.com/TokEat/argus/server/internal/db"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

// saveTenantArsenalDraft is the single canonical draft-save path across REST
// Arsenal, Copilot actions, and MCP rule tools. It preserves rollback history,
// enforces rule-catalog validation, records an immutable ArsenalEvent, and
// refreshes the materialized rule catalog.
func saveTenantArsenalDraft(tenantID, typ, fileName, content, actorID string) (db.Arsenal, bool, error) {
	typ = db.CanonicalArsenalType(typ)
	hash := fmt.Sprintf("%x", md5.Sum([]byte(content)))

	var existing db.Arsenal
	previousHash := ""
	previousContent := ""
	version := 1
	approvedChanged := false
	if err := db.DB.Where("tenant_id = ? AND type IN ? AND file_name = ?", tenantID, db.ArsenalTypeAliases(typ), fileName).First(&existing).Error; err == nil {
		previousHash = existing.Hash
		previousContent = existing.Content
		if existing.Version > 0 {
			version = existing.Version + 1
		}
		approvedChanged = strings.EqualFold(existing.State, "Approved")
	}

	arsenal := db.Arsenal{
		ID:              db.BuildTenantArsenalID(tenantID, typ, fileName),
		TenantID:        tenantID,
		Type:            typ,
		FileName:        fileName,
		Content:         content,
		Hash:            hash,
		PreviousHash:    previousHash,
		PreviousContent: previousContent,
		Version:         version,
		State:           "Draft",
	}
	if existing.ID != "" {
		arsenal.ID = existing.ID
	}
	if err := db.ValidateRuleCatalogCandidate(arsenal); err != nil {
		return db.Arsenal{}, false, fmt.Errorf("rule governance validation failed: %w", err)
	}
	if err := db.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Save(&arsenal).Error; err != nil {
			return err
		}
		return createArsenalEvent(tx, arsenal, "saved", actorID, arsenal.Content, nil)
	}); err != nil {
		return db.Arsenal{}, false, err
	}
	if err := db.SyncRuleCatalogFromArsenal(); err != nil {
		return db.Arsenal{}, false, err
	}
	return arsenal, approvedChanged, nil
}

// saveTenantDictionaryYAML marshals an in-place dictionary mutation (workflow,
// finger, dir), preserves PreviousHash/PreviousContent for rollback, validates
// the candidate, persists an ArsenalEvent, and bumps rule_version.
func saveTenantDictionaryYAML(data interface{}, arsenal *db.Arsenal, actorID string) error {
	out, err := yaml.Marshal(data)
	if err != nil {
		return err
	}
	contentStr := string(out)
	hash := fmt.Sprintf("%x", md5.Sum(out))

	candidate := *arsenal
	candidate.PreviousHash = arsenal.Hash
	candidate.PreviousContent = arsenal.Content
	candidate.Content = contentStr
	candidate.Hash = hash
	candidate.Version++
	if err := db.ValidateRuleCatalogCandidate(candidate); err != nil {
		return err
	}

	*arsenal = candidate
	if err := db.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Save(arsenal).Error; err != nil {
			return err
		}
		return createArsenalEvent(tx, *arsenal, "saved", actorID, arsenal.Content, nil)
	}); err != nil {
		return err
	}
	_, err = syncRuleCatalogAndBumpVersion()
	return err
}

// approveTenantArsenal transitions a tenant Arsenal artifact to Approved with
// catalog validation, immutable audit event, and rule_version bump.
func approveTenantArsenal(arsenal *db.Arsenal, actorID string) (string, error) {
	typ := db.CanonicalArsenalType(arsenal.Type)
	if typ == "poc" {
		candidate := *arsenal
		candidate.State = "Approved"
		if err := db.ValidateRuleCatalogCandidate(candidate); err != nil {
			return "", fmt.Errorf("rule governance validation failed: %w", err)
		}
	}
	arsenal.State = "Approved"
	persistApproval := func(tx *gorm.DB) error {
		if err := tx.Model(&db.Arsenal{}).
			Where("tenant_id = ? AND type IN ? AND file_name = ?", arsenal.TenantID, db.ArsenalTypeAliases(typ), arsenal.FileName).
			Update("state", "Approved").Error; err != nil {
			return err
		}
		return createArsenalEvent(tx, *arsenal, "published", actorID, "", nil)
	}
	var approvalErr error
	if typ == "active_fingerprint" {
		approvalErr = db.ApplyRuleCatalogCandidate(*arsenal, persistApproval)
	} else {
		approvalErr = db.DB.Transaction(persistApproval)
	}
	if approvalErr != nil {
		return "", approvalErr
	}
	if typ != "active_fingerprint" {
		if err := db.SyncRuleCatalogFromArsenal(); err != nil {
			return "", err
		}
	}
	if typ == "exp" {
		return "", nil
	}
	return BumpRuleVersion(), nil
}

// deprecateTenantArsenal transitions a tenant Arsenal artifact to Deprecated
// with immutable audit event and catalog refresh.
func deprecateTenantArsenal(arsenal *db.Arsenal, actorID string, alwaysBump bool) (string, error) {
	typ := db.CanonicalArsenalType(arsenal.Type)
	wasApproved := strings.EqualFold(arsenal.State, "Approved")
	arsenal.State = "Deprecated"
	if err := db.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&db.Arsenal{}).
			Where("tenant_id = ? AND type IN ? AND file_name = ?", arsenal.TenantID, db.ArsenalTypeAliases(typ), arsenal.FileName).
			Update("state", "Deprecated").Error; err != nil {
			return err
		}
		return createArsenalEvent(tx, *arsenal, "deprecated", actorID, "", nil)
	}); err != nil {
		return "", err
	}
	if err := db.SyncRuleCatalogFromArsenal(); err != nil {
		return "", err
	}
	if (alwaysBump || wasApproved) && typ != "exp" {
		return BumpRuleVersion(), nil
	}
	return "", nil
}

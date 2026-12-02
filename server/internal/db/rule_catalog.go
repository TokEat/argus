package db

import (
	"errors"
	"fmt"
	"log"

	"strings"
	"sync"
	"time"

	"github.com/TokEat/argus/shared/proto/go/activefingerprint"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	RuleCatalogBootstrapKey    = "rule_catalog_v1"
	RuleCatalogSchemaVersion   = 8
	RuleCatalogStatusReady     = "ready"
	RuleCatalogStatusPartial   = "partial"
	RuleCatalogStatusEmpty     = "empty"
	maxRuleCatalogErrorMessage = 4000
	maxPocDescriptionRunes     = 500
)

const (
	PocExecutionClassDetection    = "detection"
	PocExecutionClassVerification = "verification"
	PocRiskLevelUnknown           = "unknown"
	PocRiskLevelInfo              = "info"
	PocRiskLevelLow               = "low"
	PocRiskLevelMedium            = "medium"
	PocRiskLevelHigh              = "high"
)

var (
	ruleCatalogSyncMu            sync.Mutex
	ruleCatalogSyncAfterLoadHook func()
)

// RuleCatalogBootstrap tracks whether the structured rule catalog has been
// materialized from the raw arsenals table for the current schema version.
type RuleCatalogBootstrap struct {
	Key               string `gorm:"primaryKey"`
	SchemaVersion     int
	Source            string
	Status            string `gorm:"index"`
	AggregateHash     string `gorm:"index"`
	ArsenalCount      int
	FingerprintCount  int
	WorkflowCount     int
	DirProbeCount     int
	ActiveFingerCount int
	PocCount          int
	LastError         string `gorm:"type:text"`
	LastSeededAt      *time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// FingerprintRule stores one fingerprint expression per row for search,
// analytics, initialization checks, and future management workflows.
type FingerprintRule struct {
	ID          uint   `gorm:"primaryKey;autoIncrement"`
	TenantID    string `gorm:"default:'default';index;uniqueIndex:idx_fp_rule_unique"`
	ArtifactID  string `gorm:"index"`
	SourceFile  string `gorm:"index"`
	ProductName string `gorm:"index;not null;uniqueIndex:idx_fp_rule_unique"`
	RuleExpr    string `gorm:"type:text;not null;uniqueIndex:idx_fp_rule_unique"`
	Category    string `gorm:"default:'web';index"`
	ContentHash string `gorm:"index"`
	Version     int    `gorm:"default:1"`
	State       string `gorm:"index"`
	Enabled     bool   `gorm:"default:true;index"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// PocRule stores normalized metadata for one POC template while keeping the
// raw template text in arsenals for distribution to agents.
type PocRule struct {
	ID                  uint   `gorm:"primaryKey;autoIncrement"`
	TenantID            string `gorm:"default:'default';index;uniqueIndex:idx_poc_rule_unique"`
	ArtifactID          string `gorm:"index"`
	SourceFile          string `gorm:"index;uniqueIndex:idx_poc_rule_unique"`
	Name                string `gorm:"index;not null"`
	TargetProduct       string `gorm:"index"`
	CVE                 string `gorm:"index"`
	CompatibilityStatus string `gorm:"index;default:'unknown'"`
	SourceVersion       string
	ContentHash         string `gorm:"index"`
	Severity            string `gorm:"index;default:'info'"`
	ExecutionClass      string `gorm:"index;default:'detection'"`
	RiskLevel           string `gorm:"index;default:'unknown'"`
	Tags                string `gorm:"type:text"`
	Author              string
	Description         string `gorm:"type:text"`
	Version             int    `gorm:"default:1"`
	State               string `gorm:"index"`
	Enabled             bool   `gorm:"default:true;index"`
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// ActiveFingerprintRule is the derived, queryable index for one independently
// versioned Nuclei behavior probe. Raw YAML remains authoritative in arsenals.
type ActiveFingerprintRule struct {
	ID                   uint   `gorm:"primaryKey;autoIncrement"`
	TenantID             string `gorm:"default:'default';index;uniqueIndex:idx_active_finger_rule_unique"`
	ArtifactID           string `gorm:"index"`
	SourceFile           string `gorm:"index;not null;uniqueIndex:idx_active_finger_rule_unique"`
	Name                 string `gorm:"index;not null"`
	ProductName          string `gorm:"index;not null"`
	ContentHash          string `gorm:"index;not null"`
	Version              int    `gorm:"default:1"`
	State                string `gorm:"index"`
	Enabled              bool   `gorm:"default:true;index"`
	DeclaredAutoProfile  string `gorm:"index"`
	ComputedAutoProfile  string `gorm:"index;not null"`
	AutoEligible         bool   `gorm:"index"`
	MaxRequests          int
	ClassificationReason string `gorm:"type:text"`
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

func NormalizePocExecutionClass(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", PocExecutionClassDetection:
		return PocExecutionClassDetection, nil
	case PocExecutionClassVerification:
		return PocExecutionClassVerification, nil
	case "exploit", "exp":
		return "", fmt.Errorf("POC execution_class %q is not allowed; use a separate EXP package", raw)
	default:
		return "", fmt.Errorf("POC execution_class must be detection or verification")
	}
}

// PocRiskLevelFromNucleiSeverity maps Nuclei info.severity onto the stored
// execution-risk field. critical is stored as high; missing or invalid
// severity stays unknown so it still requires second confirmation.
func PocRiskLevelFromNucleiSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case PocRiskLevelInfo:
		return PocRiskLevelInfo
	case PocRiskLevelLow:
		return PocRiskLevelLow
	case PocRiskLevelMedium:
		return PocRiskLevelMedium
	case PocRiskLevelHigh, "critical":
		return PocRiskLevelHigh
	default:
		return PocRiskLevelUnknown
	}
}

func NormalizePocRiskLevel(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", PocRiskLevelUnknown:
		return PocRiskLevelUnknown, nil
	case PocRiskLevelInfo:
		return PocRiskLevelInfo, nil
	case PocRiskLevelLow:
		return PocRiskLevelLow, nil
	case PocRiskLevelMedium:
		return PocRiskLevelMedium, nil
	case "critical":
		return PocRiskLevelHigh, nil
	case PocRiskLevelHigh:
		return PocRiskLevelHigh, nil
	default:
		return "", fmt.Errorf("POC risk_level must be unknown, info, low, medium, or high")
	}
}

func PocRequiresSecondConfirmation(riskLevel string) bool {
	normalized, err := NormalizePocRiskLevel(riskLevel)
	if err != nil {
		return true
	}
	switch normalized {
	case PocRiskLevelInfo, PocRiskLevelLow, PocRiskLevelMedium:
		return false
	default:
		return true
	}
}

// WorkflowRule stores one product -> poc -> match_type mapping per row.
type WorkflowRule struct {
	ID          uint   `gorm:"primaryKey;autoIncrement"`
	TenantID    string `gorm:"default:'default';index;uniqueIndex:idx_workflow_rule_unique"`
	ArtifactID  string `gorm:"index"`
	SourceFile  string `gorm:"index"`
	ProductName string `gorm:"index;not null;uniqueIndex:idx_workflow_rule_unique"`
	PocName     string `gorm:"index;not null;uniqueIndex:idx_workflow_rule_unique"`
	MatchType   string `gorm:"index;not null;uniqueIndex:idx_workflow_rule_unique"`
	ContentHash string `gorm:"index"`
	Version     int    `gorm:"default:1"`
	State       string `gorm:"index"`
	Enabled     bool   `gorm:"default:true;index"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// WorkflowProductSummary stores one product-level relationship summary for the
// arsenal governance UI. It is derived from workflow_rules, fingerprint_rules,
// and poc_rules and can be rebuilt from arsenals at any time.
type WorkflowProductSummary struct {
	TenantID             string `gorm:"primaryKey;default:'default';index"`
	ProductName          string `gorm:"primaryKey;index"`
	IsGeneralPoc         bool   `gorm:"default:false;index"`
	MatchTypes           string `gorm:"type:jsonb"`
	PocNames             string `gorm:"type:jsonb"`
	PocCount             int
	MissingPocNames      string `gorm:"type:jsonb"`
	MissingPocCount      int    `gorm:"index"`
	FingerprintBound     bool   `gorm:"default:false;index"`
	FingerprintRuleCount int
	State                string `gorm:"index"`
	Enabled              bool   `gorm:"default:false;index"`
	ContentHash          string `gorm:"index"`
	Version              int    `gorm:"default:1"`
	UpdatedAt            time.Time
}

// DirRule stores one active directory probe path per product.
type DirRule struct {
	ID          uint   `gorm:"primaryKey;autoIncrement"`
	TenantID    string `gorm:"default:'default';index;uniqueIndex:idx_dir_rule_unique"`
	ArtifactID  string `gorm:"index"`
	SourceFile  string `gorm:"index"`
	Path        string `gorm:"index;not null;uniqueIndex:idx_dir_rule_unique"`
	ProductName string `gorm:"index;not null;uniqueIndex:idx_dir_rule_unique"`
	ContentHash string `gorm:"index"`
	Version     int    `gorm:"default:1"`
	State       string `gorm:"index"`
	Enabled     bool   `gorm:"default:true;index"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func CanonicalArsenalType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "finger", "fingerprint":
		return "finger"
	case "workflow":
		return "workflow"
	case "dir", "dirprobe":
		return "dir"
	case "poc":
		return "poc"
	case "active_fingerprint", "active-fingerprint", "behavior_probe", "behavior-probe":
		return "active_fingerprint"
	case "poc_asset", "pocasset":
		return "poc_asset"
	case "config_asset", "configasset", "dict_asset", "dictasset":
		return "config_asset"
	case "apiconfig":
		return "apiconfig"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func ArsenalTypeAliases(raw string) []string {
	switch CanonicalArsenalType(raw) {
	case "finger":
		return []string{"finger", "fingerprint"}
	case "dir":
		return []string{"dir", "dirprobe"}
	case "workflow":
		return []string{"workflow"}
	case "poc":
		return []string{"poc"}
	case "active_fingerprint":
		return []string{"active_fingerprint", "active-fingerprint", "behavior_probe", "behavior-probe"}
	case "poc_asset":
		return []string{"poc_asset", "pocasset"}
	case "config_asset":
		return []string{"config_asset", "configasset", "dict_asset", "dictasset"}
	case "apiconfig":
		return []string{"apiconfig"}
	default:
		normalized := strings.ToLower(strings.TrimSpace(raw))
		if normalized == "" {
			return nil
		}
		return []string{normalized}
	}
}

func BuildTenantArsenalID(tenantID, typ, fileName string) string {
	tenantID = strings.TrimSpace(tenantID)
	baseID := CanonicalArsenalType(typ) + "_" + fileName
	if tenantID == "" || tenantID == "default" {
		return baseID
	}
	return tenantID + "_" + baseID
}

func BuildArsenalID(typ, fileName string) string {
	return BuildTenantArsenalID("default", typ, fileName)
}

func FindTenantArsenalByTypeAndFile(tenantID, typ, fileName string) (*Arsenal, error) {
	var arsenal Arsenal
	err := DB.Where("tenant_id = ? AND type IN ? AND file_name = ?", strings.TrimSpace(tenantID), ArsenalTypeAliases(typ), fileName).
		Order("updated_at DESC").
		First(&arsenal).Error
	if err != nil {
		return nil, err
	}
	return &arsenal, nil
}

func FindArsenalByTypeAndFile(typ, fileName string) (*Arsenal, error) {
	return FindTenantArsenalByTypeAndFile("default", typ, fileName)
}

func SyncRuleCatalogFromArsenal() error {
	ruleCatalogSyncMu.Lock()
	defer ruleCatalogSyncMu.Unlock()
	return syncRuleCatalogFromArsenalLocked()
}

func syncRuleCatalogFromArsenalLocked() error {
	var arsenals []Arsenal
	if err := DB.Order("tenant_id, type, file_name").Find(&arsenals).Error; err != nil {
		return err
	}
	if ruleCatalogSyncAfterLoadHook != nil {
		ruleCatalogSyncAfterLoadHook()
	}

	aggregateHash := buildArsenalAggregateHash(arsenals)

	var bootstrap RuleCatalogBootstrap
	if err := DB.Where("key = ?", RuleCatalogBootstrapKey).First(&bootstrap).Error; err == nil {
		if bootstrap.SchemaVersion == RuleCatalogSchemaVersion &&
			bootstrap.AggregateHash == aggregateHash &&
			(bootstrap.Status == RuleCatalogStatusReady || bootstrap.Status == RuleCatalogStatusEmpty) {
			return nil
		}
		if bootstrap.Status == RuleCatalogStatusPartial && bootstrap.AggregateHash == aggregateHash {
			log.Printf("[RuleCatalog] previous materialization was partial (errors: %s), retrying...", bootstrap.LastError)
		}
	}

	materialized := materializeRuleCatalog(arsenals)
	now := time.Now()
	status := RuleCatalogStatusReady
	if len(arsenals) == 0 {
		status = RuleCatalogStatusEmpty
	} else if len(materialized.errors) > 0 {
		status = RuleCatalogStatusPartial
	}

	state := RuleCatalogBootstrap{
		Key:               RuleCatalogBootstrapKey,
		SchemaVersion:     RuleCatalogSchemaVersion,
		Source:            "arsenals",
		Status:            status,
		AggregateHash:     aggregateHash,
		ArsenalCount:      len(arsenals),
		FingerprintCount:  len(materialized.fingerprints),
		WorkflowCount:     len(materialized.workflows),
		DirProbeCount:     len(materialized.dirs),
		ActiveFingerCount: len(materialized.activeFingers),
		PocCount:          len(materialized.pocs),
		LastError:         summarizeRuleCatalogErrors(materialized.errors),
		LastSeededAt:      &now,
	}

	err := DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&FingerprintRule{}).Error; err != nil {
			return err
		}
		if err := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&WorkflowRule{}).Error; err != nil {
			return err
		}
		if err := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&DirRule{}).Error; err != nil {
			return err
		}
		if err := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&PocRule{}).Error; err != nil {
			return err
		}
		if err := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&ActiveFingerprintRule{}).Error; err != nil {
			return err
		}

		if err := createInBatches(tx, materialized.fingerprints); err != nil {
			return err
		}
		if err := createInBatches(tx, materialized.workflows); err != nil {
			return err
		}
		if err := createInBatches(tx, materialized.dirs); err != nil {
			return err
		}
		if err := createInBatches(tx, materialized.pocs); err != nil {
			return err
		}
		if err := createInBatches(tx, materialized.activeFingers); err != nil {
			return err
		}
		if err := validateAutomaticActiveFingerprintLimit(materialized.activeFingers); err != nil {
			return err
		}
		if err := disableNonApprovedCatalogRows(tx); err != nil {
			return err
		}
		if err := refreshWorkflowProductSummaries(tx, materialized.fingerprints, materialized.workflows, materialized.pocs); err != nil {
			return err
		}

		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "key"}},
			UpdateAll: true,
		}).Create(&state).Error
	})
	if err != nil {
		return err
	}

	log.Printf(
		"[RuleCatalog] bootstrap=%s arsenals=%d pocs=%d fingerprints=%d workflows=%d dirs=%d active_fingers=%d errors=%d",
		status,
		len(arsenals),
		len(materialized.pocs),
		len(materialized.fingerprints),
		len(materialized.workflows),
		len(materialized.dirs),
		len(materialized.activeFingers),
		len(materialized.errors),
	)
	if len(materialized.errors) > 0 {
		return fmt.Errorf("rule catalog materialized with %d errors: %s", len(materialized.errors), summarizeRuleCatalogErrors(materialized.errors))
	}
	return nil
}

func activeFingerprintTenantSet(rules []ActiveFingerprintRule) map[string]struct{} {
	out := make(map[string]struct{})
	for _, rule := range rules {
		out[rule.TenantID] = struct{}{}
	}
	return out
}

func validateAutomaticActiveFingerprintLimit(rules []ActiveFingerprintRule) error {
	for tenantID := range activeFingerprintTenantSet(rules) {
		enabled := 0
		ids := make(map[string]string)
		for _, rule := range rules {
			if rule.TenantID == tenantID && rule.Enabled && rule.AutoEligible {
				enabled++
				id := strings.ToLower(strings.TrimSpace(rule.Name))
				if other, duplicate := ids[id]; duplicate {
					return fmt.Errorf("tenant %s active fingerprints %s and %s use duplicate template id %q", tenantID, other, rule.SourceFile, rule.Name)
				}
				ids[id] = rule.SourceFile
			}
		}
		if enabled > activefingerprint.MaxAutoSafePerTenant {
			return fmt.Errorf("tenant %s enables %d automatic active fingerprints; maximum is %d", tenantID, enabled, activefingerprint.MaxAutoSafePerTenant)
		}
	}
	return nil
}

// ValidateRuleCatalogCandidate verifies that replacing or adding one arsenal
// row would still allow the derived rule catalog to materialize. It does not
// write to the database.
func ValidateRuleCatalogCandidate(candidate Arsenal) error {
	ruleCatalogSyncMu.Lock()
	defer ruleCatalogSyncMu.Unlock()
	return validateRuleCatalogCandidateLocked(candidate)
}

func validateRuleCatalogCandidateLocked(candidate Arsenal) error {
	var arsenals []Arsenal
	if err := DB.Order("tenant_id, type, file_name").Find(&arsenals).Error; err != nil {
		return err
	}
	replaced := false
	for i := range arsenals {
		if arsenals[i].ID == candidate.ID && arsenals[i].TenantID == candidate.TenantID {
			arsenals[i] = candidate
			replaced = true
			break
		}
	}
	if !replaced {
		arsenals = append(arsenals, candidate)
	}
	materialized := materializeRuleCatalog(arsenals)
	if len(materialized.errors) > 0 {
		return fmt.Errorf("rule catalog materialized with %d errors: %s", len(materialized.errors), summarizeRuleCatalogErrors(materialized.errors))
	}
	return validateAutomaticActiveFingerprintLimit(materialized.activeFingers)
}

// ApplyRuleCatalogCandidate serializes a validated governance mutation with
// catalog materialization. This prevents concurrent publication of two safe
// probes from both passing the per-tenant budget against stale state.
func ApplyRuleCatalogCandidate(candidate Arsenal, mutate func(*gorm.DB) error) error {
	ruleCatalogSyncMu.Lock()
	defer ruleCatalogSyncMu.Unlock()
	if err := validateRuleCatalogCandidateLocked(candidate); err != nil {
		return err
	}
	if err := DB.Transaction(mutate); err != nil {
		return err
	}
	return syncRuleCatalogFromArsenalLocked()
}

func normalizeLegacyArsenalTypes() error {
	legacyMappings := map[string]string{
		"fingerprint": "finger",
		"dirprobe":    "dir",
	}

	return DB.Transaction(func(tx *gorm.DB) error {
		for oldType, newType := range legacyMappings {
			var rows []Arsenal
			if err := tx.Where("type = ?", oldType).Find(&rows).Error; err != nil {
				return err
			}
			for _, row := range rows {
				newID := BuildTenantArsenalID(row.TenantID, newType, row.FileName)
				if row.ID == newID && row.Type == newType {
					continue
				}

				var existing Arsenal
				err := tx.Where("id = ? AND tenant_id = ?", newID, row.TenantID).First(&existing).Error
				if err == nil {
					if row.UpdatedAt.After(existing.UpdatedAt) {
						row.ID = newID
						row.Type = newType
						if saveErr := tx.Save(&row).Error; saveErr != nil {
							return saveErr
						}
					}
					if delErr := tx.Delete(&Arsenal{}, "id = ? AND tenant_id = ?", BuildTenantArsenalID(row.TenantID, oldType, row.FileName), row.TenantID).Error; delErr != nil {
						return delErr
					}
					continue
				}
				if !errorsIsNotFound(err) {
					return err
				}

				if execErr := tx.Exec(
					"UPDATE arsenals SET id = ?, type = ? WHERE id = ? AND tenant_id = ?",
					newID,
					newType,
					BuildTenantArsenalID(row.TenantID, oldType, row.FileName),
					row.TenantID,
				).Error; execErr != nil {
					return execErr
				}
			}
		}
		return nil
	})
}

func errorsIsNotFound(err error) bool {
	return errors.Is(err, gorm.ErrRecordNotFound)
}

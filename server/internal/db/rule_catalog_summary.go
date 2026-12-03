package db

import (
	"crypto/md5"

	"fmt"
	"log"
	"path/filepath"
	"reflect"
	"sort"

	"strings"

	"time"
	"unicode/utf8"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func createInBatches[T any](tx *gorm.DB, items []T) error {
	if len(items) == 0 {
		return nil
	}
	sanitizedCount := 0
	for i := range items {
		if sanitizeStringFieldsForPostgres(&items[i]) {
			sanitizedCount++
		}
	}
	if sanitizedCount > 0 {
		log.Printf("[RuleCatalog] Sanitized PostgreSQL text fields in %d materialized rows before insert.", sanitizedCount)
	}
	return tx.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(items, 500).Error
}

func disableNonApprovedCatalogRows(tx *gorm.DB) error {
	for _, model := range []interface{}{&FingerprintRule{}, &WorkflowRule{}, &DirRule{}, &PocRule{}, &ActiveFingerprintRule{}} {
		if err := tx.Model(model).Where("state <> ?", "Approved").Update("enabled", false).Error; err != nil {
			return err
		}
	}
	return nil
}

func refreshWorkflowProductSummaries(tx *gorm.DB, fingerprints []FingerprintRule, workflows []WorkflowRule, pocs []PocRule) error {
	if !tx.Migrator().HasTable(&WorkflowProductSummary{}) {
		if tx.Dialector != nil && tx.Dialector.Name() == "sqlite" {
			return nil
		}
		return fmt.Errorf("missing table workflow_product_summaries; run deploy/db-init.sh")
	}
	tenantSet := make(map[string]struct{})
	for _, row := range workflows {
		tenantSet[row.TenantID] = struct{}{}
	}
	for _, row := range fingerprints {
		tenantSet[row.TenantID] = struct{}{}
	}
	for _, row := range pocs {
		tenantSet[row.TenantID] = struct{}{}
	}
	if len(tenantSet) == 0 {
		return tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&WorkflowProductSummary{}).Error
	}

	fingerprintCounts := make(map[string]map[string]int)
	for _, row := range fingerprints {
		if !row.Enabled {
			continue
		}
		if _, ok := fingerprintCounts[row.TenantID]; !ok {
			fingerprintCounts[row.TenantID] = make(map[string]int)
		}
		fingerprintCounts[row.TenantID][row.ProductName]++
	}

	pocNames := make(map[string]map[string]struct{})
	for _, row := range pocs {
		if !row.Enabled {
			continue
		}
		if _, ok := pocNames[row.TenantID]; !ok {
			pocNames[row.TenantID] = make(map[string]struct{})
		}
		pocNames[row.TenantID][row.SourceFile] = struct{}{}
		pocNames[row.TenantID][strings.TrimSuffix(row.SourceFile, filepath.Ext(row.SourceFile))] = struct{}{}
		if row.Name != "" {
			pocNames[row.TenantID][row.Name] = struct{}{}
		}
	}

	type summaryBuilder struct {
		tenantID    string
		productName string
		matchTypes  map[string]struct{}
		pocs        map[string]struct{}
		missingPocs map[string]struct{}
		enabled     bool
		state       string
		contentHash string
		version     int
		updatedAt   time.Time
	}
	builders := make(map[string]*summaryBuilder)
	for _, row := range workflows {
		key := row.TenantID + "\x00" + row.ProductName
		b := builders[key]
		if b == nil {
			b = &summaryBuilder{
				tenantID:    row.TenantID,
				productName: row.ProductName,
				matchTypes:  make(map[string]struct{}),
				pocs:        make(map[string]struct{}),
				missingPocs: make(map[string]struct{}),
				state:       row.State,
				contentHash: row.ContentHash,
				version:     row.Version,
				updatedAt:   row.UpdatedAt,
			}
			builders[key] = b
		}
		if row.Enabled {
			b.enabled = true
		}
		if row.State == "Approved" {
			b.state = row.State
		}
		if row.Version > b.version {
			b.version = row.Version
		}
		if row.UpdatedAt.After(b.updatedAt) {
			b.updatedAt = row.UpdatedAt
		}
		if row.MatchType != "" {
			b.matchTypes[row.MatchType] = struct{}{}
		}
		if row.PocName != "" {
			b.pocs[row.PocName] = struct{}{}
			if _, ok := pocNames[row.TenantID][row.PocName]; !ok {
				b.missingPocs[row.PocName] = struct{}{}
			}
		}
	}

	summaries := make([]WorkflowProductSummary, 0, len(builders))
	for _, b := range builders {
		matchTypes := sortedKeys(b.matchTypes)
		pocsForProduct := sortedKeys(b.pocs)
		missing := sortedKeys(b.missingPocs)
		fpCount := fingerprintCounts[b.tenantID][b.productName]
		if b.updatedAt.IsZero() {
			b.updatedAt = time.Now()
		}
		summaries = append(summaries, WorkflowProductSummary{
			TenantID:             b.tenantID,
			ProductName:          b.productName,
			IsGeneralPoc:         strings.HasPrefix(b.productName, "General-Poc-"),
			MatchTypes:           marshalJSONText(matchTypes),
			PocNames:             marshalJSONText(pocsForProduct),
			PocCount:             len(pocsForProduct),
			MissingPocNames:      marshalJSONText(missing),
			MissingPocCount:      len(missing),
			FingerprintBound:     fpCount > 0,
			FingerprintRuleCount: fpCount,
			State:                b.state,
			Enabled:              b.enabled,
			ContentHash:          b.contentHash,
			Version:              b.version,
			UpdatedAt:            b.updatedAt,
		})
	}

	for tenantID := range tenantSet {
		if err := tx.Where("tenant_id = ?", tenantID).Delete(&WorkflowProductSummary{}).Error; err != nil {
			return err
		}
	}
	return createInBatches(tx, summaries)
}

func sortedKeys(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func sanitizePostgresTextBytes(content []byte) []byte {
	if utf8.Valid(content) {
		text := string(content)
		if !strings.ContainsRune(text, '\x00') {
			return content
		}
	}
	return []byte(sanitizePostgresText(string(content)))
}

func sanitizePostgresText(value string) string {
	if utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') {
		return value
	}
	value = strings.ToValidUTF8(value, "")
	return strings.ReplaceAll(value, "\x00", "")
}

func truncateUTF8Runes(value string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	value = sanitizePostgresText(value)
	if utf8.RuneCountInString(value) <= maxRunes {
		return value
	}
	runes := []rune(value)
	return string(runes[:maxRunes])
}

func hashString(value string) string {
	return fmt.Sprintf("%x", md5.Sum([]byte(value)))
}

func sanitizeArsenalTextFields(arsenal *Arsenal) bool {
	if arsenal == nil {
		return false
	}

	changed := false
	sanitizeField := func(field *string) {
		cleaned := sanitizePostgresText(*field)
		if cleaned != *field {
			*field = cleaned
			changed = true
		}
	}

	originalContent := arsenal.Content
	originalPreviousContent := arsenal.PreviousContent

	sanitizeField(&arsenal.ID)
	sanitizeField(&arsenal.TenantID)
	sanitizeField(&arsenal.Type)
	sanitizeField(&arsenal.FileName)
	sanitizeField(&arsenal.Content)
	sanitizeField(&arsenal.Hash)
	sanitizeField(&arsenal.PreviousHash)
	sanitizeField(&arsenal.PreviousContent)
	sanitizeField(&arsenal.State)

	if arsenal.Content != originalContent {
		arsenal.Hash = hashString(arsenal.Content)
	}
	if arsenal.PreviousContent != originalPreviousContent && arsenal.PreviousContent != "" {
		arsenal.PreviousHash = hashString(arsenal.PreviousContent)
	}

	return changed
}

func sanitizeStringFieldsForPostgres(item any) bool {
	value := reflect.ValueOf(item)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return false
	}
	return sanitizeReflectValueForPostgres(value.Elem())
}

func sanitizeReflectValueForPostgres(value reflect.Value) bool {
	if !value.IsValid() {
		return false
	}

	changed := false
	switch value.Kind() {
	case reflect.Pointer:
		if !value.IsNil() {
			changed = sanitizeReflectValueForPostgres(value.Elem()) || changed
		}
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			field := value.Field(i)
			if field.CanSet() {
				changed = sanitizeReflectValueForPostgres(field) || changed
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < value.Len(); i++ {
			changed = sanitizeReflectValueForPostgres(value.Index(i)) || changed
		}
	case reflect.String:
		if !value.CanSet() {
			return changed
		}
		cleaned := sanitizePostgresText(value.String())
		if cleaned != value.String() {
			value.SetString(cleaned)
			changed = true
		}
	}
	return changed
}

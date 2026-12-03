// Package scanplan defines the versioned planning and coverage contract shared
// by Argus Server, Agent, and offline CLI components. It deliberately contains
// no persistence or scanner implementation details.
package scanplan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	SchemaVersion               = "argus.scanplan/v1"
	CheckpointSchemaVersion     = "argus.checkpoint/v1"
	ResumePlanSchemaVersion     = "argus.resume-plan/v1"
	StageObservationPayloadType = "coverage_event"
	MaxCheckpointItems          = 4096
)

const (
	PublicNetworkZone = "public"
	LocalTenantID     = "_local"
	LocalProjectID    = "_default"
	LocalNetworkZone  = "_local"
)

type Scenario string

const (
	ScenarioExternalMap          Scenario = "external-map"
	ScenarioInternalFast         Scenario = "internal-fast"
	ScenarioInternalServer       Scenario = "internal-server"
	ScenarioRiskValidation       Scenario = "risk-validation"
	ScenarioCredentialValidation Scenario = "credential-validation"
)

func (s Scenario) Valid() bool {
	switch s {
	case ScenarioExternalMap, ScenarioInternalFast, ScenarioInternalServer, ScenarioRiskValidation, ScenarioCredentialValidation:
		return true
	default:
		return false
	}
}

type Stage string

const (
	StageSearchEngine         Stage = "search_engine"
	StageSubdomainDiscovery   Stage = "subdomain_discovery"
	StageCDNClassification    Stage = "cdn_classification"
	StageICMPDiscovery        Stage = "icmp_discovery"
	StageTCPLiveness          Stage = "tcp_liveness"
	StagePortScan             Stage = "port_scan"
	StageProtocolIdentify     Stage = "protocol_identification"
	StageHTTPProbe            Stage = "http_probe"
	StageHostBinding          Stage = "host_binding"
	StageBehaviorProbe        Stage = "behavior_probe"
	StageDirectoryProbe       Stage = "directory_probe"
	StageFingerprint          Stage = "fingerprint"
	StageRiskValidation       Stage = "risk_validation"
	StageCredentialValidation Stage = "credential_validation"
	StageWebCrawl             Stage = "web_crawl"
	StageSensitiveInfo        Stage = "sensitive_info"
)

func (s Stage) Valid() bool {
	switch s {
	case StageSearchEngine, StageSubdomainDiscovery, StageCDNClassification,
		StageICMPDiscovery, StageTCPLiveness, StagePortScan,
		StageProtocolIdentify, StageHTTPProbe, StageHostBinding,
		StageBehaviorProbe, StageDirectoryProbe, StageFingerprint, StageRiskValidation, StageCredentialValidation,
		StageWebCrawl, StageSensitiveInfo:
		return true
	default:
		return false
	}
}

type StagePlan struct {
	Stage     Stage   `json:"stage"`
	DependsOn []Stage `json:"depends_on,omitempty"`
	Force     bool    `json:"force,omitempty"`
}

type Plan struct {
	SchemaVersion string      `json:"schema_version"`
	Scenario      Scenario    `json:"scenario"`
	TenantID      string      `json:"tenant_id"`
	ProjectID     string      `json:"project_id"`
	NetworkZone   string      `json:"network_zone"`
	Targets       []string    `json:"targets"`
	ScopeHash     string      `json:"scope_hash"`
	ConfigHash    string      `json:"config_hash"`
	RuleVersion   string      `json:"rule_version"`
	Stages        []StagePlan `json:"stages"`
}

func (p Plan) Validate() error {
	if p.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported scan plan schema %q", p.SchemaVersion)
	}
	if !p.Scenario.Valid() {
		return fmt.Errorf("unsupported scan scenario %q", p.Scenario)
	}
	for _, dimension := range []struct {
		name  string
		value string
	}{
		{name: "tenant_id", value: p.TenantID},
		{name: "project_id", value: p.ProjectID},
		{name: "network_zone", value: p.NetworkZone},
		{name: "scope_hash", value: p.ScopeHash},
		{name: "config_hash", value: p.ConfigHash},
		{name: "rule_version", value: p.RuleVersion},
	} {
		if err := validateDimension(dimension.name, dimension.value); err != nil {
			return err
		}
	}
	if len(p.Targets) == 0 {
		return errors.New("scan plan requires at least one normalized target")
	}
	targets := make(map[string]struct{}, len(p.Targets))
	for _, target := range p.Targets {
		if err := validateDimension("target", target); err != nil {
			return err
		}
		if _, duplicate := targets[target]; duplicate {
			return fmt.Errorf("scan plan contains duplicate target %q", target)
		}
		targets[target] = struct{}{}
	}
	if len(p.Stages) == 0 {
		return errors.New("scan plan requires at least one stage")
	}
	stages := make(map[Stage]StagePlan, len(p.Stages))
	for _, planned := range p.Stages {
		if !planned.Stage.Valid() {
			return fmt.Errorf("scan plan contains unsupported stage %q", planned.Stage)
		}
		if _, duplicate := stages[planned.Stage]; duplicate {
			return fmt.Errorf("scan plan contains duplicate stage %q", planned.Stage)
		}
		stages[planned.Stage] = planned
	}
	if p.Scenario == ScenarioRiskValidation || p.Scenario == ScenarioCredentialValidation {
		expected := StageRiskValidation
		if p.Scenario == ScenarioCredentialValidation {
			expected = StageCredentialValidation
		}
		if len(p.Stages) != 1 || p.Stages[0].Stage != expected {
			return fmt.Errorf("%s plans may contain only the %s stage", p.Scenario, expected)
		}
		if !p.Stages[0].Force {
			return fmt.Errorf("%s plans must force the authorized stage", p.Scenario)
		}
	} else if _, unsafe := stages[StageRiskValidation]; unsafe {
		return errors.New("asset discovery plans cannot include risk_validation")
	} else if _, unsafe := stages[StageCredentialValidation]; unsafe {
		return errors.New("asset discovery plans cannot include credential_validation")
	}
	for _, planned := range p.Stages {
		seenDependencies := make(map[Stage]struct{}, len(planned.DependsOn))
		for _, dependency := range planned.DependsOn {
			if dependency == planned.Stage {
				return fmt.Errorf("stage %q cannot depend on itself", planned.Stage)
			}
			if _, exists := stages[dependency]; !exists {
				return fmt.Errorf("stage %q depends on missing stage %q", planned.Stage, dependency)
			}
			if _, duplicate := seenDependencies[dependency]; duplicate {
				return fmt.Errorf("stage %q contains duplicate dependency %q", planned.Stage, dependency)
			}
			seenDependencies[dependency] = struct{}{}
		}
	}
	if hasStageCycle(stages) {
		return errors.New("scan plan stage dependencies contain a cycle")
	}
	return nil
}

func hasStageCycle(stages map[Stage]StagePlan) bool {
	const (
		unvisited = iota
		visiting
		visited
	)
	state := make(map[Stage]int, len(stages))
	var visit func(Stage) bool
	visit = func(stage Stage) bool {
		switch state[stage] {
		case visiting:
			return true
		case visited:
			return false
		}
		state[stage] = visiting
		for _, dependency := range stages[stage].DependsOn {
			if visit(dependency) {
				return true
			}
		}
		state[stage] = visited
		return false
	}
	for stage := range stages {
		if visit(stage) {
			return true
		}
	}
	return false
}

type WorkKey struct {
	TenantID               string `json:"tenant_id"`
	ProjectID              string `json:"project_id"`
	NetworkZone            string `json:"network_zone"`
	NormalizedTarget       string `json:"normalized_target"`
	Stage                  Stage  `json:"stage"`
	ScopeHash              string `json:"scope_hash"`
	ConfigHash             string `json:"config_hash"`
	RuleVersion            string `json:"rule_version"`
	POCSetHash             string `json:"poc_set_hash,omitempty"`
	EndpointContentHash    string `json:"endpoint_content_hash,omitempty"`
	CredentialSetHash      string `json:"credential_set_hash,omitempty"`
	ServiceObservationHash string `json:"service_observation_hash,omitempty"`
}

func (k WorkKey) Validate() error {
	for _, dimension := range []struct {
		name  string
		value string
	}{
		{name: "tenant_id", value: k.TenantID},
		{name: "project_id", value: k.ProjectID},
		{name: "network_zone", value: k.NetworkZone},
		{name: "normalized_target", value: k.NormalizedTarget},
		{name: "scope_hash", value: k.ScopeHash},
		{name: "config_hash", value: k.ConfigHash},
		{name: "rule_version", value: k.RuleVersion},
	} {
		if err := validateDimension(dimension.name, dimension.value); err != nil {
			return err
		}
	}
	if !k.Stage.Valid() {
		return fmt.Errorf("unsupported work stage %q", k.Stage)
	}
	if k.Stage == StageRiskValidation {
		if err := validateDimension("poc_set_hash", k.POCSetHash); err != nil {
			return err
		}
		if err := validateDimension("endpoint_content_hash", k.EndpointContentHash); err != nil {
			return err
		}
	} else if k.POCSetHash != "" || k.EndpointContentHash != "" {
		return errors.New("POC dimensions are valid only for risk_validation work")
	}
	if k.Stage == StageCredentialValidation {
		if err := validateDimension("credential_set_hash", k.CredentialSetHash); err != nil {
			return err
		}
		if err := validateDimension("service_observation_hash", k.ServiceObservationHash); err != nil {
			return err
		}
	} else if k.CredentialSetHash != "" || k.ServiceObservationHash != "" {
		return errors.New("credential dimensions are valid only for credential_validation work")
	}
	return nil
}

func (k WorkKey) CanonicalJSON() ([]byte, error) {
	if err := k.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(k)
}

func (k WorkKey) Digest() (string, error) {
	canonical, err := k.CanonicalJSON()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

type ObservationOutcome string

const (
	ObservationSuccess  ObservationOutcome = "success"
	ObservationNegative ObservationOutcome = "negative"
	ObservationFailed   ObservationOutcome = "failed"
	ObservationSkipped  ObservationOutcome = "skipped"
)

func (o ObservationOutcome) Valid() bool {
	switch o {
	case ObservationSuccess, ObservationNegative, ObservationFailed, ObservationSkipped:
		return true
	default:
		return false
	}
}

type Observation struct {
	SchemaVersion  string             `json:"schema_version"`
	WorkKey        WorkKey            `json:"work_key"`
	Outcome        ObservationOutcome `json:"outcome"`
	ObservedAt     time.Time          `json:"observed_at"`
	ContentHash    string             `json:"content_hash,omitempty"`
	CheckpointHash string             `json:"checkpoint_hash,omitempty"`
	EvidenceHash   string             `json:"evidence_hash,omitempty"`
	ErrorCode      string             `json:"error_code,omitempty"`
	ErrorMessage   string             `json:"error_message,omitempty"`
}

// StageObservationEvent is the Agent-to-Server transport envelope for one
// terminal stage outcome. The Server enriches it with tenant, project, network
// zone, and canonical WorkKeys; Agents must never choose those trust-boundary
// dimensions themselves.
type StageObservationEvent struct {
	SchemaVersion string             `json:"schema_version"`
	EventID       string             `json:"event_id"`
	AttemptID     string             `json:"attempt_id"`
	AgentID       string             `json:"agent_id"`
	Stage         Stage              `json:"stage"`
	Outcome       ObservationOutcome `json:"outcome"`
	Targets       []string           `json:"targets"`
	ConfigHash    string             `json:"config_hash"`
	RuleVersion   string             `json:"rule_version"`
	StartedAt     time.Time          `json:"started_at"`
	FinishedAt    time.Time          `json:"finished_at"`
	ContentHash   string             `json:"content_hash"`
	Checkpoint    *StageCheckpoint   `json:"checkpoint,omitempty"`
	ErrorCode     string             `json:"error_code,omitempty"`
	ErrorMessage  string             `json:"error_message,omitempty"`
}

func (e StageObservationEvent) Validate() error {
	if e.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported stage observation schema %q", e.SchemaVersion)
	}
	for _, dimension := range []struct {
		name  string
		value string
	}{
		{name: "event_id", value: e.EventID},
		{name: "attempt_id", value: e.AttemptID},
		{name: "agent_id", value: e.AgentID},
		{name: "config_hash", value: e.ConfigHash},
		{name: "rule_version", value: e.RuleVersion},
		{name: "content_hash", value: e.ContentHash},
	} {
		if err := validateDimension(dimension.name, dimension.value); err != nil {
			return err
		}
	}
	if !e.Stage.Valid() {
		return fmt.Errorf("unsupported stage observation stage %q", e.Stage)
	}
	if !e.Outcome.Valid() {
		return fmt.Errorf("unsupported stage observation outcome %q", e.Outcome)
	}
	if len(e.Targets) == 0 {
		return errors.New("stage observation requires at least one normalized target")
	}
	seenTargets := make(map[string]struct{}, len(e.Targets))
	for _, target := range e.Targets {
		if err := validateDimension("target", target); err != nil {
			return err
		}
		if _, duplicate := seenTargets[target]; duplicate {
			return fmt.Errorf("stage observation contains duplicate target %q", target)
		}
		seenTargets[target] = struct{}{}
	}
	if e.StartedAt.IsZero() || e.FinishedAt.IsZero() || e.FinishedAt.Before(e.StartedAt) {
		return errors.New("stage observation requires a valid started_at/finished_at interval")
	}
	if (e.Outcome == ObservationFailed || e.Outcome == ObservationSkipped) && strings.TrimSpace(e.ErrorCode) == "" && strings.TrimSpace(e.ErrorMessage) == "" {
		return fmt.Errorf("%s stage observation requires an error code or message", e.Outcome)
	}
	if e.Checkpoint != nil {
		if len(e.Targets) != 1 {
			return errors.New("stage checkpoint requires exactly one assigned target")
		}
		if e.Outcome != ObservationSuccess && e.Outcome != ObservationNegative {
			return errors.New("failed or skipped observations cannot carry checkpoints")
		}
		if e.Checkpoint.Stage != e.Stage {
			return errors.New("stage checkpoint does not match observation stage")
		}
		if err := e.Checkpoint.Validate(); err != nil {
			return fmt.Errorf("invalid stage checkpoint: %w", err)
		}
	}
	return nil
}

func (o Observation) Validate() error {
	if o.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported observation schema %q", o.SchemaVersion)
	}
	if err := o.WorkKey.Validate(); err != nil {
		return fmt.Errorf("invalid observation work key: %w", err)
	}
	if !o.Outcome.Valid() {
		return fmt.Errorf("unsupported observation outcome %q", o.Outcome)
	}
	if o.ObservedAt.IsZero() {
		return errors.New("observation requires observed_at")
	}
	if (o.Outcome == ObservationFailed || o.Outcome == ObservationSkipped) && strings.TrimSpace(o.ErrorCode) == "" && strings.TrimSpace(o.ErrorMessage) == "" {
		return fmt.Errorf("%s observation requires an error code or message", o.Outcome)
	}
	return nil
}

func validateDimension(name, value string) error {
	if value == "" || value != strings.TrimSpace(value) {
		return fmt.Errorf("%s must be non-empty and normalized", name)
	}
	if len(value) > 2048 || strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("%s contains an invalid value", name)
	}
	return nil
}

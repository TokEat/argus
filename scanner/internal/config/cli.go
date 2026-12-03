// Package config wires standalone CLI argument parsing, offline arsenal
// activation, and ScanContext construction into a single bootstrap entrypoint.
package config

import (
	"path/filepath"

	"github.com/TokEat/argus/scanner/common"
	"github.com/TokEat/argus/scanner/internal/engine"
	"github.com/TokEat/argus/scanner/internal/localarsenal"
	"github.com/TokEat/argus/scanner/internal/localstate"
	"github.com/TokEat/argus/scanner/internal/timing"
	"github.com/TokEat/argus/scanner/structs"
	"github.com/TokEat/argus/shared/proto/go/scanplan"
)

// InitCLI parses CLI flags, prepares rules, and builds a task-isolated ScanContext.
func InitCLI() (*engine.ScanContext, error) {
	return InitCLIWithTiming(nil)
}

// InitCLIWithTiming parses CLI flags, prepares rules, and builds a ScanContext
// while recording bounded rule-preparation and context-initialization spans.
func InitCLIWithTiming(recorder *timing.Recorder) (*engine.ScanContext, error) {
	var ruleSpan *timing.Span
	if recorder != nil {
		ruleSpan, _ = recorder.Begin(scanplan.TimingRulePrepare, "")
	}

	home, err := localstate.Resolve()
	if err != nil {
		finishSpan(ruleSpan, scanplan.ObservationFailed)
		return nil, err
	}

	activation, err := localarsenal.Prepare(home.Root)
	if err != nil {
		finishSpan(ruleSpan, scanplan.ObservationFailed)
		return nil, err
	}
	if activation.Active {
		common.ConfigureCLIRulePackage(activation.ConfigDir)
	}

	if err := common.FlagWithError(); err != nil {
		finishSpan(ruleSpan, scanplan.ObservationFailed)
		return nil, err
	}
	if activation.Active && structs.GlobalConfig.ActiveFingerprintTemplate == "" {
		structs.GlobalConfig.ActiveFingerprintTemplate = filepath.Join(activation.ConfigDir, "active-fingerprints")
	}
	finishSpan(ruleSpan, scanplan.ObservationSuccess)

	var ctxSpan *timing.Span
	if recorder != nil {
		ctxSpan, _ = recorder.Begin(scanplan.TimingContextInit, "")
	}

	ctx, err := engine.NewScanContextFromLegacyGlobals("cli-local")
	if err != nil {
		finishSpan(ctxSpan, scanplan.ObservationFailed)
		return nil, err
	}
	ctx.LocalDataRoot = home.Root
	ctx.LocalForceFullScan = common.CLIForceFullScan
	ctx.LocalArsenalVersion = activation.RuleVersion
	finishSpan(ctxSpan, scanplan.ObservationSuccess)

	return ctx, nil
}

func finishSpan(span *timing.Span, outcome scanplan.ObservationOutcome) {
	if span != nil {
		_ = span.Finish(outcome)
	}
}

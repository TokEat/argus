package agent

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TokEat/argus/scanner/internal/engine"
	"github.com/TokEat/argus/scanner/structs"
	pb "github.com/TokEat/argus/shared/proto/go/scan"
)

func TestFingerprintDebugCustomOnlyUsesSingleCustomRule(t *testing.T) {
	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	defer func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	}()

	var scannedProducts []string
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{
			Config: cfg,
			Ctx:    ctx,
			Cancel: cancel,
			FingerprintDB: []engine.FingerPEntity{
				{ProductName: "ExistingOne"},
				{ProductName: "ExistingTwo"},
			},
		}, nil
	}
	runScanTask = func(ctx *engine.ScanContext) error {
		for _, fp := range ctx.FingerprintDB {
			scannedProducts = append(scannedProducts, fp.ProductName)
		}
		return nil
	}

	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	completed := false

	worker.runFingerprintDebugSession(
		context.Background(),
		&pb.DebugCommand{
			Action:     "start_fingerprint_debug",
			SessionId:  "debug-finger-1",
			TenantId:   "default",
			TargetUrl:  "https://target.local/",
			TimeoutSec: 5,
			PocContent: `{"custom_only":true,"custom_product":"OnlyOne","custom_rule":"body=\"only-one\""}`,
		},
		5*time.Second,
		func(*pb.DebugEvent) {},
		func(string) { completed = true },
	)

	if !completed {
		t.Fatalf("expected debug session to complete")
	}
	if !slices.Equal(scannedProducts, []string{"OnlyOne"}) {
		t.Fatalf("expected only custom fingerprint to be scanned, got %#v", scannedProducts)
	}
}

func TestActiveFingerprintDebugResultOnlyEmitsProductOnMatch(t *testing.T) {
	templateID, extracted := activeFingerprintDebugResult(false, "APACHE-Shiro")
	if templateID != "Active-Finger" || len(extracted) != 0 {
		t.Fatalf("unmatched probe produced a fingerprint: %q %#v", templateID, extracted)
	}
	templateID, extracted = activeFingerprintDebugResult(true, "APACHE-Shiro")
	if templateID != "Active-Finger" || !slices.Equal(extracted, []string{"APACHE-Shiro"}) {
		t.Fatalf("matched probe result mismatch: %q %#v", templateID, extracted)
	}
}

func TestFingerprintDebugDetachesKnowledgeBeforeCustomWorkflowMutation(t *testing.T) {
	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	t.Cleanup(func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	})
	sharedWorkflow := map[string]structs.WorkFlowEntity{"existing": {}}
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{Config: cfg, Ctx: ctx, Cancel: cancel, WorkFlowDB: sharedWorkflow}, nil
	}
	runScanTask = func(*engine.ScanContext) error { return nil }
	worker := NewWorker("agent-debug-detach", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.runFingerprintDebugSession(context.Background(), &pb.DebugCommand{
		Action: "start_fingerprint_debug", SessionId: "debug-detach", TargetUrl: "https://target.local",
		PocContent: `{"custom_wf_product":"custom","custom_wf_pocs":"custom.yaml"}`,
	}, time.Second, func(*pb.DebugEvent) {}, func(string) {})
	if _, exists := sharedWorkflow["custom"]; exists {
		t.Fatal("debug workflow mutation leaked into the original knowledge map")
	}
}

func TestFingerprintDebugCustomOnlyUsesMultipleCustomRules(t *testing.T) {
	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	defer func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	}()

	var scannedProducts []string
	var scannedRules []string
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{
			Config: cfg,
			Ctx:    ctx,
			Cancel: cancel,
			FingerprintDB: []engine.FingerPEntity{
				{ProductName: "ExistingOne"},
				{ProductName: "ExistingTwo"},
			},
		}, nil
	}
	runScanTask = func(ctx *engine.ScanContext) error {
		for _, fp := range ctx.FingerprintDB {
			scannedProducts = append(scannedProducts, fp.ProductName)
			scannedRules = append(scannedRules, fp.AllString)
		}
		return nil
	}

	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	completed := false
	var completeErr string

	worker.runFingerprintDebugSession(
		context.Background(),
		&pb.DebugCommand{
			Action:     "start_fingerprint_debug",
			SessionId:  "debug-finger-multi",
			TenantId:   "default",
			TargetUrl:  "https://target.local/",
			TimeoutSec: 5,
			PocContent: `{"custom_only":true,"custom_product":"OnlyOne","custom_rules":["body=\"only-one\"","title=\"OnlyOne\""]}`,
		},
		5*time.Second,
		func(*pb.DebugEvent) {},
		func(errMsg string) {
			completed = true
			completeErr = errMsg
		},
	)

	if !completed {
		t.Fatalf("expected debug session to complete")
	}
	if completeErr != "" {
		t.Fatalf("expected multi-rule debug to complete without error, got %q", completeErr)
	}
	if !slices.Equal(scannedProducts, []string{"OnlyOne", "OnlyOne"}) {
		t.Fatalf("expected one custom fingerprint entity per rule, got %#v", scannedProducts)
	}
	if !slices.Equal(scannedRules, []string{`body="only-one"`, `title="OnlyOne"`}) {
		t.Fatalf("expected custom rules to remain separate, got %#v", scannedRules)
	}
}

func TestFingerprintDebugCustomDirPathsReplaceDirDB(t *testing.T) {
	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	defer func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	}()

	var dirDB map[string][]string
	var reportAll bool
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{
			Config: cfg,
			Ctx:    ctx,
			Cancel: cancel,
			DirDB: map[string][]string{
				"/from-tenant": {"TenantProduct"},
				"/other":       {"OtherProduct"},
			},
		}, nil
	}
	runScanTask = func(ctx *engine.ScanContext) error {
		dirDB = ctx.DirDB
		reportAll = ctx.ReportAllDirProbes
		return nil
	}

	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	var injected string
	worker.runFingerprintDebugSession(
		context.Background(),
		&pb.DebugCommand{
			Action:     "start_fingerprint_debug",
			SessionId:  "debug-dir-1",
			TenantId:   "default",
			TargetUrl:  "https://target.local/",
			TimeoutSec: 5,
			PocContent: `{"custom_dir_product":"OnlyDir","custom_dir_paths":["/a","/b"]}`,
		},
		5*time.Second,
		func(event *pb.DebugEvent) {
			if event != nil && strings.Contains(event.Message, "injected custom dir paths only") {
				injected = event.Message
			}
		},
		func(string) {},
	)
	if _, ok := dirDB["/from-tenant"]; ok || len(dirDB) != 2 || !slices.Equal(dirDB["/a"], []string{"OnlyDir"}) || !slices.Equal(dirDB["/b"], []string{"OnlyDir"}) {
		t.Fatalf("custom dir paths should replace tenant dir.yaml, got %#v", dirDB)
	}
	if !reportAll {
		t.Fatal("custom dir debug should report every path")
	}
	if injected == "" {
		t.Fatal("expected custom dir injection log")
	}
}

func TestFingerprintDebugCustomRulesFallbackToCustomRuleWhenEmpty(t *testing.T) {
	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	defer func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	}()

	var scannedRules []string
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{
			Config:        cfg,
			Ctx:           ctx,
			Cancel:        cancel,
			FingerprintDB: []engine.FingerPEntity{{ProductName: "ExistingOne"}},
		}, nil
	}
	runScanTask = func(ctx *engine.ScanContext) error {
		for _, fp := range ctx.FingerprintDB {
			scannedRules = append(scannedRules, fp.AllString)
		}
		return nil
	}

	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	var completeErr string

	worker.runFingerprintDebugSession(
		context.Background(),
		&pb.DebugCommand{
			Action:     "start_fingerprint_debug",
			SessionId:  "debug-finger-fallback",
			TenantId:   "default",
			TargetUrl:  "https://target.local/",
			TimeoutSec: 5,
			PocContent: `{"custom_only":true,"custom_product":"OnlyOne","custom_rules":[" ",""],"custom_rule":"body=\"fallback\""}`,
		},
		5*time.Second,
		func(*pb.DebugEvent) {},
		func(errMsg string) {
			completeErr = errMsg
		},
	)

	if completeErr != "" {
		t.Fatalf("expected empty custom_rules to fall back to custom_rule, got %q", completeErr)
	}
	if !slices.Equal(scannedRules, []string{`body="fallback"`}) {
		t.Fatalf("expected fallback custom_rule to be scanned, got %#v", scannedRules)
	}
}

func TestFingerprintDebugCustomOnlyAllowsRuleWithoutProduct(t *testing.T) {
	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	defer func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	}()

	var scannedProducts []string
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{
			Config: cfg,
			Ctx:    ctx,
			Cancel: cancel,
			FingerprintDB: []engine.FingerPEntity{
				{ProductName: "ExistingOne"},
			},
		}, nil
	}
	runScanTask = func(ctx *engine.ScanContext) error {
		for _, fp := range ctx.FingerprintDB {
			scannedProducts = append(scannedProducts, fp.ProductName)
		}
		return nil
	}

	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	completed := false
	var completeErr string

	worker.runFingerprintDebugSession(
		context.Background(),
		&pb.DebugCommand{
			Action:     "start_fingerprint_debug",
			SessionId:  "debug-finger-rule-only",
			TenantId:   "default",
			TargetUrl:  "https://target.local/",
			TimeoutSec: 5,
			PocContent: `{"custom_only":true,"custom_rule":"body=\"only-one\""}`,
		},
		5*time.Second,
		func(*pb.DebugEvent) {},
		func(errMsg string) {
			completed = true
			completeErr = errMsg
		},
	)

	if !completed {
		t.Fatalf("expected debug session to complete")
	}
	if completeErr != "" {
		t.Fatalf("expected rule-only debug to complete without error, got %q", completeErr)
	}
	if !slices.Equal(scannedProducts, []string{"DebugFingerprint"}) {
		t.Fatalf("expected synthetic debug fingerprint to be scanned, got %#v", scannedProducts)
	}
}

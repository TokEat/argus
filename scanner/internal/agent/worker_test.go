package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TokEat/argus/scanner/internal/engine"
	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"github.com/TokEat/argus/shared/proto/go/scanplan"
)

func TestWorkerExecuteTaskReportsCancelled(t *testing.T) {
	prepareUsableAgentConfig(t)

	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	defer func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	}()

	started := make(chan struct{})
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{
			Config: cfg,
			Ctx:    ctx,
			Cancel: cancel,
		}, nil
	}
	runScanTask = func(ctx *engine.ScanContext) error {
		close(started)
		<-ctx.Ctx.Done()
		return ctx.Ctx.Err()
	}

	client := &fakeAgentClient{
		stream: &fakeResultStream{},
	}
	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 4, nil)
	worker.client = client

	done := make(chan struct{})
	go func() {
		defer close(done)
		worker.executeTask(&pb.Task{TaskId: "task-cancel", Targets: []string{"127.0.0.1"}})
	}()

	<-started

	var cancel context.CancelFunc
	for cancel == nil {
		worker.mu.Lock()
		cancel = worker.runningTasks["task-cancel"]
		worker.mu.Unlock()
	}
	cancel()

	<-done

	if len(client.taskCompleteReqs) != 1 {
		t.Fatalf("expected 1 TaskComplete request, got %d", len(client.taskCompleteReqs))
	}

	req := client.taskCompleteReqs[0]
	if req.Status != "CANCELLED" {
		t.Fatalf("expected status CANCELLED, got %s", req.Status)
	}
	if req.ErrorMessage != "task cancelled by control plane" {
		t.Fatalf("unexpected cancel error message: %q", req.ErrorMessage)
	}
}

func TestNewWorkerPublishesCapabilitiesWithoutTrustingTransportTag(t *testing.T) {
	worker := NewWorker("agent-capabilities", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, map[string]string{
		"transport_tls": "verified",
		"zone":          "private-a",
	})
	if _, exists := worker.tags["transport_tls"]; exists {
		t.Fatal("Worker retained caller-supplied transport_tls capability")
	}
	for _, capability := range []string{"scan_tcp", "risk_validation", "credential_validation", "gopoc_scoped", "subdomain_dictionary", "subdomain_depth", "behavior_probe"} {
		if worker.tags[capability] != "v1" {
			t.Fatalf("missing capability %q: %#v", capability, worker.tags)
		}
	}
	if worker.tags["zone"] != "private-a" {
		t.Fatalf("ordinary tag was lost: %#v", worker.tags)
	}
}

func TestClaimAvailableTasksStopsWhenWorkerIsDraining(t *testing.T) {
	client := &fakeAgentClient{}
	worker := NewWorker("agent-draining", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.sem = make(chan struct{}, 1)
	worker.freeSlots.Store(1)
	worker.draining.Store(true)

	worker.claimAvailableTasks()
	if client.claimTaskCalls != 0 {
		t.Fatalf("draining worker called ClaimTask %d times, want 0", client.claimTaskCalls)
	}
}

func TestClaimAvailableTasksDoesNotExecuteInFlightClaimAfterDrain(t *testing.T) {
	worker := NewWorker("agent-draining-race", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	client := &fakeAgentClient{}
	client.claimTaskHook = func() *pb.Task {
		worker.draining.Store(true)
		return &pb.Task{TaskId: "task-after-drain"}
	}
	worker.client = client
	worker.sem = make(chan struct{}, 1)
	worker.freeSlots.Store(1)

	worker.claimAvailableTasks()
	if client.claimTaskCalls != 1 {
		t.Fatalf("ClaimTask calls = %d, want 1 in-flight call", client.claimTaskCalls)
	}
	if len(worker.sem) != 0 || worker.freeSlots.Load() != 1 {
		t.Fatalf("in-flight claim consumed capacity after drain: sem=%d free=%d", len(worker.sem), worker.freeSlots.Load())
	}
	worker.mu.Lock()
	running := len(worker.runningTasks)
	worker.mu.Unlock()
	if running != 0 {
		t.Fatalf("in-flight claim started %d tasks after drain", running)
	}
}

func TestSubscribeAndClaimDoesNotReconnectWhileDraining(t *testing.T) {
	client := &fakeAgentClient{}
	worker := NewWorker("agent-draining", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.draining.Store(true)

	worker.subscribeAndClaim(make(chan struct{}))
	if client.subscribeCalls != 0 {
		t.Fatalf("draining worker opened Subscribe stream %d times, want 0", client.subscribeCalls)
	}
}

func TestRunSpotTerminationListenerDrainsAndCancelsAfterAcceptedDump(t *testing.T) {
	metadataServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("2026-07-11T09:30:00+08:00"))
	}))
	defer metadataServer.Close()

	client := &fakeAgentClient{emergencyDumpAcks: []*pb.Ack{{Success: false, Message: "retry"}, {Success: true}}}
	worker := NewWorker("agent-spot", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.sessionToken = "session-token"
	cancelled := make(chan struct{}, 1)
	worker.runningTasks["task-running"] = func() { cancelled <- struct{}{} }

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	worker.runSpotTerminationListener(ctx, metadataServer.Client(), metadataServer.URL, time.Millisecond, time.Millisecond)

	if !worker.draining.Load() {
		t.Fatal("worker did not enter draining state")
	}
	if len(client.emergencyDumpReqs) != 2 {
		t.Fatalf("EmergencyDump calls = %d, want rejected call plus retry", len(client.emergencyDumpReqs))
	}
	if got := client.emergencyDumpTokens; len(got) != 2 || got[0] != "session-token" || got[1] != "session-token" {
		t.Fatalf("EmergencyDump session tokens = %v, want session-token on every call", got)
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("accepted EmergencyDump did not cancel local running task")
	}
}

func TestRunSpotTerminationListenerDoesNotCancelWhenDumpNeverSucceeds(t *testing.T) {
	metadataServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("termination pending"))
	}))
	defer metadataServer.Close()

	rejectedAcks := make([]*pb.Ack, 100)
	for i := range rejectedAcks {
		rejectedAcks[i] = &pb.Ack{Success: false}
	}
	client := &fakeAgentClient{emergencyDumpAcks: rejectedAcks}
	worker := NewWorker("agent-spot", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.sessionToken = "session-token"
	cancelled := make(chan struct{}, 1)
	worker.runningTasks["task-running"] = func() { cancelled <- struct{}{} }

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	worker.runSpotTerminationListener(ctx, metadataServer.Client(), metadataServer.URL, time.Millisecond, time.Millisecond)

	if !worker.draining.Load() {
		t.Fatal("worker should stay draining after a rejected emergency dump")
	}
	select {
	case <-cancelled:
		t.Fatal("rejected EmergencyDump cancelled local task before lease release")
	default:
	}
}

func TestSpotTerminationURLUsesEnvironmentOverride(t *testing.T) {
	t.Setenv("ARGUS_SPOT_TERMINATION_URL", "http://127.0.0.1:18099/termination")
	if got := spotTerminationURL(); got != "http://127.0.0.1:18099/termination" {
		t.Fatalf("spotTerminationURL() = %q", got)
	}
}

func TestWorkerExecuteTaskFailsOnResultStreamSendError(t *testing.T) {
	prepareUsableAgentConfig(t)
	// 本用例验证旧的「流断开即失败」语义，显式关闭断线重放以走 plain 路径，
	// 避免 resilient 路径按真实退避预算重连导致用例耗时 ~138s。
	t.Setenv("ARGUS_RESULT_REPLAY", "off")

	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	defer func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	}()

	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{
			Config: cfg,
			Ctx:    ctx,
			Cancel: cancel,
		}, nil
	}
	runScanTask = func(ctx *engine.ScanContext) error {
		if ctx.OutputHook != nil {
			ctx.OutputHook(engine.OutputMessage{Type: "finger"})
		}
		return ctx.Ctx.Err()
	}

	client := &fakeAgentClient{
		stream: &fakeResultStream{
			sendErr: errors.New("stream broken"),
		},
	}
	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client

	worker.executeTask(&pb.Task{TaskId: "task-stream", Targets: []string{"127.0.0.1"}})

	if len(client.taskCompleteReqs) != 1 {
		t.Fatalf("expected 1 TaskComplete request, got %d", len(client.taskCompleteReqs))
	}

	req := client.taskCompleteReqs[0]
	if req.Status != "FAILED" {
		t.Fatalf("expected status FAILED, got %s", req.Status)
	}
	if req.ErrorMessage == "" || req.ErrorMessage == context.Canceled.Error() {
		t.Fatalf("expected stream failure to be surfaced, got %q", req.ErrorMessage)
	}
}

func TestWorkerExecuteTaskFailsOnInvalidTaskConfig(t *testing.T) {
	client := &fakeAgentClient{
		stream: &fakeResultStream{},
	}
	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client

	worker.executeTask(&pb.Task{
		TaskId:  "task-invalid-config",
		Targets: []string{"127.0.0.1"},
		Config:  []byte("{invalid"),
	})

	if len(client.taskCompleteReqs) != 1 {
		t.Fatalf("expected 1 TaskComplete request, got %d", len(client.taskCompleteReqs))
	}

	req := client.taskCompleteReqs[0]
	if req.Status != "FAILED" {
		t.Fatalf("expected status FAILED, got %s", req.Status)
	}
	if req.ErrorMessage == "" {
		t.Fatalf("expected invalid config error message")
	}
}

func TestWorkerRejectsLegacyProviderConfigBeforeRuleOrContextInitialization(t *testing.T) {
	origNewScanContext := newScanContext
	t.Cleanup(func() { newScanContext = origNewScanContext })
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		t.Fatal("legacy Provider config reached scanner initialization")
		return nil, nil
	}
	client := &fakeAgentClient{stream: &fakeResultStream{}}
	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.executeTask(&pb.Task{TaskId: "task-legacy-provider", Targets: []string{"127.0.0.1"}, Config: []byte(`{"Quake":true}`)})
	if len(client.taskCompleteReqs) != 1 || client.taskCompleteReqs[0].Status != "FAILED" || !strings.Contains(client.taskCompleteReqs[0].ErrorMessage, "legacy Provider") {
		t.Fatalf("expected legacy Provider rejection, got %#v", client.taskCompleteReqs)
	}
}

func TestWorkerRejectsUnconfirmedPocConfigFromOrdinaryTask(t *testing.T) {
	origNewScanContext := newScanContext
	t.Cleanup(func() { newScanContext = origNewScanContext })
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		t.Fatal("unconfirmed POC config reached scanner initialization")
		return nil, nil
	}
	client := &fakeAgentClient{stream: &fakeResultStream{}}
	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.executeTask(&pb.Task{
		TaskId: "task-unconfirmed-poc", Targets: []string{"127.0.0.1"},
		Config: []byte(`{"NoPoc":false,"GolangPoc":true}`),
	})
	if len(client.taskCompleteReqs) != 1 || client.taskCompleteReqs[0].Status != "FAILED" || !strings.Contains(client.taskCompleteReqs[0].ErrorMessage, "risk-validation") {
		t.Fatalf("expected unconfirmed POC rejection, got %#v", client.taskCompleteReqs)
	}
}

func TestWorkerExecuteTaskForcesRuleFilesOnlyConfig(t *testing.T) {
	prepareUsableAgentConfig(t)

	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	defer func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	}()

	var captured engine.Config
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		captured = cfg
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{
			Config: cfg,
			Ctx:    ctx,
			Cancel: cancel,
		}, nil
	}
	runScanTask = func(ctx *engine.ScanContext) error {
		return nil
	}

	client := &fakeAgentClient{
		stream: &fakeResultStream{},
	}
	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.ruleVersion = "rules-v1"
	worker.executeTask(&pb.Task{
		TaskId:  "task-rule-files",
		Targets: []string{"127.0.0.1"},
		Config: []byte(`{
			"ExecutionMode": "risk_validation",
			"RequiredRuleVersion": "rules-v1",
			"RiskValidationTargets": {"127.0.0.1": ["safe.yaml"]},
			"RiskValidationPocHashes": {"safe.yaml": "0123456789abcdef0123456789abcdef"},
			"FingerConfigFilePath": "data/arsenal.db",
			"WorkflowYamlPath": "data/arsenal.db",
			"DirSearchYaml": "data/arsenal.db",
			"NucleiTemplate": "data/arsenal.db"
		}`),
	})

	if !captured.RuleFilesOnly {
		t.Fatalf("expected agent task to force RuleFilesOnly")
	}
	if captured.FingerConfigFilePath != filepath.Join("config", "finger.yaml") {
		t.Fatalf("unexpected finger file path: %q", captured.FingerConfigFilePath)
	}
	if captured.WorkflowYamlPath != filepath.Join("config", "workflow.yaml") {
		t.Fatalf("unexpected workflow file path: %q", captured.WorkflowYamlPath)
	}
	if captured.DirSearchYaml != filepath.Join("config", "dir.yaml") {
		t.Fatalf("unexpected dir file path: %q", captured.DirSearchYaml)
	}
	if captured.NucleiTemplate != filepath.Join("config", "pocs") {
		t.Fatalf("unexpected nuclei template path: %q", captured.NucleiTemplate)
	}
	if captured.ExecutionMode != "risk_validation" || captured.RequiredRuleVersion != "rules-v1" || captured.RiskValidationPocHashes["safe.yaml"] == "" || len(captured.RiskValidationTargets["127.0.0.1"]) != 1 || captured.RiskValidationTargets["127.0.0.1"][0] != "safe.yaml" {
		t.Fatalf("internal risk validation config was not preserved: %+v", captured)
	}
	if len(client.taskCompleteReqs) != 1 || client.taskCompleteReqs[0].Status != "DONE" {
		t.Fatalf("expected task completion DONE, got %#v", client.taskCompleteReqs)
	}
}

func TestWorkerReportsTerminalCoverageEventsWithoutTrustBoundaryDimensions(t *testing.T) {
	prepareUsableAgentConfig(t)
	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	t.Cleanup(func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	})
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{Config: cfg, Ctx: ctx, Cancel: cancel}, nil
	}
	runScanTask = func(ctx *engine.ScanContext) error {
		ctx.PhaseHook(engine.PhaseEvent{Phase: engine.PhaseHTTPProbe, Status: "start"})
		ctx.OutputHook(engine.OutputMessage{Type: "Web", URI: "https://example.test"})
		ctx.PhaseHook(engine.PhaseEvent{Phase: engine.PhaseHTTPProbe, Status: "end"})
		return nil
	}

	stream := &fakeResultStream{}
	client := &fakeAgentClient{stream: stream}
	worker := NewWorker("agent-coverage", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.ruleVersion = "rules-v1"
	worker.executeTask(&pb.Task{TaskId: "attempt-coverage", Targets: []string{"https://example.test"}, Config: []byte(`{}`)})

	var events []scanplan.StageObservationEvent
	for _, result := range stream.results() {
		if result.PayloadType != scanplan.StageObservationPayloadType {
			continue
		}
		var event scanplan.StageObservationEvent
		if err := json.Unmarshal(result.Payload, &event); err != nil {
			t.Fatalf("decode coverage event: %v", err)
		}
		if err := event.Validate(); err != nil {
			t.Fatalf("invalid coverage event: %v", err)
		}
		events = append(events, event)
	}
	if len(events) != len(assetObservationStages) {
		t.Fatalf("coverage events=%d, want %d", len(events), len(assetObservationStages))
	}
	var httpSuccess, skipped int
	for _, event := range events {
		if event.AttemptID != "attempt-coverage" || event.AgentID != "agent-coverage" || event.RuleVersion != "rules-v1" {
			t.Fatalf("coverage source identity mismatch: %+v", event)
		}
		if event.Stage == scanplan.StageHTTPProbe && event.Outcome == scanplan.ObservationSuccess {
			httpSuccess++
		}
		if event.Outcome == scanplan.ObservationSkipped {
			skipped++
		}
	}
	if httpSuccess != 1 || skipped != len(assetObservationStages)-1 {
		t.Fatalf("httpSuccess=%d skipped=%d", httpSuccess, skipped)
	}
}

func TestWorkerExecutesValidatedResumeSuffixAndReportsOnlyExecutedStages(t *testing.T) {
	prepareUsableAgentConfig(t)
	origNewScanContext := newScanContext
	origRunScanTask := runScanTask
	t.Cleanup(func() {
		newScanContext = origNewScanContext
		runScanTask = origRunScanTask
	})
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		ctx, cancel := context.WithCancel(context.Background())
		return &engine.ScanContext{Config: cfg, Ctx: ctx, Cancel: cancel, IPPortMap: make(map[string]string)}, nil
	}
	runScanTask = func(ctx *engine.ScanContext) error {
		if ctx.ResumePlan == nil || ctx.ResumePlan.StartStage != scanplan.StageProtocolIdentify {
			t.Fatalf("resume plan did not reach Pipeline context: %+v", ctx.ResumePlan)
		}
		// A reused phase must never create a skipped/negative replacement event.
		ctx.PhaseHook(engine.PhaseEvent{Phase: engine.PhasePortScan, Status: "start"})
		ctx.PhaseHook(engine.PhaseEvent{Phase: engine.PhasePortScan, Status: "end"})
		ctx.PhaseHook(engine.PhaseEvent{Phase: engine.PhaseProtocol, Status: "start"})
		ctx.PhaseHook(engine.PhaseEvent{Phase: engine.PhaseProtocol, Status: "end"})
		ctx.PhaseHook(engine.PhaseEvent{Phase: engine.PhaseHTTPProbe, Status: "start"})
		ctx.PhaseHook(engine.PhaseEvent{Phase: engine.PhaseHTTPProbe, Status: "end"})
		return nil
	}

	target := "192.0.2.10"
	checkpoint := scanplan.StageCheckpoint{SchemaVersion: scanplan.CheckpointSchemaVersion, Stage: scanplan.StagePortScan, OpenPorts: []string{"192.0.2.10:443"}}
	canonicalCheckpoint, err := checkpoint.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	checkpointDigest := sha256.Sum256(canonicalCheckpoint)
	plan := &scanplan.ResumePlan{
		SchemaVersion: scanplan.ResumePlanSchemaVersion,
		TenantID:      "tenant-a", ProjectID: "project-a", NetworkZone: "public", Target: target,
		ScopeHash: workerTestHash("scope"), ConfigHash: workerTestHash("config"), RuleVersion: "rules-v1",
		RequiredStages:  []scanplan.Stage{scanplan.StagePortScan, scanplan.StageProtocolIdentify, scanplan.StageHTTPProbe, scanplan.StageFingerprint},
		ReusedStages:    []scanplan.Stage{scanplan.StagePortScan},
		ExecutionStages: []scanplan.Stage{scanplan.StageProtocolIdentify, scanplan.StageHTTPProbe, scanplan.StageFingerprint},
		StartStage:      scanplan.StageProtocolIdentify,
		Checkpoints: []scanplan.ResumeCheckpoint{{
			Stage: scanplan.StagePortScan, WorkKeyHash: workerTestHash("work"), CoverageID: 1,
			SourceObservationID: 1, ObservationHash: workerTestHash("observation"),
			CheckpointHash: hex.EncodeToString(checkpointDigest[:]), Checkpoint: checkpoint,
		}},
	}
	planHash, err := plan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	config := map[string]interface{}{
		"NoPoc": true, "GolangPoc": false, "DisableGeneralPoc": true,
		"SkipHostDiscovery": true, "NoHostBind": true, "NoDirSearch": true,
		"ResumePlan": plan, "ResumePlanHash": planHash, "ObservationConfigHash": strings.Repeat("b", 64),
	}
	encodedConfig, _ := json.Marshal(config)
	stream := &fakeResultStream{}
	client := &fakeAgentClient{stream: stream}
	worker := NewWorker("agent-resume", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.ruleVersion = "rules-v1"
	worker.executeTask(&pb.Task{TaskId: "attempt-resume", Targets: []string{target}, Config: encodedConfig})

	var stages []scanplan.Stage
	for _, result := range stream.results() {
		if result.PayloadType != scanplan.StageObservationPayloadType {
			continue
		}
		var event scanplan.StageObservationEvent
		if err := json.Unmarshal(result.Payload, &event); err != nil {
			t.Fatal(err)
		}
		if event.ConfigHash != strings.Repeat("b", 64) {
			t.Fatalf("event used injected config hash instead of authoritative base hash: %s", event.ConfigHash)
		}
		stages = append(stages, event.Stage)
	}
	if !slices.Equal(stages, plan.ExecutionStages) {
		t.Fatalf("reported stages=%v, want execution suffix=%v", stages, plan.ExecutionStages)
	}
	if len(client.taskCompleteReqs) != 1 || client.taskCompleteReqs[0].Status != "DONE" {
		t.Fatalf("unexpected completion: %#v", client.taskCompleteReqs)
	}
}

func TestWorkerRejectsTamperedResumePlanBeforeScannerInitialization(t *testing.T) {
	prepareUsableAgentConfig(t)
	origNewScanContext := newScanContext
	t.Cleanup(func() { newScanContext = origNewScanContext })
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		t.Fatal("tampered resume plan reached scanner initialization")
		return nil, nil
	}
	client := &fakeAgentClient{stream: &fakeResultStream{}}
	worker := NewWorker("agent-resume", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.ruleVersion = "rules-v1"
	worker.executeTask(&pb.Task{
		TaskId: "attempt-tampered", Targets: []string{"192.0.2.10"},
		Config: []byte(`{"NoPoc":true,"DisableGeneralPoc":true,"ResumePlanHash":"bad","ObservationConfigHash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`),
	})
	if len(client.taskCompleteReqs) != 1 || client.taskCompleteReqs[0].Status != "FAILED" || !strings.Contains(client.taskCompleteReqs[0].ErrorMessage, "resume") {
		t.Fatalf("tampered plan was not failed closed: %#v", client.taskCompleteReqs)
	}
}

func workerTestHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func TestWorkerRejectsRiskValidationWithDifferentRuleVersion(t *testing.T) {
	prepareUsableAgentConfig(t)
	origNewScanContext := newScanContext
	t.Cleanup(func() { newScanContext = origNewScanContext })
	newScanContext = func(cfg engine.Config) (*engine.ScanContext, error) {
		t.Fatal("rule-version mismatch reached scanner initialization")
		return nil, nil
	}
	client := &fakeAgentClient{stream: &fakeResultStream{}}
	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client
	worker.ruleVersion = "rules-v1"
	worker.executeTask(&pb.Task{
		TaskId: "task-stale-risk-rules", Targets: []string{"127.0.0.1"},
		Config: []byte(`{"ExecutionMode":"risk_validation","RequiredRuleVersion":"rules-confirmed"}`),
	})
	if len(client.taskCompleteReqs) != 1 || client.taskCompleteReqs[0].Status != "FAILED" || !strings.Contains(client.taskCompleteReqs[0].ErrorMessage, "rules-confirmed") {
		t.Fatalf("expected safe rule-version rejection, got %#v", client.taskCompleteReqs)
	}
}

func TestReportTaskCompletionRetriesTransientFailures(t *testing.T) {
	client := &fakeAgentClient{
		stream:           &fakeResultStream{},
		taskCompleteErrs: []error{errors.New("temporary"), errors.New("temporary")},
	}
	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client

	worker.reportTaskCompletion("task-retry", "DONE", "")

	if len(client.taskCompleteReqs) != 3 {
		t.Fatalf("expected 3 TaskComplete attempts, got %d", len(client.taskCompleteReqs))
	}
}

func TestEffectiveWorkerCountCapsToEngineLimit(t *testing.T) {
	worker := NewWorker("agent-1", "127.0.0.1:50051", "http://127.0.0.1:8085", 8, nil)
	expected := engine.MaxConcurrentTasks()
	if expected > 8 {
		expected = 8
	}
	if got := worker.effectiveWorkerCount(); got != expected {
		t.Fatalf("expected effective worker count to be capped at %d, got %d", expected, got)
	}
}

func TestInstallGlobalLogTeeStreamsStandardLogs(t *testing.T) {
	originalOutput := log.Writer()
	defer log.SetOutput(originalOutput)

	stream := &fakeLogStream{}
	client := &fakeAgentClient{logStream: stream}
	worker := NewWorker("agent-log", "127.0.0.1:50051", "http://127.0.0.1:8085", 1, nil)
	worker.client = client

	tee := worker.installGlobalLogTeeWriter()
	if tee == nil {
		t.Fatal("expected log tee to be installed")
	}
	defer tee.Close()

	log.Print("runtime log should reach server")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if stream.contains("agent-log", "runtime log should reach server") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected standard log to be streamed, got %+v", stream.payloads)
}

func TestShouldMirrorAgentOutput(t *testing.T) {
	cases := map[string]bool{
		"Finger":        true,
		"Active-Finger": true,
		"GoPoc":         true,
		"Domain-Bind":   true,
		"Web":           false,
	}

	for messageType, expected := range cases {
		if got := shouldMirrorAgentOutput(messageType); got != expected {
			t.Fatalf("unexpected mirror decision for %s: got %v want %v", messageType, got, expected)
		}
	}
}

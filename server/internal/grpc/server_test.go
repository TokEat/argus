package grpc

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"

	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/db"

	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"github.com/TokEat/argus/shared/proto/go/scanplan"
	"github.com/glebarez/sqlite"

	"google.golang.org/grpc/credentials"

	"google.golang.org/grpc/peer"

	"gorm.io/gorm"
)

const grpcReusableTestConfig = `{"Hunter":false,"Fofa":false,"Quake":false,"OnlyIPPort":false,"Subdomain":true,"SkipHostDiscovery":false,"NoICMPPing":false,"TCPPing":false,"NoHostBind":true,"NoDirSearch":true,"NoPoc":true,"GolangPoc":false,"DisableGeneralPoc":true,"PocNameForSearch":""}`

func TestAttestedAgentTagsCannotSpoofTransportTLS(t *testing.T) {
	plain := attestedAgentTags(context.Background(), map[string]string{
		"transport_tls": "verified",
		"zone":          "private-a",
	})
	if _, exists := plain["transport_tls"]; exists {
		t.Fatal("plaintext Agent was allowed to self-assert transport_tls")
	}
	if plain["zone"] != "private-a" {
		t.Fatalf("ordinary Agent tag was lost: %#v", plain)
	}

	tlsContext := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{
		State: tls.ConnectionState{Version: tls.VersionTLS13},
	}})
	attested := attestedAgentTags(tlsContext, map[string]string{"transport_tls": "spoofed"})
	if attested["transport_tls"] != "verified" {
		t.Fatalf("TLS transport was not server-attested: %#v", attested)
	}
}

func setupRegisterTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()))
	store, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := store.AutoMigrate(&db.SystemConfig{}, &db.Node{}, &db.CloudInstance{}, &db.Project{}, &db.RootTask{}, &db.TaskBatch{}, &db.SubTask{}, &db.TaskConfigRevision{}, &db.TenantQuota{}, &db.ScanObservation{}, &db.ScanCoverage{}, &db.ScanWorkClaim{}, &db.TaskCoverageLink{}, &db.ScanTimingEvent{}, &db.CredentialBundle{}, &db.CredentialFindingSecret{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	old := db.DB
	db.DB = store
	t.Cleanup(func() {
		db.DB = old
	})
	return store
}

func validStageObservationEvent() scanplan.StageObservationEvent {
	now := time.Now().UTC()
	return scanplan.StageObservationEvent{
		SchemaVersion: scanplan.SchemaVersion,
		EventID:       "event-a",
		AttemptID:     "attempt-coverage",
		AgentID:       "agent-coverage",
		Stage:         scanplan.StageHTTPProbe,
		Outcome:       scanplan.ObservationNegative,
		Targets:       []string{"https://example.test"},
		ConfigHash:    "config-a",
		RuleVersion:   "rules-a",
		StartedAt:     now.Add(-time.Second),
		FinishedAt:    now,
		ContentHash:   "content-a",
	}
}

func seedGRPCReusableURLCoverage(t *testing.T, store *gorm.DB, attempt db.SubTask, target, agentID string) {
	t.Helper()
	if err := store.Where(db.SubTask{ID: "source-attempt"}).Attrs(db.SubTask{
		TenantID: attempt.TenantID, ProjectID: attempt.ProjectID, Status: "Done",
	}).FirstOrCreate(&db.SubTask{}).Error; err != nil {
		t.Fatal(err)
	}
	scopeDigest := sha256.Sum256([]byte(`{}`))
	scopeHash := fmt.Sprintf("%x", scopeDigest)
	configHash := db.TaskConfigHash(attempt.Config, attempt.Priority, attempt.TimeoutSec, attempt.AgentSelector, attempt.AgentSelectorRules)
	now := time.Now().UTC()
	for _, stage := range []scanplan.Stage{scanplan.StageHTTPProbe, scanplan.StageFingerprint} {
		key := scanplan.WorkKey{
			TenantID: attempt.TenantID, ProjectID: attempt.ProjectID, NetworkZone: "agent:" + agentID,
			NormalizedTarget: target, Stage: stage, ScopeHash: scopeHash, ConfigHash: configHash, RuleVersion: attempt.RuleVersion,
		}
		workHash, err := key.Digest()
		if err != nil {
			t.Fatal(err)
		}
		coverage := db.ScanCoverage{
			SchemaVersion: scanplan.SchemaVersion, TenantID: attempt.TenantID, ProjectID: attempt.ProjectID,
			NetworkZone: key.NetworkZone, NormalizedTarget: target, Stage: string(stage), WorkKeyHash: workHash,
			ScopeHash: scopeHash, ConfigHash: configHash, RuleVersion: attempt.RuleVersion,
			Status: string(scanplan.CoverageComplete), Outcome: string(scanplan.ObservationNegative),
			StartedAt: now.Add(-time.Second), FinishedAt: now, SourceTaskID: "source-task",
			SourceBatchID: "source-batch", SourceAttemptID: "source-attempt", Revision: 1,
		}
		if err := store.Create(&coverage).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func seedGRPCPortResumeCoverage(t *testing.T, store *gorm.DB, attempt db.SubTask, target, agentID string) db.ScanCoverage {
	t.Helper()
	source := db.SubTask{ID: "source-resume-attempt", TenantID: attempt.TenantID, ProjectID: attempt.ProjectID, Status: "Done"}
	if err := store.Create(&source).Error; err != nil {
		t.Fatal(err)
	}
	scopeDigest := sha256.Sum256([]byte(`{}`))
	scopeHash := fmt.Sprintf("%x", scopeDigest)
	configHash := db.TaskConfigHash(attempt.Config, attempt.Priority, attempt.TimeoutSec, attempt.AgentSelector, attempt.AgentSelectorRules)
	networkZone := "agent:" + agentID
	workKey := scanplan.WorkKey{
		TenantID: attempt.TenantID, ProjectID: attempt.ProjectID, NetworkZone: networkZone,
		NormalizedTarget: target, Stage: scanplan.StagePortScan, ScopeHash: scopeHash,
		ConfigHash: configHash, RuleVersion: attempt.RuleVersion,
	}
	workHash, err := workKey.Digest()
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := scanplan.StageCheckpoint{
		SchemaVersion: scanplan.CheckpointSchemaVersion,
		Stage:         scanplan.StagePortScan,
		OpenPorts:     []string{target + ":443"},
	}
	checkpointJSON, err := checkpoint.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	checkpointDigest := sha256.Sum256(checkpointJSON)
	checkpointHash := fmt.Sprintf("%x", checkpointDigest)
	now := time.Now().UTC()
	observationContract := scanplan.Observation{
		SchemaVersion: scanplan.SchemaVersion, WorkKey: workKey, Outcome: scanplan.ObservationSuccess,
		ObservedAt: now, ContentHash: "content-v1", CheckpointHash: checkpointHash,
	}
	evidenceJSON, err := json.Marshal(observationContract)
	if err != nil {
		t.Fatal(err)
	}
	evidenceDigest := sha256.Sum256(evidenceJSON)
	evidenceHash := fmt.Sprintf("%x", evidenceDigest)
	observation := db.ScanObservation{
		SchemaVersion: scanplan.SchemaVersion, TenantID: attempt.TenantID, ProjectID: attempt.ProjectID,
		NetworkZone: networkZone, NormalizedTarget: target, Stage: string(scanplan.StagePortScan),
		WorkKeyHash: workHash, ScopeHash: scopeHash, ConfigHash: configHash, RuleVersion: attempt.RuleVersion,
		RootTaskID: "source-task", BatchID: "source-batch", AttemptID: source.ID, AgentID: "source-agent",
		Outcome: string(scanplan.ObservationSuccess), ContentHash: "content-v1", Checkpoint: string(checkpointJSON),
		CheckpointHash: checkpointHash, EvidenceHash: evidenceHash, ObservedAt: now,
	}
	if err := store.Create(&observation).Error; err != nil {
		t.Fatal(err)
	}
	validUntil := now.Add(time.Hour)
	coverage := db.ScanCoverage{
		SchemaVersion: scanplan.SchemaVersion, TenantID: attempt.TenantID, ProjectID: attempt.ProjectID,
		NetworkZone: networkZone, NormalizedTarget: target, Stage: string(scanplan.StagePortScan),
		WorkKeyHash: workHash, ScopeHash: scopeHash, ConfigHash: configHash, RuleVersion: attempt.RuleVersion,
		Status: string(scanplan.CoverageComplete), Outcome: string(scanplan.ObservationSuccess),
		StartedAt: now.Add(-time.Second), FinishedAt: now, ValidUntil: &validUntil,
		ObservationHash: evidenceHash, SourceObservationID: observation.ID,
		SourceTaskID: "source-task", SourceBatchID: "source-batch", SourceAttemptID: source.ID, Revision: 1,
	}
	if err := store.Create(&coverage).Error; err != nil {
		t.Fatal(err)
	}
	return coverage
}

func TestValidateStageObservationResultBindsStreamTaskID(t *testing.T) {
	event := validStageObservationEvent()
	payload, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	parsed, err := validateStageObservationResult(&pb.ScanResult{TaskId: event.AttemptID, PayloadType: scanplan.StageObservationPayloadType, Payload: payload})
	if err != nil || parsed.EventID != event.EventID {
		t.Fatalf("valid coverage event rejected: parsed=%+v err=%v", parsed, err)
	}
	if _, err := validateStageObservationResult(&pb.ScanResult{TaskId: "other-attempt", PayloadType: scanplan.StageObservationPayloadType, Payload: payload}); err == nil {
		t.Fatal("coverage event with mismatched stream task ID was accepted")
	}
}

func TestValidateStageObservationOwnershipRejectsAgentAndTargetSpoofing(t *testing.T) {
	store := setupRegisterTestDB(t)
	attempt := db.SubTask{
		ID: "attempt-coverage", TenantID: "tenant-a", ProjectID: "project-a", RootTaskID: "task-a", BatchID: "batch-a",
		AgentID: "agent-coverage", ChunkTargets: `["https://example.test"]`, Status: "Running",
	}
	if err := store.Create(&attempt).Error; err != nil {
		t.Fatalf("seed attempt: %v", err)
	}
	event := validStageObservationEvent()
	owned, err := validateStageObservationOwnership(event)
	if err != nil || owned.TenantID != "tenant-a" || owned.ProjectID != "project-a" {
		t.Fatalf("valid event ownership rejected: owned=%+v err=%v", owned, err)
	}
	foreignTarget := event
	foreignTarget.Targets = []string{"https://foreign.test"}
	if _, err := validateStageObservationOwnership(foreignTarget); err == nil {
		t.Fatal("coverage event outside assigned targets was accepted")
	}
	foreignAgent := event
	foreignAgent.AgentID = "agent-other"
	if _, err := validateStageObservationOwnership(foreignAgent); err == nil {
		t.Fatal("coverage event from an unassigned agent was accepted")
	}
}

func TestClaimTaskRespectsTenantRunningSubTaskQuota(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.TenantQuota{TenantID: "default", MaxRunningSubTasks: 1}).Error; err != nil {
		t.Fatalf("seed quota: %v", err)
	}
	if err := store.Create(&db.SubTask{ID: "already-running", TenantID: "default", Status: "Running"}).Error; err != nil {
		t.Fatalf("seed running subtask: %v", err)
	}
	if err := store.Create(&db.SubTask{ID: "queued-task", TenantID: "default", Status: "Dispatching"}).Error; err != nil {
		t.Fatalf("seed queued subtask: %v", err)
	}

	server := NewServer(50051)
	returned := 0
	server.SetClaimTaskHook(func(agentID string) (*pb.Task, string, error) {
		return &pb.Task{TaskId: "queued-task", Targets: []string{"https://example.com"}}, "msg-1", nil
	})
	server.SetReturnTaskHook(func(task *pb.Task, msgID string) error {
		returned++
		return nil
	})

	task, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{
		AgentId:   "agent-1",
		FreeSlots: 1,
	})
	if err != nil {
		t.Fatalf("claim task: %v", err)
	}
	if task.GetTaskId() != "" {
		t.Fatalf("expected quota-blocked claim to return empty task, got %+v", task)
	}
	if returned != 1 {
		t.Fatalf("expected quota-blocked task to be returned to queue once, got %d", returned)
	}
	var sub db.SubTask
	if err := store.First(&sub, "id = ?", "queued-task").Error; err != nil {
		t.Fatalf("load queued task: %v", err)
	}
	if sub.Status != "Dispatching" || sub.AgentID != "" {
		t.Fatalf("quota-blocked task should remain unclaimed, got %+v", sub)
	}
}

func TestClaimTaskDoesNotFetchForDrainingAgent(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.Node{AgentID: "agent-draining", TenantID: "default", Status: "Draining"}).Error; err != nil {
		t.Fatalf("seed draining node: %v", err)
	}

	server := NewServer(50051)
	fetched := 0
	server.SetClaimTaskHook(func(string) (*pb.Task, string, error) {
		fetched++
		return &pb.Task{TaskId: "must-not-fetch"}, "msg", nil
	})
	task, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-draining", FreeSlots: 1})
	if err != nil {
		t.Fatalf("ClaimTask draining agent: %v", err)
	}
	if task.GetTaskId() != "" || fetched != 0 {
		t.Fatalf("draining agent fetched task=%+v calls=%d", task, fetched)
	}
}

func TestClaimTaskReturnsFetchedMessageWhenAgentStartsDraining(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.Node{AgentID: "agent-draining-race", TenantID: "tenant-a", Status: "Alive"}).Error; err != nil {
		t.Fatalf("seed alive node: %v", err)
	}
	if err := store.Create(&db.SubTask{ID: "task-draining-race", TenantID: "tenant-a", Status: "Pending"}).Error; err != nil {
		t.Fatalf("seed pending subtask: %v", err)
	}

	server := NewServer(50051)
	returned := 0
	server.SetClaimTaskHook(func(string) (*pb.Task, string, error) {
		if err := store.Model(&db.Node{}).Where("agent_id = ?", "agent-draining-race").Update("status", "Draining").Error; err != nil {
			t.Fatalf("mark node draining: %v", err)
		}
		return &pb.Task{TaskId: "task-draining-race"}, "msg-race", nil
	})
	server.SetReturnTaskHook(func(task *pb.Task, msgID string) error {
		if task.TaskId != "task-draining-race" || msgID != "msg-race" {
			t.Fatalf("unexpected returned message: task=%+v msg=%s", task, msgID)
		}
		returned++
		return nil
	})

	task, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-draining-race", FreeSlots: 1})
	if err != nil {
		t.Fatalf("ClaimTask draining race: %v", err)
	}
	if task.GetTaskId() != "" || returned != 1 {
		t.Fatalf("draining race task=%+v returned=%d, want empty/1", task, returned)
	}
	var sub db.SubTask
	if err := store.First(&sub, "id = ?", "task-draining-race").Error; err != nil {
		t.Fatalf("reload pending subtask: %v", err)
	}
	if sub.Status != "Pending" || sub.AgentID != "" || sub.StreamMsgID != "" {
		t.Fatalf("draining race changed lease: %+v", sub)
	}
}

func TestClaimTaskDropsQueuedMessageWhenRootTaskPaused(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.RootTask{ID: "root-paused", TenantID: "default", Status: "Paused"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	if err := store.Create(&db.SubTask{ID: "queued-paused", TenantID: "default", RootTaskID: "root-paused", Status: "Pending"}).Error; err != nil {
		t.Fatalf("seed subtask: %v", err)
	}

	server := NewServer(50051)
	acked := 0
	returned := 0
	server.SetClaimTaskHook(func(agentID string) (*pb.Task, string, error) {
		if acked+returned > 0 {
			return nil, "", nil
		}
		return &pb.Task{TaskId: "queued-paused", Targets: []string{"https://example.com"}}, "msg-paused", nil
	})
	server.SetAckTaskHook(func(msgID string) error {
		if msgID == "msg-paused" {
			acked++
		}
		return nil
	})
	server.SetReturnTaskHook(func(task *pb.Task, msgID string) error {
		returned++
		return nil
	})

	task, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{
		AgentId:   "agent-1",
		FreeSlots: 1,
	})
	if err != nil {
		t.Fatalf("claim task: %v", err)
	}
	if task.GetTaskId() != "" {
		t.Fatalf("expected paused task claim to return empty task, got %+v", task)
	}
	if acked != 1 || returned != 0 {
		t.Fatalf("expected paused queue message to be acked once and not returned, acked=%d returned=%d", acked, returned)
	}
	var sub db.SubTask
	if err := store.First(&sub, "id = ?", "queued-paused").Error; err != nil {
		t.Fatalf("load queued task: %v", err)
	}
	if sub.Status != "Paused" || sub.AgentID != "" || sub.StreamMsgID != "" {
		t.Fatalf("expected queued task to be marked Paused and unassigned, got %+v", sub)
	}
}

func TestClaimTaskDropsDuplicateMessageForRunningSubTask(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.SubTask{
		ID:          "already-running",
		TenantID:    "default",
		Status:      "Running",
		AgentID:     "agent-existing",
		StreamMsgID: "msg-existing",
	}).Error; err != nil {
		t.Fatalf("seed running subtask: %v", err)
	}

	server := NewServer(50051)
	delivered := false
	acked := 0
	returned := 0
	server.SetClaimTaskHook(func(agentID string) (*pb.Task, string, error) {
		if delivered {
			return nil, "", nil
		}
		delivered = true
		return &pb.Task{TaskId: "already-running", Targets: []string{"https://example.com"}}, "msg-duplicate", nil
	})
	server.SetAckTaskHook(func(msgID string) error {
		if msgID == "msg-duplicate" {
			acked++
		}
		return nil
	})
	server.SetReturnTaskHook(func(task *pb.Task, msgID string) error {
		returned++
		return nil
	})

	task, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-new", FreeSlots: 1})
	if err != nil {
		t.Fatalf("claim task: %v", err)
	}
	if task.GetTaskId() != "" {
		t.Fatalf("duplicate running task should not be returned to agent, got %+v", task)
	}
	if acked != 1 || returned != 0 {
		t.Fatalf("duplicate running message should be acked, not requeued: acked=%d returned=%d", acked, returned)
	}

	var sub db.SubTask
	if err := store.First(&sub, "id = ?", "already-running").Error; err != nil {
		t.Fatalf("load running subtask: %v", err)
	}
	if sub.Status != "Running" || sub.AgentID != "agent-existing" || sub.StreamMsgID != "msg-existing" {
		t.Fatalf("duplicate message changed running assignment: %+v", sub)
	}
}

func TestClaimTaskReturnsErrorWhenRunningDuplicateCannotBeAcknowledged(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.SubTask{ID: "running-no-ack", TenantID: "default", Status: "Running"}).Error; err != nil {
		t.Fatalf("seed running subtask: %v", err)
	}

	server := NewServer(50051)
	server.SetClaimTaskHook(func(agentID string) (*pb.Task, string, error) {
		return &pb.Task{TaskId: "running-no-ack"}, "msg-running", nil
	})
	if _, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-1", FreeSlots: 1}); err == nil {
		t.Fatal("expected missing ACK hook to be reported")
	}
}

func TestClaimTaskRecordsAttemptStartAndBatchState(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.Node{AgentID: "agent-history", TenantID: "tenant-a", Status: "Alive", Capacity: 1}).Error; err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	root := db.RootTask{ID: "root-claim-history", TenantID: "tenant-a", Status: "Queued", TotalChunks: 1}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	attempt := db.SubTask{ID: "batch-claim-attempt-1", BatchID: "batch-claim", AttemptNo: 1, TenantID: root.TenantID, RootTaskID: root.ID, Status: "Pending", ChunkTargets: `["https://one.test"]`}
	if err := store.Create(&attempt).Error; err != nil {
		t.Fatalf("seed attempt: %v", err)
	}
	if err := store.Create(&db.TaskBatch{ID: attempt.BatchID, TenantID: root.TenantID, RootTaskID: root.ID, Sequence: 0, Status: "Pending", LatestAttemptID: attempt.ID, CurrentAttemptNo: 1, AttemptCount: 1}).Error; err != nil {
		t.Fatalf("seed batch: %v", err)
	}

	server := NewServer(50051)
	server.SetClaimTaskHook(func(string) (*pb.Task, string, error) {
		return &pb.Task{TaskId: attempt.ID, Targets: []string{"https://one.test"}}, "claim-history-msg", nil
	})
	server.SetReturnTaskHook(func(*pb.Task, string) error { return nil })
	claimed, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-history", FreeSlots: 1})
	if err != nil || claimed.GetTaskId() != attempt.ID {
		t.Fatalf("claim attempt = %+v err=%v", claimed, err)
	}
	if err := store.First(&attempt, "id = ?", attempt.ID).Error; err != nil {
		t.Fatalf("reload attempt: %v", err)
	}
	if attempt.Status != "Running" || attempt.AgentID != "agent-history" || attempt.StartedAt == nil {
		t.Fatalf("claim did not record execution start: %+v", attempt)
	}
	var batch db.TaskBatch
	if err := store.First(&batch, "id = ?", attempt.BatchID).Error; err != nil {
		t.Fatalf("reload batch: %v", err)
	}
	if batch.Status != "Running" || batch.LatestAttemptID != attempt.ID {
		t.Fatalf("claim did not update batch state: %+v", batch)
	}
}

func TestClaimTaskCompletesFullyReusableCoverageWithoutAgentAssignment(t *testing.T) {
	store := setupRegisterTestDB(t)
	target := "https://reused.example.test"
	project := db.Project{ID: "project-reuse", TenantID: "tenant-reuse", Scope: `{}`}
	root := db.RootTask{ID: "root-reuse", TenantID: project.TenantID, ProjectID: project.ID, Status: "Queued", TotalChunks: 1, TotalTargets: 1}
	attempt := db.SubTask{
		ID: "attempt-reuse", TenantID: project.TenantID, ProjectID: project.ID, RootTaskID: root.ID,
		BatchID: "batch-reuse", AttemptNo: 1, Trigger: db.AttemptTriggerInitial, ChunkTargets: `[` + `"` + target + `"` + `]`,
		Status: "Pending", Config: grpcReusableTestConfig, Priority: 1, TimeoutSec: 60, ConfigVersion: 1,
		RuleVersion: "rules-v1", AgentSelector: `{}`, AgentSelectorRules: `{}`,
	}
	batch := db.TaskBatch{
		ID: attempt.BatchID, TenantID: attempt.TenantID, ProjectID: project.ID, RootTaskID: root.ID,
		Sequence: 0, Kind: "asset_scan", Targets: attempt.ChunkTargets, TargetCount: 1, Status: "Pending",
		ControlState: string(db.BatchControlActive), ConfigVersion: 1, RuleVersion: attempt.RuleVersion,
		LatestAttemptID: attempt.ID, CurrentAttemptNo: 1, AttemptCount: 1,
	}
	for _, record := range []interface{}{
		&project,
		&root,
		&db.Node{AgentID: "agent-reuse", TenantID: project.TenantID, Status: "Alive", Capacity: 1},
		&batch,
		&attempt,
	} {
		if err := store.Create(record).Error; err != nil {
			t.Fatalf("seed reuse claim: %v", err)
		}
	}
	seedGRPCReusableURLCoverage(t, store, attempt, target, "agent-reuse")

	server := NewServer(50051)
	delivered := false
	server.SetClaimTaskHook(func(string) (*pb.Task, string, error) {
		if delivered {
			return nil, "", nil
		}
		delivered = true
		return &pb.Task{TaskId: attempt.ID, Targets: []string{target}, Config: []byte(grpcReusableTestConfig)}, "reuse-msg", nil
	})
	acked := 0
	server.SetAckTaskHook(func(msgID string) error {
		if msgID != "reuse-msg" {
			t.Fatalf("unexpected ACK message %q", msgID)
		}
		acked++
		return nil
	})
	server.SetReturnTaskHook(func(*pb.Task, string) error {
		t.Fatal("fully reused work was returned to the queue")
		return nil
	})
	claimed, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-reuse", FreeSlots: 1})
	if err != nil || claimed.GetTaskId() != "" || acked != 1 {
		t.Fatalf("fully reused claim=%+v acked=%d err=%v", claimed, acked, err)
	}
	if err := store.First(&attempt, "id = ?", attempt.ID).Error; err != nil {
		t.Fatal(err)
	}
	if db.CanonicalAttemptState(attempt.Status) != db.AttemptStateCompleted || attempt.AgentID != "" || attempt.StartedAt != nil {
		t.Fatalf("reused attempt acquired an Agent lease: %+v", attempt)
	}
	if err := store.First(&batch, "id = ?", batch.ID).Error; err != nil {
		t.Fatal(err)
	}
	if db.CanonicalAttemptState(batch.Status) != db.AttemptStateCompleted || batch.TargetCount != 1 {
		t.Fatalf("reused batch state=%+v", batch)
	}
	if err := store.First(&root, "id = ?", root.ID).Error; err != nil {
		t.Fatal(err)
	}
	if db.CanonicalTaskState(root.Status) != db.TaskStateCompleted || root.CompletedChunks != 1 || root.CompletedTargets != 1 {
		t.Fatalf("reused root progress=%+v", root)
	}
	var node db.Node
	if err := store.First(&node, "agent_id = ?", "agent-reuse").Error; err != nil {
		t.Fatal(err)
	}
	if node.RunningTasks != 0 {
		t.Fatalf("reused work consumed Agent capacity: %+v", node)
	}
	var linkCount int64
	store.Model(&db.TaskCoverageLink{}).Where("attempt_id = ? AND link_type = ?", attempt.ID, "reused").Count(&linkCount)
	if linkCount != 2 {
		t.Fatalf("reused link count=%d, want 2", linkCount)
	}
}

func TestClaimTaskCommitsPartialReuseWithAgentLease(t *testing.T) {
	store := setupRegisterTestDB(t)
	covered := "https://covered.example.test"
	remaining := "https://remaining.example.test"
	targetJSON, _ := json.Marshal([]string{covered, remaining})
	project := db.Project{ID: "project-partial-reuse", TenantID: "tenant-partial-reuse", Scope: `{}`}
	root := db.RootTask{ID: "root-partial-reuse", TenantID: project.TenantID, ProjectID: project.ID, Status: "Queued", TotalChunks: 1, TotalTargets: 2}
	attempt := db.SubTask{
		ID: "attempt-partial-reuse", TenantID: project.TenantID, ProjectID: project.ID, RootTaskID: root.ID,
		BatchID: "batch-partial-reuse", AttemptNo: 1, Trigger: db.AttemptTriggerInitial, ChunkTargets: string(targetJSON),
		Status: "Pending", Config: grpcReusableTestConfig, Priority: 1, TimeoutSec: 60, ConfigVersion: 1,
		RuleVersion: "rules-v1", AgentSelector: `{}`, AgentSelectorRules: `{}`,
	}
	batch := db.TaskBatch{
		ID: attempt.BatchID, TenantID: attempt.TenantID, ProjectID: project.ID, RootTaskID: root.ID,
		Sequence: 0, Kind: "asset_scan", Targets: attempt.ChunkTargets, TargetCount: 2, Status: "Pending",
		ControlState: string(db.BatchControlActive), ConfigVersion: 1, RuleVersion: attempt.RuleVersion,
		LatestAttemptID: attempt.ID, CurrentAttemptNo: 1, AttemptCount: 1,
	}
	for _, record := range []interface{}{
		&project,
		&root,
		&db.Node{AgentID: "agent-partial-reuse", TenantID: project.TenantID, Status: "Alive", Capacity: 1},
		&batch,
		&attempt,
	} {
		if err := store.Create(record).Error; err != nil {
			t.Fatalf("seed partial reuse claim: %v", err)
		}
	}
	seedGRPCReusableURLCoverage(t, store, attempt, covered, "agent-partial-reuse")

	server := NewServer(50051)
	server.SetClaimTaskHook(func(string) (*pb.Task, string, error) {
		return &pb.Task{TaskId: attempt.ID, Targets: []string{covered, remaining}, Config: []byte(grpcReusableTestConfig)}, "partial-reuse-msg", nil
	})
	server.SetAckTaskHook(func(string) error {
		t.Fatal("running partial reuse was acknowledged before completion")
		return nil
	})
	server.SetReturnTaskHook(func(*pb.Task, string) error {
		t.Fatal("partial reuse was returned instead of leased")
		return nil
	})
	claimed, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-partial-reuse", FreeSlots: 1})
	if err != nil || claimed.GetTaskId() != attempt.ID || len(claimed.Targets) != 1 || claimed.Targets[0] != remaining {
		t.Fatalf("partial reused claim=%+v err=%v", claimed, err)
	}
	if err := store.First(&attempt, "id = ?", attempt.ID).Error; err != nil {
		t.Fatal(err)
	}
	if db.CanonicalAttemptState(attempt.Status) != db.AttemptStateRunning || attempt.AgentID != "agent-partial-reuse" || attempt.ChunkTargets != `["https://remaining.example.test"]` {
		t.Fatalf("partial reuse was not committed with the Agent lease: %+v", attempt)
	}
	if err := store.First(&batch, "id = ?", batch.ID).Error; err != nil {
		t.Fatal(err)
	}
	if db.CanonicalAttemptState(batch.Status) != db.AttemptStateRunning || batch.TargetCount != 2 || batch.Targets != string(targetJSON) {
		t.Fatalf("partial reuse changed stable batch scope: %+v", batch)
	}
	var linkCount int64
	store.Model(&db.TaskCoverageLink{}).Where("attempt_id = ? AND link_type = ?", attempt.ID, "reused").Count(&linkCount)
	if linkCount != 2 {
		t.Fatalf("partial reused link count=%d, want 2", linkCount)
	}
	var node db.Node
	if err := store.First(&node, "agent_id = ?", "agent-partial-reuse").Error; err != nil {
		t.Fatal(err)
	}
	if node.RunningTasks != 1 {
		t.Fatalf("partial reuse did not consume exactly one Agent slot: %+v", node)
	}
}

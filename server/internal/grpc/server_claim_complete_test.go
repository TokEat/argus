package grpc

import (
	"context"
	"crypto/sha256"

	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/server/internal/scheduler"
	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"github.com/TokEat/argus/shared/proto/go/scanplan"

	"google.golang.org/grpc/codes"

	"google.golang.org/grpc/status"
)

func TestClaimTaskAppliesResumeOnlyForCompatibleAgent(t *testing.T) {
	for _, test := range []struct {
		name        string
		version     string
		ruleVersion string
		wantResume  bool
	}{
		{name: "checkpoint capable", version: "v2.6.0", ruleVersion: "rules-v1", wantResume: true},
		{name: "legacy full scan", version: "v2.5.9", ruleVersion: "rules-v1", wantResume: false},
		{name: "rule drift full scan", version: "v2.6.0", ruleVersion: "rules-v2", wantResume: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := setupRegisterTestDB(t)
			target := "10.0.0.10"
			project := db.Project{ID: "project-resume", TenantID: "tenant-resume", Scope: `{}`}
			root := db.RootTask{ID: "root-resume", TenantID: project.TenantID, ProjectID: project.ID, Status: "Queued", TotalChunks: 1, TotalTargets: 1}
			attempt := db.SubTask{
				ID: "attempt-resume", TenantID: project.TenantID, ProjectID: project.ID, RootTaskID: root.ID,
				BatchID: "batch-resume", AttemptNo: 1, Trigger: db.AttemptTriggerInitial, ChunkTargets: `[` + `"` + target + `"` + `]`,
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
				&project, &root,
				&db.Node{AgentID: "agent-resume", TenantID: project.TenantID, Status: "Alive", Capacity: 1, Version: test.version, RuleVersion: test.ruleVersion},
				&batch, &attempt,
			} {
				if err := store.Create(record).Error; err != nil {
					t.Fatal(err)
				}
			}
			seedGRPCPortResumeCoverage(t, store, attempt, target, "agent-resume")

			server := NewServer(50051)
			server.SetClaimTaskHook(func(string) (*pb.Task, string, error) {
				return &pb.Task{TaskId: attempt.ID, Targets: []string{target}, Config: []byte(grpcReusableTestConfig)}, "resume-msg", nil
			})
			server.SetAckTaskHook(func(string) error { return nil })
			server.SetReturnTaskHook(func(*pb.Task, string) error {
				t.Fatal("stable resume evidence was unexpectedly returned")
				return nil
			})
			claimed, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-resume", FreeSlots: 1})
			if err != nil || claimed.GetTaskId() != attempt.ID {
				t.Fatalf("claim=%+v err=%v", claimed, err)
			}
			var envelope struct {
				ResumePlan            *scanplan.ResumePlan
				ResumePlanHash        string
				ObservationConfigHash string
			}
			if err := json.Unmarshal(claimed.Config, &envelope); err != nil {
				t.Fatal(err)
			}
			var resumeLinks int64
			store.Model(&db.TaskCoverageLink{}).Where("attempt_id = ? AND link_type = ? AND reason LIKE ?", attempt.ID, "reused", "resume_plan:%").Count(&resumeLinks)
			if test.wantResume {
				baseDigest := sha256.Sum256([]byte(attempt.Config))
				if envelope.ResumePlan == nil || envelope.ResumePlan.StartStage != scanplan.StageProtocolIdentify ||
					envelope.ResumePlanHash == "" || envelope.ObservationConfigHash != fmt.Sprintf("%x", baseDigest) || resumeLinks != 1 {
					t.Fatalf("compatible Agent did not receive atomic resume plan: envelope=%+v links=%d", envelope, resumeLinks)
				}
			} else if envelope.ResumePlan != nil || envelope.ResumePlanHash != "" || envelope.ObservationConfigHash != "" || resumeLinks != 0 {
				t.Fatalf("legacy Agent received resume state: envelope=%+v links=%d", envelope, resumeLinks)
			}
		})
	}
}

func TestClaimTaskAttachesDuplicateWorkAndCompletionRequeuesWaiter(t *testing.T) {
	store := setupRegisterTestDB(t)
	target := "https://in-flight.example.test"
	project := db.Project{ID: "project-in-flight", TenantID: "tenant-in-flight", Scope: `{}`, Status: "active"}
	if err := store.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Create(&db.Node{AgentID: "agent-in-flight", TenantID: project.TenantID, Status: "Alive", Capacity: 2}).Error; err != nil {
		t.Fatal(err)
	}
	makeAttempt := func(suffix string) db.SubTask {
		rootID := "root-in-flight-" + suffix
		batchID := "batch-in-flight-" + suffix
		attempt := db.SubTask{
			ID: "attempt-in-flight-" + suffix, TenantID: project.TenantID, ProjectID: project.ID,
			RootTaskID: rootID, BatchID: batchID, AttemptNo: 1, Trigger: db.AttemptTriggerInitial,
			ChunkTargets: `[` + `"` + target + `"` + `]`, Status: "Pending", Config: grpcReusableTestConfig,
			Priority: 1, TimeoutSec: 60, ConfigVersion: 1, RuleVersion: "rules-v1",
			AgentSelector: `{}`, AgentSelectorRules: `{}`,
		}
		if err := store.Create(&db.RootTask{
			ID: rootID, TenantID: project.TenantID, ProjectID: project.ID, Status: "Queued", TotalChunks: 1, TotalTargets: 1,
		}).Error; err != nil {
			t.Fatal(err)
		}
		if err := store.Create(&db.TaskBatch{
			ID: batchID, TenantID: project.TenantID, ProjectID: project.ID, RootTaskID: rootID,
			Sequence: 0, Kind: "asset_scan", Targets: attempt.ChunkTargets, TargetCount: 1, Status: "Pending",
			ControlState: string(db.BatchControlActive), ConfigVersion: 1, RuleVersion: attempt.RuleVersion,
			LatestAttemptID: attempt.ID, CurrentAttemptNo: 1, AttemptCount: 1,
		}).Error; err != nil {
			t.Fatal(err)
		}
		if err := store.Create(&attempt).Error; err != nil {
			t.Fatal(err)
		}
		return attempt
	}
	owner := makeAttempt("owner")
	waiter := makeAttempt("waiter")
	deliveries := []struct {
		attempt db.SubTask
		msgID   string
	}{{owner, "owner-message"}, {waiter, "waiter-message"}}
	deliveryIndex := 0
	acked := make(map[string]int)
	requeued := make([]*pb.Task, 0, 1)

	server := NewServer(50051)
	server.SetClaimTaskHook(func(string) (*pb.Task, string, error) {
		if deliveryIndex >= len(deliveries) {
			return nil, "", nil
		}
		delivery := deliveries[deliveryIndex]
		deliveryIndex++
		return &pb.Task{TaskId: delivery.attempt.ID, Targets: []string{target}, Config: []byte(grpcReusableTestConfig), Priority: int32(delivery.attempt.Priority)}, delivery.msgID, nil
	})
	server.SetAckTaskHook(func(msgID string) error {
		acked[msgID]++
		return nil
	})
	server.SetReturnTaskHook(func(task *pb.Task, msgID string) error {
		t.Fatalf("in-flight work was returned: task=%s message=%s", task.TaskId, msgID)
		return nil
	})
	server.SetRequeueTaskHook(func(task *pb.Task) error {
		requeued = append(requeued, task)
		return nil
	})

	claimed, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-in-flight", FreeSlots: 2})
	if err != nil || claimed.GetTaskId() != owner.ID {
		t.Fatalf("owner claim=%+v err=%v", claimed, err)
	}
	duplicate, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-in-flight", FreeSlots: 1})
	if err != nil || duplicate.GetTaskId() != "" || acked["waiter-message"] != 1 {
		t.Fatalf("duplicate claim=%+v acked=%v err=%v", duplicate, acked, err)
	}
	var parked db.SubTask
	if err := store.First(&parked, "id = ?", waiter.ID).Error; err != nil {
		t.Fatal(err)
	}
	if parked.Status != "Pending" || parked.AgentID != "" || !strings.HasPrefix(parked.StreamMsgID, "workclaim:") {
		t.Fatalf("duplicate work acquired Agent capacity: %+v", parked)
	}
	var node db.Node
	if err := store.First(&node, "agent_id = ?", "agent-in-flight").Error; err != nil {
		t.Fatal(err)
	}
	if node.RunningTasks != 1 {
		t.Fatalf("duplicate work changed Agent running count: %+v", node)
	}
	var claimCount, waiterLinkCount int64
	store.Model(&db.ScanWorkClaim{}).Count(&claimCount)
	store.Model(&db.TaskCoverageLink{}).Where("attempt_id = ? AND link_type = ?", waiter.ID, "in_flight").Count(&waiterLinkCount)
	if claimCount != 1 || waiterLinkCount != 1 {
		t.Fatalf("claim/link count=%d/%d, want 1/1", claimCount, waiterLinkCount)
	}

	ack, err := server.TaskComplete(context.Background(), &pb.TaskCompleteReq{
		TaskId: owner.ID, AgentId: "agent-in-flight", Status: "DONE",
	})
	if err != nil || !ack.Success || len(requeued) != 1 || requeued[0].TaskId != waiter.ID || requeued[0].Priority != int32(waiter.Priority) {
		t.Fatalf("completion ack=%+v requeued=%+v err=%v", ack, requeued, err)
	}
	if acked["owner-message"] != 1 {
		t.Fatalf("owner queue message was not ACKed: %v", acked)
	}
	if err := store.First(&parked, "id = ?", waiter.ID).Error; err != nil {
		t.Fatal(err)
	}
	if parked.Status != "Pending" || parked.StreamMsgID != retryQueuedMarker {
		t.Fatalf("resolved waiter was not queued: %+v", parked)
	}
	if err := store.First(&node, "agent_id = ?", "agent-in-flight").Error; err != nil {
		t.Fatal(err)
	}
	if node.RunningTasks != 0 {
		t.Fatalf("completed owner did not release Agent capacity: %+v", node)
	}
}

func TestClaimTaskReturnsRiskValidationForIncompatibleAgent(t *testing.T) {
	for _, test := range []struct {
		name        string
		version     string
		ruleVersion string
	}{
		{name: "old agent", version: "v2.3.0", ruleVersion: "rules-v2"},
		{name: "stale rules", version: "v2.4.0", ruleVersion: "rules-v1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := setupRegisterTestDB(t)
			if err := store.Create(&db.Node{AgentID: "agent-risk", TenantID: "default", Status: "Alive", Version: test.version, RuleVersion: test.ruleVersion}).Error; err != nil {
				t.Fatal(err)
			}
			attempt := db.SubTask{ID: "risk-attempt", TenantID: "default", Status: "Dispatching", RuleVersion: "rules-v2"}
			if err := store.Create(&attempt).Error; err != nil {
				t.Fatal(err)
			}
			server := NewServer(50051)
			server.SetClaimTaskHook(func(string) (*pb.Task, string, error) {
				return &pb.Task{TaskId: attempt.ID, Config: []byte(`{"ExecutionMode":"risk_validation"}`)}, "risk-msg", nil
			})
			returned := 0
			server.SetReturnTaskHook(func(*pb.Task, string) error { returned++; return nil })
			claimed, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-risk", FreeSlots: 1})
			if err != nil || claimed.GetTaskId() != "" || returned != 1 {
				t.Fatalf("incompatible risk claim=%+v returned=%d err=%v", claimed, returned, err)
			}
			if err := store.First(&attempt, "id = ?", attempt.ID).Error; err != nil {
				t.Fatal(err)
			}
			if attempt.Status != "Dispatching" || attempt.AgentID != "" {
				t.Fatalf("incompatible Agent acquired risk attempt: %+v", attempt)
			}
		})
	}
}

func TestAgentSupportsRiskValidation(t *testing.T) {
	for version, want := range map[string]bool{
		"v2.3.9": false,
		"v2.4.0": true,
		"2.5.1":  true,
		"v3.0.0": true,
		"v2.4":   false,
		"latest": false,
	} {
		if got := agentSupportsRiskValidation(version); got != want {
			t.Fatalf("agentSupportsRiskValidation(%q)=%v want=%v", version, got, want)
		}
	}
}

func TestClaimTaskRejectsCredentialValidationWhenTLSCapabilityIsOnlyRequestSupplied(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.Node{
		AgentID: "agent-credential", TenantID: "default", Status: "Alive",
		Tags: `{"credential_validation":"v1"}`,
	}).Error; err != nil {
		t.Fatal(err)
	}
	attempt := db.SubTask{ID: "credential-attempt", TenantID: "default", Status: "Dispatching"}
	if err := store.Create(&attempt).Error; err != nil {
		t.Fatal(err)
	}
	server := NewServer(50051)
	server.SetClaimTaskHook(func(string) (*pb.Task, string, error) {
		return &pb.Task{TaskId: attempt.ID, Config: []byte(`{"ExecutionMode":"credential_validation"}`)}, "credential-msg", nil
	})
	returned := 0
	server.SetReturnTaskHook(func(*pb.Task, string) error { returned++; return nil })
	claimed, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{
		AgentId: "agent-credential", FreeSlots: 1,
		Tags: map[string]string{"credential_validation": "v1", "transport_tls": "verified"},
	})
	if status.Code(err) != codes.FailedPrecondition || claimed.GetTaskId() != "" || returned != 1 {
		t.Fatalf("credential claim=%+v returned=%d err=%v", claimed, returned, err)
	}
	if err := store.First(&attempt, "id = ?", attempt.ID).Error; err != nil {
		t.Fatal(err)
	}
	if attempt.Status != "Dispatching" || attempt.AgentID != "" {
		t.Fatalf("plaintext Agent acquired credential attempt: %+v", attempt)
	}
}

func TestAgentSupportsCredentialValidationRequiresAttestedTLS(t *testing.T) {
	for tags, want := range map[string]bool{
		`{"credential_validation":"v1","transport_tls":"verified"}`: true,
		`{"credential_validation":"v1"}`:                            false,
		`{"transport_tls":"verified"}`:                              false,
		`{"credential_validation":"v1","transport_tls":"spoofed"}`:  false,
		`not-json`: false,
	} {
		if got := agentSupportsCredentialValidation(tags); got != want {
			t.Fatalf("agentSupportsCredentialValidation(%q)=%v want=%v", tags, got, want)
		}
	}
}

func TestSYNCapabilityUsesRegisteredTagsAndStructuredConfig(t *testing.T) {
	if !taskRequestsSYN(&pb.Task{Config: []byte(`{"PortScanType":"syn"}`)}) {
		t.Fatal("structured SYN task was not detected")
	}
	if taskRequestsSYN(&pb.Task{Config: []byte(`{"PortScanType":"tcp"}`)}) || taskRequestsSYN(&pb.Task{Config: []byte(`not-json`)}) {
		t.Fatal("non-SYN task was treated as SYN")
	}
	if !agentHasCapabilities(`{"scan_syn":"v1"}`, "scan_syn") {
		t.Fatal("registered scan_syn capability was rejected")
	}
	if agentHasCapabilities(`{"scan_syn":"true"}`, "scan_syn") || agentHasCapabilities(`not-json`, "scan_syn") {
		t.Fatal("invalid scan_syn capability was accepted")
	}
}

func TestAgentSupportsCheckpointResume(t *testing.T) {
	for version, want := range map[string]bool{
		"v2.5.9": false,
		"v2.6.0": true,
		"2.6.1":  true,
		"v3.0.0": true,
		"v2.6":   false,
		"latest": false,
	} {
		if got := agentSupportsCheckpointResume(version); got != want {
			t.Fatalf("agentSupportsCheckpointResume(%q)=%v want=%v", version, got, want)
		}
	}
}

func TestClaimTaskRejectsUnconfirmedPocExecutionBeforeAgentAssignment(t *testing.T) {
	store := setupRegisterTestDB(t)
	attempt := db.SubTask{ID: "ordinary-poc-attempt", TenantID: "default", Status: "Dispatching"}
	if err := store.Create(&attempt).Error; err != nil {
		t.Fatal(err)
	}
	server := NewServer(50051)
	delivered := false
	server.SetClaimTaskHook(func(string) (*pb.Task, string, error) {
		if delivered {
			return nil, "", nil
		}
		delivered = true
		return &pb.Task{TaskId: attempt.ID, Config: []byte(`{"NoPoc":false,"GolangPoc":true}`)}, "ordinary-poc-msg", nil
	})
	acked := 0
	server.SetAckTaskHook(func(string) error { acked++; return nil })
	claimed, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "legacy-agent", FreeSlots: 1})
	if err != nil || claimed.GetTaskId() != "" || acked != 1 {
		t.Fatalf("unconfirmed POC claim=%+v acked=%d err=%v", claimed, acked, err)
	}
	if err := store.First(&attempt, "id = ?", attempt.ID).Error; err != nil {
		t.Fatal(err)
	}
	if attempt.Status != "Failed" || attempt.AgentID != "" || !strings.Contains(attempt.FailureReason, "risk-validation") {
		t.Fatalf("unsafe ordinary POC task was not failed closed: %+v", attempt)
	}
}

func TestTaskRequestsUnconfirmedPOC(t *testing.T) {
	for _, test := range []struct {
		config string
		want   bool
	}{
		{config: `{}`, want: false},
		{config: `{"NoPoc":true,"GolangPoc":false,"DisableGeneralPoc":true}`, want: false},
		{config: `{"NoPoc":false}`, want: true},
		{config: `{"PocNameForSearch":"nginx"}`, want: true},
		{config: `{"ExecutionMode":"risk_validation","NoPoc":false}`, want: false},
	} {
		if got := taskRequestsUnconfirmedPOC(&pb.Task{Config: []byte(test.config)}); got != test.want {
			t.Fatalf("taskRequestsUnconfirmedPOC(%s)=%v want=%v", test.config, got, test.want)
		}
	}
}

func TestClaimTaskReturnsUnknownStatusMessageToQueue(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.SubTask{ID: "future-status", TenantID: "default", Status: "Retrying"}).Error; err != nil {
		t.Fatalf("seed future-status subtask: %v", err)
	}

	server := NewServer(50051)
	claimCalls := 0
	acked := 0
	returned := 0
	server.SetClaimTaskHook(func(agentID string) (*pb.Task, string, error) {
		claimCalls++
		return &pb.Task{TaskId: "future-status"}, "msg-future", nil
	})
	server.SetAckTaskHook(func(msgID string) error {
		acked++
		return nil
	})
	server.SetReturnTaskHook(func(task *pb.Task, msgID string) error {
		returned++
		return nil
	})

	task, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-1", FreeSlots: 1})
	if err != nil {
		t.Fatalf("claim unknown-status task: %v", err)
	}
	if task.GetTaskId() != "" || acked != 0 || returned != 1 || claimCalls != 1 {
		t.Fatalf("unknown status must be returned once and end claim: task=%+v acked=%d returned=%d claims=%d", task, acked, returned, claimCalls)
	}
}

func TestClaimTaskReturnsErrorWhenUnknownStatusCannotBeRequeued(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.SubTask{ID: "unknown-requeue-fail", TenantID: "default", Status: "Retrying"}).Error; err != nil {
		t.Fatalf("seed unknown-status subtask: %v", err)
	}

	server := NewServer(50051)
	server.SetClaimTaskHook(func(agentID string) (*pb.Task, string, error) {
		return &pb.Task{TaskId: "unknown-requeue-fail"}, "msg-unknown", nil
	})
	server.SetReturnTaskHook(func(task *pb.Task, msgID string) error {
		return errors.New("injected requeue failure")
	})

	if _, err := server.ClaimTask(context.Background(), &pb.ClaimTaskReq{AgentId: "agent-1", FreeSlots: 1}); err == nil {
		t.Fatal("expected unknown-status requeue failure to be returned")
	}
}

func TestTaskCompleteDoesNotRetryCancelledRootTask(t *testing.T) {
	store := setupRegisterTestDB(t)
	root := db.RootTask{ID: "root-cancelled-complete", TenantID: "default", Status: "Cancelled", TotalChunks: 1}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed cancelled root: %v", err)
	}
	sub := db.SubTask{
		ID:           "sub-cancelled-complete",
		TenantID:     "default",
		RootTaskID:   root.ID,
		Status:       "Running",
		AgentID:      "agent-1",
		ChunkTargets: `["https://one.test"]`,
		MaxRetry:     3,
	}
	if err := store.Create(&sub).Error; err != nil {
		t.Fatalf("seed running subtask: %v", err)
	}

	server := NewServer(50051)
	queue := scheduler.NewTaskQueue("")
	defer queue.Close()
	server.SetRequeueTaskHook(func(task *pb.Task) error {
		return queue.PushTaskToFront(context.Background(), task)
	})
	ack, err := server.TaskComplete(context.Background(), &pb.TaskCompleteReq{
		TaskId:       sub.ID,
		AgentId:      "agent-1",
		Status:       "FAILED",
		ErrorMessage: "dial refused",
	})
	if err != nil {
		t.Fatalf("TaskComplete: %v", err)
	}
	if !ack.Success {
		t.Fatalf("TaskComplete ack failed: %+v", ack)
	}
	if depth := queue.QueueDepth(context.Background())["memory"]; depth != 0 {
		t.Fatalf("cancelled root task queue depth = %d, want 0", depth)
	}
	var got db.SubTask
	if err := store.First(&got, "id = ?", sub.ID).Error; err != nil {
		t.Fatalf("reload subtask: %v", err)
	}
	if got.Status != "FAILED" || got.AgentID != "agent-1" || got.FinishedAt == nil || got.FailureReason != "dial refused" {
		t.Fatalf("cancelled root completion evidence mismatch: %+v", got)
	}
	var gotRoot db.RootTask
	if err := store.First(&gotRoot, "id = ?", root.ID).Error; err != nil {
		t.Fatalf("reload root task: %v", err)
	}
	if gotRoot.Status != "Cancelled" {
		t.Fatalf("cancelled root status = %s, want Cancelled", gotRoot.Status)
	}
}

func TestTaskCompleteSettlesCancelPendingWithoutRetry(t *testing.T) {
	store := setupRegisterTestDB(t)
	root := db.RootTask{ID: "root-cancel-pending", TenantID: "default", Status: "Running", TotalChunks: 1}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	sub := db.SubTask{
		ID:           "sub-cancel-pending",
		TenantID:     "default",
		RootTaskID:   root.ID,
		Status:       "CancelPending",
		AgentID:      "agent-1",
		ChunkTargets: `["https://one.test","https://two.test"]`,
		MaxRetry:     3,
	}
	if err := store.Create(&sub).Error; err != nil {
		t.Fatalf("seed subtask: %v", err)
	}

	server := NewServer(50051)
	queue := scheduler.NewTaskQueue("")
	defer queue.Close()
	server.SetRequeueTaskHook(func(task *pb.Task) error {
		return queue.PushTaskToFront(context.Background(), task)
	})
	if _, err := server.TaskComplete(context.Background(), &pb.TaskCompleteReq{
		TaskId: sub.ID, AgentId: sub.AgentID, Status: "FAILED",
	}); err != nil {
		t.Fatalf("TaskComplete: %v", err)
	}
	if depth := queue.QueueDepth(context.Background())["memory"]; depth != 0 {
		t.Fatalf("cancel-pending task queue depth = %d, want 0", depth)
	}
	var got db.SubTask
	if err := store.First(&got, "id = ?", sub.ID).Error; err != nil {
		t.Fatalf("reload subtask: %v", err)
	}
	if got.Status != "CANCELLED" || got.AgentID != "agent-1" || got.FinishedAt == nil {
		t.Fatalf("cancel-pending completion evidence mismatch: %+v", got)
	}
}

func TestTaskCompleteFailureDoesNotRetryPausedBatch(t *testing.T) {
	store := setupRegisterTestDB(t)
	root := db.RootTask{ID: "root-paused-batch-complete", TenantID: "default", Status: "Running", TotalChunks: 1, TotalTargets: 2}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	sub := db.SubTask{
		ID: "batch-paused-complete-attempt-1", BatchID: "batch-paused-complete", AttemptNo: 1,
		TenantID: "default", RootTaskID: root.ID, Status: "Running", AgentID: "agent-1",
		ChunkTargets: `["https://one.test","https://two.test"]`, MaxRetry: 3,
	}
	batch := db.TaskBatch{
		ID: sub.BatchID, TenantID: "default", RootTaskID: root.ID, Sequence: 0,
		Targets: sub.ChunkTargets, TargetCount: 2, Status: "Running", ControlState: string(db.BatchControlPaused),
		LatestAttemptID: sub.ID, CurrentAttemptNo: 1, AttemptCount: 1,
	}
	if err := store.Create(&batch).Error; err != nil {
		t.Fatalf("seed batch: %v", err)
	}
	if err := store.Create(&sub).Error; err != nil {
		t.Fatalf("seed subtask: %v", err)
	}

	server := NewServer(50051)
	queue := scheduler.NewTaskQueue("")
	defer queue.Close()
	server.SetRequeueTaskHook(func(task *pb.Task) error {
		return queue.PushTaskToFront(context.Background(), task)
	})
	ack, err := server.TaskComplete(context.Background(), &pb.TaskCompleteReq{
		TaskId: sub.ID, AgentId: sub.AgentID, Status: "FAILED", ErrorMessage: "dial refused",
	})
	if err != nil || !ack.Success {
		t.Fatalf("TaskComplete ack=%+v err=%v", ack, err)
	}
	if depth := queue.QueueDepth(context.Background())["memory"]; depth != 0 {
		t.Fatalf("paused batch queued %d retries, want 0", depth)
	}
	var attempts int64
	store.Model(&db.SubTask{}).Where("batch_id = ?", batch.ID).Count(&attempts)
	if attempts != 1 {
		t.Fatalf("paused batch created %d attempts, want 1", attempts)
	}
	if err := store.First(&batch, "id = ?", batch.ID).Error; err != nil {
		t.Fatal(err)
	}
	if batch.Status != "FAILED" || db.CanonicalBatchControlState(batch.ControlState) != db.BatchControlPaused {
		t.Fatalf("paused batch completion state mismatch: %+v", batch)
	}
}

func TestTaskCompleteDuplicateFailureDoesNotSplitTwice(t *testing.T) {
	store := setupRegisterTestDB(t)
	root := db.RootTask{ID: "root-duplicate-complete", TenantID: "default", Status: "Running", TotalChunks: 1}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root: %v", err)
	}
	sub := db.SubTask{
		ID:           "sub-duplicate-complete",
		TenantID:     "default",
		RootTaskID:   root.ID,
		Status:       "Running",
		AgentID:      "agent-1",
		ChunkTargets: `["https://one.test","https://two.test"]`,
		MaxRetry:     3,
	}
	if err := store.Create(&sub).Error; err != nil {
		t.Fatalf("seed subtask: %v", err)
	}

	server := NewServer(50051)
	queue := scheduler.NewTaskQueue("")
	defer queue.Close()
	server.SetRequeueTaskHook(func(task *pb.Task) error {
		return queue.PushTaskToFront(context.Background(), task)
	})
	req := &pb.TaskCompleteReq{TaskId: sub.ID, AgentId: sub.AgentID, Status: "FAILED"}
	for i := 0; i < 2; i++ {
		if _, err := server.TaskComplete(context.Background(), req); err != nil {
			t.Fatalf("TaskComplete call %d: %v", i+1, err)
		}
	}
	if depth := queue.QueueDepth(context.Background())["memory"]; depth != 2 {
		t.Fatalf("duplicate completion queue depth = %d, want exactly first split pair", depth)
	}
	var count int64
	if err := store.Model(&db.SubTask{}).Where("root_task_id = ?", root.ID).Count(&count).Error; err != nil {
		t.Fatalf("count subtasks: %v", err)
	}
	if count != 3 {
		t.Fatalf("duplicate completion created %d attempts, want original plus first split pair", count)
	}
	var queued []db.SubTask
	if err := store.Where("root_task_id = ? AND status = ?", root.ID, "Pending").Find(&queued).Error; err != nil {
		t.Fatalf("load queued retries: %v", err)
	}
	if len(queued) != 2 {
		t.Fatalf("queued retry attempts = %d, want 2", len(queued))
	}
	for _, item := range queued {
		if item.Status != "Pending" || item.StreamMsgID != retryQueuedMarker {
			t.Fatalf("requeued subtask did not advance to Pending: %+v", item)
		}
	}
}

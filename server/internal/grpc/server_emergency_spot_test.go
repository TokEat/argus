package grpc

import (
	"context"

	"errors"

	"strings"
	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/db"

	pb "github.com/TokEat/argus/shared/proto/go/scan"

	"google.golang.org/grpc/codes"

	"google.golang.org/grpc/metadata"

	"google.golang.org/grpc/status"
	"gorm.io/gorm"
)

func seedEmergencyDumpAgent(t *testing.T, store *gorm.DB, agentID, tenantID, token string, spot bool, instanceStatus string) {
	t.Helper()
	expiresAt := time.Now().Add(time.Hour)
	if err := store.Create(&db.Node{
		AgentID:        agentID,
		TenantID:       tenantID,
		Status:         "Alive",
		Token:          token,
		TokenExpiresAt: &expiresAt,
		RunningTasks:   1,
	}).Error; err != nil {
		t.Fatalf("seed emergency node: %v", err)
	}
	if err := store.Create(&db.CloudInstance{
		ID:       "cloud-" + agentID,
		AgentID:  agentID,
		TenantID: tenantID,
		Spot:     spot,
		Status:   instanceStatus,
	}).Error; err != nil {
		t.Fatalf("seed emergency cloud instance: %v", err)
	}
}

func emergencyDumpContext(token string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-agent-token", token))
}

func TestEmergencyDumpRejectsInvalidAgentSession(t *testing.T) {
	store := setupRegisterTestDB(t)
	seedEmergencyDumpAgent(t, store, "agent-spot", "tenant-a", "valid-token", true, db.CloudStatusRunning)

	_, err := NewServer(50051).EmergencyDump(emergencyDumpContext("wrong-token"), &pb.EmergencyReq{AgentId: "agent-spot"})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("EmergencyDump invalid token error = %v, want Unauthenticated", err)
	}
}

func TestEmergencyDumpRejectsNonSpotOrCrossTenantInstance(t *testing.T) {
	t.Run("non spot", func(t *testing.T) {
		store := setupRegisterTestDB(t)
		seedEmergencyDumpAgent(t, store, "agent-non-spot", "tenant-a", "token", false, db.CloudStatusRunning)
		_, err := NewServer(50051).EmergencyDump(emergencyDumpContext("token"), &pb.EmergencyReq{AgentId: "agent-non-spot"})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("EmergencyDump non-spot error = %v, want FailedPrecondition", err)
		}
	})

	t.Run("cross tenant", func(t *testing.T) {
		store := setupRegisterTestDB(t)
		expiresAt := time.Now().Add(time.Hour)
		if err := store.Create(&db.Node{AgentID: "agent-cross", TenantID: "tenant-a", Status: "Alive", Token: "token", TokenExpiresAt: &expiresAt}).Error; err != nil {
			t.Fatalf("seed cross-tenant node: %v", err)
		}
		if err := store.Create(&db.CloudInstance{ID: "cloud-cross", AgentID: "agent-cross", TenantID: "tenant-b", Spot: true, Status: db.CloudStatusRunning}).Error; err != nil {
			t.Fatalf("seed cross-tenant instance: %v", err)
		}
		_, err := NewServer(50051).EmergencyDump(emergencyDumpContext("token"), &pb.EmergencyReq{AgentId: "agent-cross"})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("EmergencyDump cross-tenant error = %v, want FailedPrecondition", err)
		}
	})
}

func TestEmergencyDumpAckFailureKeepsOriginalLease(t *testing.T) {
	store := setupRegisterTestDB(t)
	seedEmergencyDumpAgent(t, store, "agent-spot", "tenant-a", "token", true, db.CloudStatusRunning)
	if err := store.Create(&db.SubTask{ID: "task-ack-fail", TenantID: "tenant-a", Status: "Running", AgentID: "agent-spot", StreamMsgID: "msg-old"}).Error; err != nil {
		t.Fatalf("seed running subtask: %v", err)
	}

	server := NewServer(50051)
	requeued := 0
	server.SetAckTaskHook(func(string) error { return errors.New("ack failed") })
	server.SetRequeueTaskHook(func(*pb.Task) error { requeued++; return nil })
	ack, err := server.EmergencyDump(emergencyDumpContext("token"), &pb.EmergencyReq{AgentId: "agent-spot"})
	if err != nil {
		t.Fatalf("EmergencyDump ACK failure: %v", err)
	}
	if ack.Success {
		t.Fatalf("EmergencyDump ACK failure unexpectedly succeeded: %+v", ack)
	}
	if requeued != 0 {
		t.Fatalf("ACK failure requeued %d tasks, want 0", requeued)
	}
	var sub db.SubTask
	if err := store.First(&sub, "id = ?", "task-ack-fail").Error; err != nil {
		t.Fatalf("reload subtask: %v", err)
	}
	if sub.Status != "Running" || sub.AgentID != "agent-spot" || sub.StreamMsgID != "msg-old" {
		t.Fatalf("ACK failure changed original lease: %+v", sub)
	}
}

func TestEmergencyDumpRequeuesRunningLeaseOnceAndIgnoresLateCompletion(t *testing.T) {
	store := setupRegisterTestDB(t)
	seedEmergencyDumpAgent(t, store, "agent-spot", "tenant-a", "token", true, db.CloudStatusRunning)
	if err := store.Create(&db.SubTask{ID: "task-requeue", TenantID: "tenant-a", Status: "Running", AgentID: "agent-spot", StreamMsgID: "msg-old", ChunkTargets: `["https://example.test"]`}).Error; err != nil {
		t.Fatalf("seed running subtask: %v", err)
	}

	server := NewServer(50051)
	acked := 0
	requeued := 0
	server.SetAckTaskHook(func(msgID string) error {
		if msgID != "msg-old" {
			t.Fatalf("unexpected ACK msg id: %s", msgID)
		}
		acked++
		return nil
	})
	server.SetRequeueTaskHook(func(task *pb.Task) error {
		if task.TaskId != "task-requeue-attempt-2" {
			t.Fatalf("unexpected requeued task: %+v", task)
		}
		requeued++
		return nil
	})

	for call := 1; call <= 2; call++ {
		ack, err := server.EmergencyDump(emergencyDumpContext("token"), &pb.EmergencyReq{AgentId: "agent-spot"})
		if err != nil || !ack.Success {
			t.Fatalf("EmergencyDump call %d = ack=%+v err=%v", call, ack, err)
		}
	}
	if acked != 1 || requeued != 1 {
		t.Fatalf("duplicate dump ACK/requeue = %d/%d, want 1/1", acked, requeued)
	}

	var original db.SubTask
	if err := store.First(&original, "id = ?", "task-requeue").Error; err != nil {
		t.Fatalf("reload original attempt: %v", err)
	}
	if original.Status != "Failed" || original.AgentID != "agent-spot" || original.FinishedAt == nil {
		t.Fatalf("Spot recovery overwrote original attempt: %+v", original)
	}
	var retry db.SubTask
	if err := store.First(&retry, "id = ?", "task-requeue-attempt-2").Error; err != nil {
		t.Fatalf("reload retry attempt: %v", err)
	}
	if retry.Status != "Pending" || retry.AgentID != "" || retry.StreamMsgID != retryQueuedMarker || retry.ParentAttemptID != original.ID {
		t.Fatalf("unexpected requeued attempt: %+v", retry)
	}
	if _, err := server.TaskComplete(context.Background(), &pb.TaskCompleteReq{TaskId: original.ID, AgentId: "agent-spot", Status: "DONE"}); err != nil {
		t.Fatalf("late TaskComplete: %v", err)
	}
	if err := store.First(&retry, "id = ?", retry.ID).Error; err != nil {
		t.Fatalf("reload retry after late completion: %v", err)
	}
	if retry.Status != "Pending" {
		t.Fatalf("late completion changed requeued attempt: %+v", retry)
	}

	var node db.Node
	if err := store.First(&node, "agent_id = ?", "agent-spot").Error; err != nil {
		t.Fatalf("reload emergency node: %v", err)
	}
	if node.Status != "Offline" {
		t.Fatalf("emergency node status = %s, want Offline", node.Status)
	}
	var instance db.CloudInstance
	if err := store.First(&instance, "agent_id = ?", "agent-spot").Error; err != nil {
		t.Fatalf("reload emergency instance: %v", err)
	}
	if instance.Status != db.CloudStatusTerminating {
		t.Fatalf("emergency instance status = %s, want %s", instance.Status, db.CloudStatusTerminating)
	}
}

func TestEmergencyDumpCASCompetitionDoesNotRequeueChangedLease(t *testing.T) {
	store := setupRegisterTestDB(t)
	seedEmergencyDumpAgent(t, store, "agent-spot", "tenant-a", "token", true, db.CloudStatusRunning)
	if err := store.Create(&db.SubTask{ID: "task-cas-race", TenantID: "tenant-a", Status: "Running", AgentID: "agent-spot", StreamMsgID: "msg-race"}).Error; err != nil {
		t.Fatalf("seed running subtask: %v", err)
	}

	server := NewServer(50051)
	requeued := 0
	server.SetAckTaskHook(func(string) error {
		return store.Model(&db.SubTask{}).Where("id = ?", "task-cas-race").Updates(map[string]interface{}{"status": "Done", "agent_id": "", "stream_msg_id": ""}).Error
	})
	server.SetRequeueTaskHook(func(*pb.Task) error { requeued++; return nil })
	ack, err := server.EmergencyDump(emergencyDumpContext("token"), &pb.EmergencyReq{AgentId: "agent-spot"})
	if err != nil || !ack.Success {
		t.Fatalf("EmergencyDump CAS race = ack=%+v err=%v", ack, err)
	}
	if requeued != 0 {
		t.Fatalf("CAS race requeued %d tasks, want 0", requeued)
	}
}

func TestEmergencyDumpRequeueFailureLeavesDispatchingForRecovery(t *testing.T) {
	store := setupRegisterTestDB(t)
	seedEmergencyDumpAgent(t, store, "agent-spot", "tenant-a", "token", true, db.CloudStatusRunning)
	if err := store.Create(&db.SubTask{ID: "task-push-fail", TenantID: "tenant-a", Status: "Running", AgentID: "agent-spot", StreamMsgID: "msg-old"}).Error; err != nil {
		t.Fatalf("seed running subtask: %v", err)
	}

	server := NewServer(50051)
	server.SetAckTaskHook(func(string) error { return nil })
	server.SetRequeueTaskHook(func(*pb.Task) error { return errors.New("publish failed") })
	ack, err := server.EmergencyDump(emergencyDumpContext("token"), &pb.EmergencyReq{AgentId: "agent-spot"})
	if err != nil || !ack.Success {
		t.Fatalf("EmergencyDump push failure = ack=%+v err=%v", ack, err)
	}
	var sub db.SubTask
	if err := store.First(&sub, "parent_attempt_id = ?", "task-push-fail").Error; err != nil {
		t.Fatalf("reload push-failed retry attempt: %v", err)
	}
	if sub.Status != "Dispatching" || sub.AgentID != "" || sub.StreamMsgID != "" {
		t.Fatalf("push failure did not preserve recoverable Dispatching state: %+v", sub)
	}
}

func TestEmergencyDumpSettlesCancelPendingWithoutRequeue(t *testing.T) {
	store := setupRegisterTestDB(t)
	seedEmergencyDumpAgent(t, store, "agent-spot", "tenant-a", "token", true, db.CloudStatusRunning)
	if err := store.Create(&db.SubTask{ID: "task-cancel", TenantID: "tenant-a", Status: "CancelPending", AgentID: "agent-spot", StreamMsgID: "msg-cancel"}).Error; err != nil {
		t.Fatalf("seed cancel-pending subtask: %v", err)
	}

	server := NewServer(50051)
	requeued := 0
	server.SetAckTaskHook(func(string) error { return nil })
	server.SetRequeueTaskHook(func(*pb.Task) error { requeued++; return nil })
	ack, err := server.EmergencyDump(emergencyDumpContext("token"), &pb.EmergencyReq{AgentId: "agent-spot"})
	if err != nil || !ack.Success {
		t.Fatalf("EmergencyDump CancelPending = ack=%+v err=%v", ack, err)
	}
	if requeued != 0 {
		t.Fatalf("CancelPending requeued %d tasks, want 0", requeued)
	}
	var sub db.SubTask
	if err := store.First(&sub, "id = ?", "task-cancel").Error; err != nil {
		t.Fatalf("reload cancelled subtask: %v", err)
	}
	if sub.Status != "Cancelled" || sub.AgentID != "agent-spot" || sub.StreamMsgID != "" || sub.FinishedAt == nil {
		t.Fatalf("unexpected cancelled subtask: %+v", sub)
	}
}

func TestHeartbeatDoesNotReviveTerminatingSpotAgent(t *testing.T) {
	store := setupRegisterTestDB(t)
	seedEmergencyDumpAgent(t, store, "agent-terminating", "tenant-a", "token", true, db.CloudStatusTerminating)
	if err := store.Model(&db.Node{}).Where("agent_id = ?", "agent-terminating").Update("status", "Offline").Error; err != nil {
		t.Fatalf("mark terminating node offline: %v", err)
	}

	resp, err := NewServer(50051).Heartbeat(context.Background(), &pb.HeartbeatReq{
		AgentId:      "agent-terminating",
		RunningTasks: 1,
	})
	if err != nil {
		t.Fatalf("Heartbeat terminating Spot agent: %v", err)
	}
	if !resp.ShouldTerminate {
		t.Fatalf("Heartbeat response = %+v, want ShouldTerminate", resp)
	}
	var node db.Node
	if err := store.First(&node, "agent_id = ?", "agent-terminating").Error; err != nil {
		t.Fatalf("reload terminating node: %v", err)
	}
	if node.Status != "Offline" {
		t.Fatalf("late heartbeat revived terminating Spot node: %+v", node)
	}
}

func TestSubscribeDoesNotReviveTerminatingSpotAgent(t *testing.T) {
	store := setupRegisterTestDB(t)
	seedEmergencyDumpAgent(t, store, "agent-terminating-subscribe", "tenant-a", "token", true, db.CloudStatusTerminating)
	if err := store.Model(&db.Node{}).Where("agent_id = ?", "agent-terminating-subscribe").Update("status", "Offline").Error; err != nil {
		t.Fatalf("mark terminating node offline: %v", err)
	}

	NewServer(50051).markSubscribedAgentAlive("agent-terminating-subscribe", 4)
	var node db.Node
	if err := store.First(&node, "agent_id = ?", "agent-terminating-subscribe").Error; err != nil {
		t.Fatalf("reload terminating node: %v", err)
	}
	if node.Status != "Offline" {
		t.Fatalf("late subscribe revived terminating Spot node: %+v", node)
	}
}

func TestRegisterPromotesWaitingCloudInstanceToRunning(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.CloudInstance{
		ID:       "ci-1",
		TenantID: "default",
		AgentID:  "agent-1",
		Status:   db.CloudStatusWaitingReady,
	}).Error; err != nil {
		t.Fatalf("seed cloud instance: %v", err)
	}

	server := NewServer(50051)
	resp, err := server.Register(context.Background(), &pb.RegisterReq{
		AgentId:  "agent-1",
		Version:  "1.0.0",
		Capacity: 2,
		Tags:     map[string]string{"cloud": "auto-scaled"},
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if !resp.Success || resp.Token == "" {
		t.Fatalf("unexpected register response: %+v", resp)
	}

	var instance db.CloudInstance
	if err := store.First(&instance, "id = ?", "ci-1").Error; err != nil {
		t.Fatalf("load cloud instance: %v", err)
	}
	if instance.Status != db.CloudStatusRunning {
		t.Fatalf("expected status %s, got %s", db.CloudStatusRunning, instance.Status)
	}
	if instance.ReadyAt == nil {
		t.Fatalf("expected ready_at to be populated after register")
	}

	secondResp, err := server.Register(context.Background(), &pb.RegisterReq{
		AgentId:  "agent-1",
		Version:  "1.0.1",
		Capacity: 2,
		Tags:     map[string]string{"cloud": "auto-scaled"},
	})
	if err != nil {
		t.Fatalf("second register: %v", err)
	}
	if secondResp.Token == "" || secondResp.Token == resp.Token {
		t.Fatalf("expected re-register to rotate session token, first=%q second=%q", resp.Token, secondResp.Token)
	}
	var node db.Node
	if err := store.First(&node, "agent_id = ?", "agent-1").Error; err != nil {
		t.Fatalf("load node: %v", err)
	}
	if node.Token != secondResp.Token || node.Version != "1.0.1" {
		t.Fatalf("expected node to store rotated token and latest version, got %+v", node)
	}
}

func TestRegisterIgnoresAgentSuppliedTenantID(t *testing.T) {
	store := setupRegisterTestDB(t)
	server := NewServer(50051)
	if _, err := server.Register(context.Background(), &pb.RegisterReq{
		AgentId: "agent-self-tenant",
		Version: "1.0.0",
		Tags:    map[string]string{"tenant_id": "victim-tenant"},
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	var node db.Node
	if err := store.First(&node, "agent_id = ?", "agent-self-tenant").Error; err != nil {
		t.Fatalf("load node: %v", err)
	}
	if node.TenantID != "default" {
		t.Fatalf("agent-supplied tenant_id was trusted: %q", node.TenantID)
	}
	if !strings.Contains(node.Tags, `"tenant_id":"default"`) {
		t.Fatalf("stored tags should record server tenant, got %s", node.Tags)
	}
}

func TestRegisterUsesCloudInstanceTenantAndKeepsExistingNode(t *testing.T) {
	store := setupRegisterTestDB(t)
	if err := store.Create(&db.CloudInstance{
		ID:       "ci-tenant",
		TenantID: "cloud-tenant",
		AgentID:  "cloud-agent",
		Status:   db.CloudStatusWaitingReady,
	}).Error; err != nil {
		t.Fatalf("seed cloud instance: %v", err)
	}
	server := NewServer(50051)
	if _, err := server.Register(context.Background(), &pb.RegisterReq{
		AgentId: "cloud-agent",
		Version: "1.0.0",
		Tags:    map[string]string{"tenant_id": "attacker-tenant"},
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	var node db.Node
	if err := store.First(&node, "agent_id = ?", "cloud-agent").Error; err != nil {
		t.Fatalf("load node: %v", err)
	}
	if node.TenantID != "cloud-tenant" {
		t.Fatalf("expected cloud instance tenant, got %q", node.TenantID)
	}

	if err := store.Create(&db.Node{AgentID: "manual-agent", TenantID: "tenant-a", Status: "Offline"}).Error; err != nil {
		t.Fatalf("seed existing node: %v", err)
	}
	if _, err := server.Register(context.Background(), &pb.RegisterReq{
		AgentId: "manual-agent",
		Version: "1.0.0",
		Tags:    map[string]string{"tenant_id": "tenant-b"},
	}); err != nil {
		t.Fatalf("re-register: %v", err)
	}
	var existing db.Node
	if err := store.First(&existing, "agent_id = ?", "manual-agent").Error; err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if existing.TenantID != "tenant-a" {
		t.Fatalf("existing node tenant moved across tenants: %q", existing.TenantID)
	}
}

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TokEat/argus/scanner/internal/arsenal"
	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

func prepareUsableAgentConfig(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	// 隔离结果流 WAL 暂存目录，避免用例间/与真实运行共享 os.TempDir 下的 spool。
	t.Setenv("ARGUS_RESULT_SPOOL_DIR", filepath.Join(t.TempDir(), "result-spool"))
	mustWriteAgentFile(t, filepath.Join("config", "finger.yaml"), []byte("TestProduct:\n  - 'body=\"test\"'\n"))
	mustWriteAgentFile(t, filepath.Join("config", "workflow.yaml"), []byte("TestProduct:\n  type:\n    - root\n  pocs:\n    - test.yaml\n"))
	mustWriteAgentFile(t, filepath.Join("config", "dir.yaml"), []byte("TestProduct:\n  - /test\n"))
	if err := os.MkdirAll(filepath.Join("config", "pocs"), 0o755); err != nil {
		t.Fatalf("mkdir test pocs: %v", err)
	}
	if err := os.MkdirAll(filepath.Join("config", "active-fingerprints"), 0o755); err != nil {
		t.Fatalf("mkdir test active fingerprints: %v", err)
	}
	dbBytes := testAgentPackageBytes()
	mustWriteAgentFile(t, filepath.Join("data", "arsenal.db"), dbBytes)
	manifest := arsenal.RulePackageManifest{
		SchemaVersion: arsenal.RulePackageSchemaVersion,
		Hash:          "test-rule-hash",
		RuleVersion:   "rules-v1",
		PackageSHA256: fmt.Sprintf("%x", sha256.Sum256(dbBytes)),
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal test rule manifest: %v", err)
	}
	mustWriteAgentFile(t, filepath.Join("config", ".argus-arsenal.json"), data)
	mustWriteAgentFile(t, filepath.Join("data", ".arsenal_hash"), []byte(manifest.Hash))
}

func testAgentPackageBytes() []byte {
	return append([]byte("SQLite format 3\x00"), []byte("g35-agent-test-package")...)
}

type fakeAgentClient struct {
	stream               grpc.ClientStreamingClient[pb.ScanResult, pb.Ack]
	streamErr            error
	subscribeStream      grpc.BidiStreamingClient[pb.AgentSignal, pb.TaskNotify]
	debugStream          grpc.ClientStreamingClient[pb.DebugEvent, pb.Ack]
	debugErr             error
	logStream            grpc.ClientStreamingClient[pb.LogPayload, pb.Ack]
	taskCompleteReqs     []*pb.TaskCompleteReq
	taskCompleteReqsM    sync.Mutex
	taskCompleteErrs     []error
	taskCompleteAck      *pb.Ack
	claimTaskCalls       int
	claimTaskHook        func() *pb.Task
	subscribeCalls       int
	emergencyDumpReqs    []*pb.EmergencyReq
	emergencyDumpAcks    []*pb.Ack
	emergencyDumpErrs    []error
	emergencyDumpTokens  []string
	streamResultCtx      context.Context
	credentialBundleResp *pb.FetchCredentialBundleResp
	credentialBundleErr  error
}

func (c *fakeAgentClient) Register(ctx context.Context, in *pb.RegisterReq, opts ...grpc.CallOption) (*pb.RegisterResp, error) {
	return &pb.RegisterResp{Success: true}, nil
}

func (c *fakeAgentClient) Heartbeat(ctx context.Context, in *pb.HeartbeatReq, opts ...grpc.CallOption) (*pb.HeartbeatResp, error) {
	return &pb.HeartbeatResp{Ack: true}, nil
}

func (c *fakeAgentClient) FetchCredentialBundle(ctx context.Context, in *pb.FetchCredentialBundleReq, opts ...grpc.CallOption) (*pb.FetchCredentialBundleResp, error) {
	if c.credentialBundleErr != nil {
		return nil, c.credentialBundleErr
	}
	if c.credentialBundleResp != nil {
		return c.credentialBundleResp, nil
	}
	return &pb.FetchCredentialBundleResp{}, nil
}

func (c *fakeAgentClient) StreamResult(ctx context.Context, opts ...grpc.CallOption) (grpc.ClientStreamingClient[pb.ScanResult, pb.Ack], error) {
	c.streamResultCtx = ctx
	if c.streamErr != nil {
		return nil, c.streamErr
	}
	return c.stream, nil
}

func (c *fakeAgentClient) TaskComplete(ctx context.Context, in *pb.TaskCompleteReq, opts ...grpc.CallOption) (*pb.Ack, error) {
	c.taskCompleteReqsM.Lock()
	defer c.taskCompleteReqsM.Unlock()
	c.taskCompleteReqs = append(c.taskCompleteReqs, in)
	if len(c.taskCompleteErrs) > 0 {
		err := c.taskCompleteErrs[0]
		c.taskCompleteErrs = c.taskCompleteErrs[1:]
		if err != nil {
			return nil, err
		}
	}
	if c.taskCompleteAck != nil {
		return c.taskCompleteAck, nil
	}
	return &pb.Ack{Success: true}, nil
}

func (c *fakeAgentClient) EmergencyDump(ctx context.Context, in *pb.EmergencyReq, opts ...grpc.CallOption) (*pb.Ack, error) {
	c.emergencyDumpReqs = append(c.emergencyDumpReqs, in)
	md, _ := metadata.FromOutgoingContext(ctx)
	tokens := md.Get("x-agent-token")
	if len(tokens) > 0 {
		c.emergencyDumpTokens = append(c.emergencyDumpTokens, tokens[0])
	} else {
		c.emergencyDumpTokens = append(c.emergencyDumpTokens, "")
	}
	if len(c.emergencyDumpErrs) > 0 {
		err := c.emergencyDumpErrs[0]
		c.emergencyDumpErrs = c.emergencyDumpErrs[1:]
		if err != nil {
			return nil, err
		}
	}
	if len(c.emergencyDumpAcks) > 0 {
		ack := c.emergencyDumpAcks[0]
		c.emergencyDumpAcks = c.emergencyDumpAcks[1:]
		return ack, nil
	}
	return &pb.Ack{Success: true}, nil
}

func (c *fakeAgentClient) Subscribe(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[pb.AgentSignal, pb.TaskNotify], error) {
	c.subscribeCalls++
	if stream, ok := c.subscribeStream.(interface{ setContext(context.Context) }); ok {
		stream.setContext(ctx)
	}
	return c.subscribeStream, nil
}

func (c *fakeAgentClient) ClaimTask(ctx context.Context, in *pb.ClaimTaskReq, opts ...grpc.CallOption) (*pb.Task, error) {
	c.claimTaskCalls++
	if c.claimTaskHook != nil {
		return c.claimTaskHook(), nil
	}
	return &pb.Task{}, nil
}

func (c *fakeAgentClient) StreamLogs(ctx context.Context, opts ...grpc.CallOption) (grpc.ClientStreamingClient[pb.LogPayload, pb.Ack], error) {
	return c.logStream, nil
}

func (c *fakeAgentClient) StreamDebug(ctx context.Context, opts ...grpc.CallOption) (grpc.ClientStreamingClient[pb.DebugEvent, pb.Ack], error) {
	if c.debugErr != nil {
		return nil, c.debugErr
	}
	return c.debugStream, nil
}

type fakeResultStream struct {
	sendErr  error
	closeErr error
	ack      *pb.Ack
	mu       sync.Mutex
	sent     []*pb.ScanResult
}

func (s *fakeResultStream) Send(result *pb.ScanResult) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	copyResult := proto.Clone(result).(*pb.ScanResult)
	s.sent = append(s.sent, copyResult)
	return nil
}

func (s *fakeResultStream) results() []*pb.ScanResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pb.ScanResult(nil), s.sent...)
}

func (s *fakeResultStream) CloseAndRecv() (*pb.Ack, error) {
	if s.closeErr != nil {
		return nil, s.closeErr
	}
	if s.ack != nil {
		return s.ack, nil
	}
	return &pb.Ack{Success: true}, nil
}

func (s *fakeResultStream) Header() (metadata.MD, error) {
	return nil, nil
}

func (s *fakeResultStream) Trailer() metadata.MD {
	return nil
}

func (s *fakeResultStream) CloseSend() error {
	return nil
}

func (s *fakeResultStream) Context() context.Context {
	return context.Background()
}

func (s *fakeResultStream) SendMsg(m any) error {
	if req, ok := m.(*pb.ScanResult); ok {
		return s.Send(req)
	}
	return nil
}

func (s *fakeResultStream) RecvMsg(m any) error {
	if ack, ok := m.(*pb.Ack); ok {
		resp, err := s.CloseAndRecv()
		if err != nil {
			return err
		}
		ack.Success = resp.Success
		ack.Message = resp.Message
		return nil
	}
	return io.EOF
}

type fakeLogStream struct {
	mu       sync.Mutex
	payloads []*pb.LogPayload
}

func (s *fakeLogStream) Send(payload *pb.LogPayload) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.payloads = append(s.payloads, payload)
	return nil
}

func (s *fakeLogStream) CloseAndRecv() (*pb.Ack, error) {
	return &pb.Ack{Success: true}, nil
}

func (s *fakeLogStream) Header() (metadata.MD, error) {
	return nil, nil
}

func (s *fakeLogStream) Trailer() metadata.MD {
	return nil
}

func (s *fakeLogStream) CloseSend() error {
	return nil
}

func (s *fakeLogStream) Context() context.Context {
	return context.Background()
}

func (s *fakeLogStream) SendMsg(m any) error {
	if payload, ok := m.(*pb.LogPayload); ok {
		return s.Send(payload)
	}
	return nil
}

func (s *fakeLogStream) RecvMsg(m any) error {
	if ack, ok := m.(*pb.Ack); ok {
		ack.Success = true
		return nil
	}
	return io.EOF
}

func (s *fakeLogStream) contains(agentID, message string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, payload := range s.payloads {
		if payload.GetAgentId() == agentID && strings.Contains(payload.GetMessage(), message) {
			return true
		}
	}
	return false
}

type fakeDebugStream struct {
	sendErr error
	sent    chan *pb.DebugEvent
}

func (s *fakeDebugStream) Send(event *pb.DebugEvent) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	if s.sent != nil {
		s.sent <- event
	}
	return nil
}

func (s *fakeDebugStream) CloseAndRecv() (*pb.Ack, error) {
	return &pb.Ack{Success: true}, nil
}

func (s *fakeDebugStream) Header() (metadata.MD, error) {
	return nil, nil
}

func (s *fakeDebugStream) Trailer() metadata.MD {
	return nil
}

func (s *fakeDebugStream) CloseSend() error {
	return nil
}

func (s *fakeDebugStream) Context() context.Context {
	return context.Background()
}

func (s *fakeDebugStream) SendMsg(m any) error {
	if event, ok := m.(*pb.DebugEvent); ok {
		return s.Send(event)
	}
	return nil
}

func (s *fakeDebugStream) RecvMsg(m any) error {
	if ack, ok := m.(*pb.Ack); ok {
		ack.Success = true
		return nil
	}
	return io.EOF
}

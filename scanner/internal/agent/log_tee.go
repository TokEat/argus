package agent

import (
	"context"
	"io"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	gologgerWriter "github.com/projectdiscovery/gologger/writer"
)

// grpcTeeWriter 实现 gologger Writer 接口，将日志同时写入本地终端和 gRPC StreamLogs。
type grpcTeeWriter struct {
	original  gologgerWriter.Writer
	stream    pb.AgentService_StreamLogsClient
	agentID   string
	mu        sync.Mutex
	closed    bool
	debugSink func(level, message string)
	queue     chan *pb.LogPayload
	stopCh    chan struct{}
	doneCh    chan struct{}
	dropped   atomic.Uint64
	stdLog    *standardLogTeeWriter
}

type standardLogTeeWriter struct {
	original io.Writer
	tee      *grpcTeeWriter
}

func (w *grpcTeeWriter) Write(data []byte, level levels.Level) {
	// 1. 始终写入本地终端
	if w.original != nil {
		w.original.Write(data, level)
	}

	// 2. 尝试通过 gRPC 回传（非阻塞，忽略发送失败）
	levelStr := "INFO"
	switch level {
	case levels.LevelError, levels.LevelFatal:
		levelStr = "ERROR"
	case levels.LevelWarning:
		levelStr = "WARN"
	case levels.LevelDebug, levels.LevelVerbose:
		levelStr = "DEBUG"
	}

	w.enqueue(levelStr, string(data))
}

func (w *grpcTeeWriter) enqueue(levelStr, message string) {
	msg := strings.TrimSpace(message)
	if msg == "" {
		return
	}

	w.mu.Lock()
	if w.closed || w.stream == nil {
		w.mu.Unlock()
		return
	}

	var debugSink func(level, message string)
	debugSink = w.debugSink

	payload := &pb.LogPayload{
		AgentId:   w.agentID,
		Level:     levelStr,
		Message:   msg,
		Timestamp: time.Now().UnixMilli(),
	}

	select {
	case w.queue <- payload:
	default:
		w.dropped.Add(1)
	}
	w.mu.Unlock()

	if debugSink != nil {
		debugSink(levelStr, msg)
	}
}

func (w *standardLogTeeWriter) Write(data []byte) (int, error) {
	var err error
	if w.original != nil {
		_, err = w.original.Write(data)
	}
	if w.tee != nil {
		w.tee.enqueue("INFO", string(data))
	}
	return len(data), err
}

func (w *grpcTeeWriter) SetDebugSink(sink func(level, message string)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.debugSink = sink
}

func (w *grpcTeeWriter) ClearDebugSink() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.debugSink = nil
}

func (w *grpcTeeWriter) runSender() {
	defer close(w.doneCh)
	for {
		select {
		case <-w.stopCh:
			for {
				select {
				case payload := <-w.queue:
					if payload == nil || w.stream == nil {
						continue
					}
					_ = w.stream.Send(payload)
				default:
					return
				}
			}
		case payload := <-w.queue:
			if payload == nil || w.stream == nil {
				continue
			}
			_ = w.stream.Send(payload)
		}
	}
}

func (w *grpcTeeWriter) Close() {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	close(w.stopCh)
	w.mu.Unlock()

	<-w.doneCh

	if w.stdLog != nil {
		log.SetOutput(w.stdLog.original)
		w.stdLog = nil
	}
	if w.stream != nil {
		_, _ = w.stream.CloseAndRecv()
	}
}

// installGlobalLogTeeWriter 将 gologger 的 Writer 替换为单个全局 TeeWriter，
// 避免多任务并发时互相抢占 DefaultLogger 的 Writer。
func (w *Worker) installGlobalLogTeeWriter() *grpcTeeWriter {
	logStream, err := w.client.StreamLogs(context.Background())
	if err != nil {
		log.Printf("[LogTee] Failed to open StreamLogs: %v (logs will only appear locally)", err)
		return nil
	}

	originalWriter := gologgerWriter.NewCLI()

	tee := &grpcTeeWriter{
		original: originalWriter,
		stream:   logStream,
		agentID:  w.agentID,
		queue:    make(chan *pb.LogPayload, 1024),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	go tee.runSender()

	gologger.DefaultLogger.SetWriter(tee)
	tee.stdLog = &standardLogTeeWriter{original: log.Writer(), tee: tee}
	log.SetOutput(tee.stdLog)
	log.Printf("[LogTee] Streaming agent logs to Server")

	return tee
}

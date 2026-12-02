package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	pb "github.com/TokEat/argus/shared/proto/go/scan"
)

func priorityToQueue(priority int) string {
	switch {
	case priority <= PriorityUrgent:
		return priorityQueues[PriorityUrgent]
	case priority >= PriorityLow:
		return priorityQueues[PriorityLow]
	default:
		return priorityQueues[PriorityNormal]
	}
}

func newQueueEpoch() string {
	var random [16]byte
	if _, err := rand.Read(random[:]); err == nil {
		return hex.EncodeToString(random[:])
	}
	return fmt.Sprintf("%d-%d", time.Now().UnixNano(), queueEpochCounter.Add(1))
}

func (q *TaskQueue) deliveryID(queueName string, deliveryTag uint64) string {
	return fmt.Sprintf("%s|%d|%s|%d", q.epoch, q.generation, queueName, deliveryTag)
}

type memoryTask struct {
	task     *pb.Task
	priority int
}

type memoryQueue struct {
	mu     sync.Mutex
	tasks  []memoryTask
	notify chan struct{}

	// agentQueues holds dedicated per-agent buffers for controller-push
	// dispatch (memory fallback). Only used when routing to a specific agent.
	agentQueues map[string]*memoryAgentQueue
}

func newMemoryQueue() *memoryQueue {
	return &memoryQueue{
		notify:      make(chan struct{}, 1),
		agentQueues: make(map[string]*memoryAgentQueue),
	}
}

// push 按优先级插入，越小优先级越高
func (q *memoryQueue) push(task *pb.Task, priority int) {
	q.mu.Lock()
	inserted := false
	for i, t := range q.tasks {
		if t.priority > priority {
			q.tasks = append(q.tasks[:i+1], q.tasks[i:]...)
			q.tasks[i] = memoryTask{task: task, priority: priority}
			inserted = true
			break
		}
	}
	if !inserted {
		q.tasks = append(q.tasks, memoryTask{task: task, priority: priority})
	}
	q.mu.Unlock()
	q.signal()
}

func (q *memoryQueue) pop(ctx context.Context, wait time.Duration) (memoryTask, bool, error) {
	timer := time.NewTimer(wait)
	defer timer.Stop()

	for {
		q.mu.Lock()
		if len(q.tasks) > 0 {
			item := q.tasks[0]
			q.tasks = q.tasks[1:]
			q.mu.Unlock()
			return item, true, nil
		}
		q.mu.Unlock()

		select {
		case <-ctx.Done():
			return memoryTask{}, false, ctx.Err()
		case <-timer.C:
			return memoryTask{}, false, nil
		case <-q.notify:
		}
	}
}

func (q *memoryQueue) signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *memoryQueue) pushAgent(agentID string, task *pb.Task, priority int) {
	q.mu.Lock()
	aq := q.agentQueues[agentID]
	if aq == nil {
		aq = newMemoryAgentQueue()
		q.agentQueues[agentID] = aq
	}
	q.mu.Unlock()
	aq.push(task, priority)
}

func (q *memoryQueue) popAgent(agentID string) (memoryTask, bool) {
	q.mu.Lock()
	aq := q.agentQueues[agentID]
	q.mu.Unlock()
	if aq == nil {
		return memoryTask{}, false
	}
	return aq.tryPop()
}

// memoryAgentQueue is a single-agent priority-ordered buffer used by the
// controller-push dispatch path in memory fallback mode.
type memoryAgentQueue struct {
	mu     sync.Mutex
	tasks  []memoryTask
	notify chan struct{}
}

func newMemoryAgentQueue() *memoryAgentQueue {
	return &memoryAgentQueue{notify: make(chan struct{}, 1)}
}

// push inserts by ascending priority value (lower number = higher priority),
// mirroring memoryQueue.push.
func (q *memoryAgentQueue) push(task *pb.Task, priority int) {
	q.mu.Lock()
	inserted := false
	for i, t := range q.tasks {
		if t.priority > priority {
			q.tasks = append(q.tasks[:i+1], q.tasks[i:]...)
			q.tasks[i] = memoryTask{task: task, priority: priority}
			inserted = true
			break
		}
	}
	if !inserted {
		q.tasks = append(q.tasks, memoryTask{task: task, priority: priority})
	}
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// tryPop non-blockingly removes and returns the highest-priority task.
func (q *memoryAgentQueue) tryPop() (memoryTask, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.tasks) == 0 {
		return memoryTask{}, false
	}
	item := q.tasks[0]
	q.tasks = q.tasks[1:]
	return item, true
}

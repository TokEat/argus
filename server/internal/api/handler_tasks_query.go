package api

import (
	"encoding/json"

	"fmt"

	"net/http"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/server/internal/subdomainpassive"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func getTasks(c *gin.Context) {
	var tasks []db.RootTask
	tenantID := c.GetString("tenant")
	page, pageSize := parsePagination(c, 20, 100)
	query := db.DB.Where("tenant_id = ?", tenantID)
	query, _ = applyProjectScope(c, query, "project_id")
	switch strings.ToLower(strings.TrimSpace(c.Query("archived"))) {
	case "", "active":
		query = query.Where("archived_at IS NULL")
	case "only":
		query = query.Where("archived_at IS NOT NULL")
	case "include":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "archived must be active, only, or include"})
		return
	}

	var total int64
	if err := query.Model(&db.RootTask{}).Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := query.Order("created_at desc").Offset((page - 1) * pageSize).Limit(pageSize).Find(&tasks).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// 增强返回：包含目标维度进度
	type TaskResponse struct {
		db.RootTask
	}
	resp := make([]TaskResponse, 0, len(tasks))
	for _, t := range tasks {
		resp = append(resp, TaskResponse{RootTask: t})
	}
	c.JSON(http.StatusOK, pagedResponse(resp, total, page, pageSize, ""))
}

type taskReasonStat struct {
	Status      string `json:"status"`
	Reason      string `json:"reason"`
	Count       int    `json:"count"`
	TargetCount int    `json:"target_count"`
}

func subTaskTargetCount(st db.SubTask) int {
	var targets []string
	if json.Unmarshal([]byte(st.ChunkTargets), &targets) == nil {
		return len(targets)
	}
	return 0
}

func buildTaskReasonStats(subTasks []db.SubTask) []taskReasonStat {
	type acc struct {
		status      string
		reason      string
		count       int
		targetCount int
	}
	statsByKey := make(map[string]*acc)
	order := make([]string, 0)
	add := func(status, reason string, targetCount int) {
		if reason == "" {
			return
		}
		key := status + "\x00" + reason
		if _, ok := statsByKey[key]; !ok {
			statsByKey[key] = &acc{status: status, reason: reason}
			order = append(order, key)
		}
		statsByKey[key].count++
		statsByKey[key].targetCount += targetCount
	}

	for _, st := range subTasks {
		targetCount := subTaskTargetCount(st)
		switch db.CanonicalAttemptState(st.Status) {
		case db.AttemptStateFailed:
			reason := strings.TrimSpace(st.FailureReason)
			if reason == "" {
				reason = "批次失败或重试耗尽"
			}
			add(st.Status, reason, targetCount)
		case db.AttemptStateTimeout:
			if strings.TrimSpace(st.FailureReason) != "" {
				add(st.Status, st.FailureReason, targetCount)
			} else if st.TimeoutSec > 0 {
				add(st.Status, fmt.Sprintf("超过 %d 秒未完成或重试耗尽", st.TimeoutSec), targetCount)
			} else {
				add(st.Status, "批次超时或重试耗尽", targetCount)
			}
		case db.AttemptStateStopped:
			add(st.Status, "用户取消后已终止", targetCount)
		case db.AttemptStateStopping:
			add(st.Status, "取消请求已下发，等待 Agent 确认", targetCount)
		case db.AttemptStateQueued, db.AttemptStateDispatching, db.AttemptStateRecovered:
			if strings.TrimSpace(st.AgentID) == "" {
				if db.CanonicalAttemptState(st.Status) == db.AttemptStateQueued && subdomainPassiveJobActive(db.DB, st.TenantID, st.ID) {
					add(st.Status, "Server 被动子域收集中，完成后派发", targetCount)
				} else {
					add(st.Status, "等待可匹配节点认领", targetCount)
				}
			}
		}
	}

	stats := make([]taskReasonStat, 0, len(order))
	for _, key := range order {
		item := statsByKey[key]
		stats = append(stats, taskReasonStat{
			Status:      item.status,
			Reason:      item.reason,
			Count:       item.count,
			TargetCount: item.targetCount,
		})
	}
	return stats
}

// getTaskDetail 返回单个任务的详细信息，包括子任务列表和结果统计
func getTaskDetail(c *gin.Context) {
	taskID := c.Param("id")
	tenantID := currentTenantID(c)

	// 查询 RootTask
	var rootTask db.RootTask
	if err := db.DB.Where("id = ? AND tenant_id = ?", taskID, tenantID).First(&rootTask).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Task not found"})
		return
	}
	if !canAccessProject(c, rootTask.ProjectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project not accessible"})
		return
	}

	// 查询全部 Attempt，并按 TaskBatch.latest_attempt_id 生成当前批次视图。
	var subTasks []db.SubTask
	db.DB.Where("root_task_id = ? AND tenant_id = ?", taskID, tenantID).
		Order("batch_id asc, attempt_no asc, created_at asc").Find(&subTasks)
	var taskBatches []db.TaskBatch
	db.DB.Where("root_task_id = ? AND tenant_id = ?", taskID, tenantID).
		Order("sequence asc").Find(&taskBatches)
	attemptByID := make(map[string]db.SubTask, len(subTasks))
	for _, attempt := range subTasks {
		attemptByID[attempt.ID] = attempt
	}
	latestSubTasks := make([]db.SubTask, 0, len(taskBatches))
	for _, batch := range taskBatches {
		if batch.ArchivedAt != nil {
			continue
		}
		if attempt, exists := attemptByID[batch.LatestAttemptID]; exists {
			latestSubTasks = append(latestSubTasks, attempt)
		}
	}
	if len(taskBatches) == 0 {
		latestSubTasks = subTasks
	}

	// 子任务状态分布统计
	statusDistribution := make(map[string]int)
	for _, st := range latestSubTasks {
		statusDistribution[st.Status]++
	}

	// 构建子任务摘要（不暴露完整 Config 和 ChunkTargets 原文）
	type SubTaskSummary struct {
		ID                string     `json:"id"`
		BatchID           string     `json:"batch_id"`
		AttemptNo         int        `json:"attempt_no"`
		ParentAttemptID   string     `json:"parent_attempt_id"`
		Trigger           string     `json:"trigger"`
		Status            string     `json:"status"`
		AgentID           string     `json:"agent_id"`
		FailureReason     string     `json:"failure_reason"`
		TargetCount       int        `json:"target_count"`
		RetryCount        int        `json:"retry_count"`
		MaxRetry          int        `json:"max_retry"`
		Priority          int        `json:"priority"`
		TimeoutSec        int        `json:"timeout_sec"`
		ConfigVersion     int        `json:"config_version"`
		RuleVersion       string     `json:"rule_version"`
		StartedAt         *time.Time `json:"started_at"`
		FinishedAt        *time.Time `json:"finished_at"`
		CreatedAt         time.Time  `json:"created_at"`
		UpdatedAt         time.Time  `json:"updated_at"`
		ProgressPhase     string     `json:"progress_phase"`
		ProgressDone      int        `json:"progress_done"`
		ProgressTotal     int        `json:"progress_total"`
		ProgressRate      float64    `json:"progress_rate"`
		ProgressEtaMs     int64      `json:"progress_eta_ms"`
		ProgressUpdatedAt *time.Time `json:"progress_updated_at"`
	}
	buildSubSummaries := func(items []db.SubTask) []SubTaskSummary {
		summaries := make([]SubTaskSummary, 0, len(items))
		for _, st := range items {
			summaries = append(summaries, SubTaskSummary{
				ID:                st.ID,
				BatchID:           st.BatchID,
				AttemptNo:         st.AttemptNo,
				ParentAttemptID:   st.ParentAttemptID,
				Trigger:           st.Trigger,
				Status:            st.Status,
				AgentID:           st.AgentID,
				FailureReason:     st.FailureReason,
				TargetCount:       subTaskTargetCount(st),
				RetryCount:        st.RetryCount,
				MaxRetry:          st.MaxRetry,
				Priority:          st.Priority,
				TimeoutSec:        st.TimeoutSec,
				ConfigVersion:     st.ConfigVersion,
				RuleVersion:       st.RuleVersion,
				StartedAt:         st.StartedAt,
				FinishedAt:        st.FinishedAt,
				CreatedAt:         st.CreatedAt,
				UpdatedAt:         st.UpdatedAt,
				ProgressPhase:     st.ProgressPhase,
				ProgressDone:      st.ProgressDone,
				ProgressTotal:     st.ProgressTotal,
				ProgressRate:      st.ProgressRate,
				ProgressEtaMs:     st.ProgressEtaMs,
				ProgressUpdatedAt: st.ProgressUpdatedAt,
			})
		}
		return summaries
	}
	subSummaries := buildSubSummaries(latestSubTasks)
	attemptSummaries := buildSubSummaries(subTasks)
	coverageExplanation, err := buildTaskCoverageExplanation(db.DB, rootTask)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	timingProjection, err := db.BuildTaskTimingProjection(db.DB, rootTask, subTasks)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load task timing"})
		return
	}

	resultStats := loadTaskResultStats(taskID, tenantID, subTasks)

	// 解析原始配置为 JSON 对象返回
	var configObj interface{}
	if json.Unmarshal([]byte(rootTask.Config), &configObj) != nil {
		configObj = rootTask.Config
	}

	// This projection contains immutable references and hashes, never dictionary contents.
	scanPolicy, stageDerivations := loadTaskScanPolicyView(tenantID, taskID)

	type TaskAuditResponse struct {
		ID           uint            `json:"id"`
		BatchID      string          `json:"batch_id"`
		AttemptID    string          `json:"attempt_id"`
		OperatorID   string          `json:"operator_id"`
		Action       string          `json:"action"`
		BeforeStatus string          `json:"before_status"`
		AfterStatus  string          `json:"after_status"`
		Details      json.RawMessage `json:"details"`
		CreatedAt    time.Time       `json:"created_at"`
	}
	var auditRows []db.TaskAudit
	if err := db.DB.Where("root_task_id = ? AND tenant_id = ?", taskID, tenantID).
		Order("created_at desc, id desc").
		Limit(100).
		Find(&auditRows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audits := make([]TaskAuditResponse, 0, len(auditRows))
	for _, row := range auditRows {
		details := json.RawMessage(row.Details)
		if !json.Valid(details) {
			details = json.RawMessage(`{}`)
		}
		audits = append(audits, TaskAuditResponse{
			ID:           row.ID,
			BatchID:      row.BatchID,
			AttemptID:    row.AttemptID,
			OperatorID:   row.OperatorID,
			Action:       row.Action,
			BeforeStatus: row.BeforeStatus,
			AfterStatus:  row.AfterStatus,
			Details:      details,
			CreatedAt:    row.CreatedAt,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"task": gin.H{
			"id":                     rootTask.ID,
			"name":                   rootTask.Name,
			"project_id":             rootTask.ProjectID,
			"status":                 rootTask.Status,
			"priority":               rootTask.Priority,
			"total_chunks":           rootTask.TotalChunks,
			"completed_chunks":       rootTask.CompletedChunks,
			"total_targets":          rootTask.TotalTargets,
			"completed_targets":      rootTask.CompletedTargets,
			"progress_done":          rootTask.ProgressDone,
			"timeout_sec":            rootTask.TimeoutSec,
			"original_targets":       rootTask.OriginalTargets,
			"config":                 configObj,
			"rule_version":           rootTask.RuleVersion,
			"current_config_version": rootTask.CurrentConfigVersion,
			"created_at":             rootTask.CreatedAt,
			"updated_at":             rootTask.UpdatedAt,
			"archived_at":            rootTask.ArchivedAt,
		},
		"sub_tasks":            subSummaries,
		"batches":              buildTaskBatchSummaries(taskBatches, attemptByID),
		"attempts":             attemptSummaries,
		"status_distribution":  statusDistribution,
		"passive_collection":   subdomainpassive.CollectionProgressForTask(db.DB, tenantID, taskID),
		"reason_stats":         buildTaskReasonStats(latestSubTasks),
		"audits":               audits,
		"coverage_explanation": coverageExplanation,
		"timing":               timingProjection,
		"scan_policy":          scanPolicy,
		"stage_derivations":    stageDerivations,
		"result_stats": gin.H{
			"assets":       resultStats.AssetCount,
			"fingerprints": resultStats.FingerprintCount,
			"vulns":        resultStats.VulnerabilityCount,
			"severity":     resultStats.Severity,
		},
	})
}

// subdomainPassiveJobActive reports whether the attempt is currently held by
// an in-flight Server-side passive collection job.
func subdomainPassiveJobActive(store *gorm.DB, tenantID, attemptID string) bool {
	if store == nil || attemptID == "" {
		return false
	}
	var count int64
	store.Model(&db.SubdomainPassiveJob{}).
		Where("tenant_id = ? AND attempt_id = ? AND state IN ?", tenantID, attemptID, []string{subdomainpassive.JobStatePending, subdomainpassive.JobStateRunning}).
		Count(&count)
	return count > 0
}

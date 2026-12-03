package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"github.com/gin-gonic/gin"
)

const (
	defaultDebugTimeoutSec = 60
	maxDebugTimeoutSec     = 300
)

var safeDebugPocIDPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

type debugRequest struct {
	AgentID          string   `json:"agent_id"`
	PocContent       string   `json:"poc_content"`
	TargetURL        string   `json:"target_url"`
	Proxy            string   `json:"proxy"`
	TimeoutSec       int32    `json:"timeout_sec"`
	IncludeDir       bool     `json:"include_dir"`
	IncludePoc       bool     `json:"include_poc"`
	CustomOnly       bool     `json:"custom_only"`
	CustomProduct    string   `json:"custom_product"`
	CustomRule       string   `json:"custom_rule"`
	CustomRules      []string `json:"custom_rules"`
	CustomWfProduct  string   `json:"custom_wf_product"`
	CustomWfTypes    string   `json:"custom_wf_types"`
	CustomWfPocs     string   `json:"custom_wf_pocs"`
	CustomPocContent string   `json:"custom_poc_content"`
}

func cleanDebugRules(rules []string) []string {
	cleaned := make([]string, 0, len(rules))
	for _, rule := range rules {
		rule = strings.TrimSpace(rule)
		if rule != "" {
			cleaned = append(cleaned, rule)
		}
	}
	return cleaned
}

type debugSession struct {
	SessionID  string
	TenantID   string
	AgentID    string
	StartedAt  time.Time
	Timeout    time.Duration
	ResultChan chan map[string]interface{}
	done       chan struct{}
}

type debugSessionManager struct {
	mu          sync.Mutex
	sessions    map[string]*debugSession // sessionID -> session
	activeAgent map[string]string        // agentID -> sessionID
}

var pocDebugSessions = &debugSessionManager{
	sessions:    make(map[string]*debugSession),
	activeAgent: make(map[string]string),
}

func (m *debugSessionManager) start(tenantID, agentID string, timeout time.Duration, resultChan chan map[string]interface{}) (*debugSession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	agentID = strings.TrimSpace(agentID)
	if agentID != "" {
		if _, ok := m.activeAgent[agentID]; ok {
			return nil, false
		}
	}

	session := &debugSession{
		SessionID:  newDebugSessionID(),
		TenantID:   tenantID,
		AgentID:    agentID,
		StartedAt:  time.Time{},
		Timeout:    timeout,
		ResultChan: resultChan,
		done:       make(chan struct{}),
	}
	session.StartedAt = time.Now()
	m.sessions[session.SessionID] = session
	if agentID != "" {
		m.activeAgent[agentID] = session.SessionID
	}
	return session, true
}

func (m *debugSessionManager) get(sessionID string) (*debugSession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.sessions[sessionID]
	return session, ok
}

func (m *debugSessionManager) finish(sessionID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	session, ok := m.sessions[sessionID]
	if !ok {
		return
	}
	delete(m.sessions, sessionID)
	if session.AgentID != "" && m.activeAgent[session.AgentID] == sessionID {
		delete(m.activeAgent, session.AgentID)
	}
	close(session.done)
}

func newDebugSessionID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "debug-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return "debug-" + hex.EncodeToString(buf)
}

func debugPocGateway(c *gin.Context) {
	switch c.Param("type") {
	case "debug":
		debugPoc(c)
	case "finger-debug":
		debugFingerprint(c)
	default:
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
	}
}

func cancelDebugSessionGateway(c *gin.Context) {
	if c.Param("type") != "debug" {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	cancelDebugSession(c)
}

func debugPoc(c *gin.Context) {
	startAgentDebug(c, "start_debug", true)
}

func debugFingerprint(c *gin.Context) {
	startAgentDebug(c, "start_fingerprint_debug", false)
}

func validateOnlineDebugNode(tenantID, agentID string, checkCap func(db.Node) error) (int, error) {
	if routerRuntime().NotifyHub == nil {
		return http.StatusServiceUnavailable, errString("agent notify hub is not ready")
	}
	var node db.Node
	if err := scopedNodeQuery(tenantID).Where("agent_id = ? AND status = ?", agentID, "Alive").First(&node).Error; err != nil {
		return http.StatusNotFound, errString("agent is not alive in this tenant")
	}
	if checkCap != nil {
		if err := checkCap(node); err != nil {
			return http.StatusBadRequest, err
		}
	}
	if !routerRuntime().NotifyHub.IsAgentOnline(agentID) {
		return http.StatusServiceUnavailable, errString("agent subscribe stream is offline")
	}
	return http.StatusOK, nil
}

func startTrackedDebugSession(tenantID, agentID, action, pocContent, targetURL, proxy string, timeoutSec int32, chanSize int) (*debugSession, <-chan map[string]interface{}, int, error) {
	var resultChan chan map[string]interface{}
	if chanSize > 0 {
		resultChan = make(chan map[string]interface{}, chanSize)
	}
	session, ok := pocDebugSessions.start(tenantID, agentID, time.Duration(timeoutSec)*time.Second, resultChan)
	if !ok {
		return nil, nil, http.StatusConflict, errString("agent already has a running debug session")
	}
	cmd := &pb.DebugCommand{
		Action:     action,
		SessionId:  session.SessionID,
		TenantId:   tenantID,
		PocContent: pocContent,
		TargetUrl:  targetURL,
		Proxy:      proxy,
		TimeoutSec: timeoutSec,
	}
	if err := routerRuntime().NotifyHub.SendDebugCommand(agentID, cmd); err != nil {
		pocDebugSessions.finish(session.SessionID)
		return nil, nil, http.StatusServiceUnavailable, errString("failed to send debug command to agent")
	}
	go expireDebugSession(session)
	return session, resultChan, http.StatusOK, nil
}

func abortDebugSession(session *debugSession) {
	if session == nil {
		return
	}
	if _, active := pocDebugSessions.get(session.SessionID); active && routerRuntime().NotifyHub != nil {
		_ = routerRuntime().NotifyHub.SendDebugCommand(session.AgentID, &pb.DebugCommand{
			Action:    "cancel_debug",
			SessionId: session.SessionID,
			TenantId:  session.TenantID,
		})
	}
	pocDebugSessions.finish(session.SessionID)
}

func startAgentDebug(c *gin.Context, action string, requirePocContent bool) {
	if routerRuntime().NotifyHub == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "agent notify hub is not ready"})
		return
	}

	var req debugRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	req.AgentID = strings.TrimSpace(req.AgentID)
	req.PocContent = strings.TrimSpace(req.PocContent)
	req.TargetURL = strings.TrimSpace(req.TargetURL)
	req.Proxy = strings.TrimSpace(req.Proxy)
	if req.TimeoutSec <= 0 {
		req.TimeoutSec = defaultDebugTimeoutSec
	}
	if req.TimeoutSec > maxDebugTimeoutSec {
		req.TimeoutSec = maxDebugTimeoutSec
	}

	if req.AgentID == "" || req.TargetURL == "" || (requirePocContent && req.PocContent == "") {
		if requirePocContent {
			c.JSON(http.StatusBadRequest, gin.H{"error": "agent_id, poc_content and target_url are required"})
		} else {
			c.JSON(http.StatusBadRequest, gin.H{"error": "agent_id and target_url are required"})
		}
		return
	}
	if err := validateDebugTargetURL(req.TargetURL); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := validateDebugProxy(req.Proxy); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if action == "start_fingerprint_debug" && strings.TrimSpace(req.CustomPocContent) != "" {
		req.CustomWfProduct = strings.TrimSpace(req.CustomWfProduct)
		req.CustomWfPocs = strings.TrimSpace(req.CustomWfPocs)
		req.CustomWfTypes = strings.TrimSpace(req.CustomWfTypes)
		if !req.IncludePoc || req.CustomWfProduct == "" || req.CustomWfPocs == "" || req.CustomWfTypes == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "custom_poc_content requires include_poc, custom_wf_product, custom_wf_types and custom_wf_pocs"})
			return
		}
		if strings.Contains(req.CustomWfPocs, ",") || !safeDebugPocIDPattern.MatchString(req.CustomWfPocs) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "custom_wf_pocs must be a single safe POC id"})
			return
		}
	}
	customRules := cleanDebugRules(req.CustomRules)
	if action == "start_fingerprint_debug" && req.CustomOnly && strings.TrimSpace(req.CustomRule) == "" && len(customRules) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "custom_only fingerprint debug requires custom_rule"})
		return
	}

	tenantID := currentTenantID(c)
	if status, err := validateOnlineDebugNode(tenantID, req.AgentID, func(node db.Node) error {
		if action == "start_fingerprint_debug" && !isFingerprintDebugCapableAgent(node.Version) {
			return errString("agent does not support fingerprint debug; please upgrade agent to v2.3.0+")
		}
		if action != "start_fingerprint_debug" && !isDebugCapableAgent(node.Version) {
			return errString("agent does not support poc debug; please upgrade agent")
		}
		return nil
	}); err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}

	pocContent := req.PocContent
	if action == "start_fingerprint_debug" {
		payloadMap := gin.H{"include_dir": req.IncludeDir, "include_poc": req.IncludePoc}
		if req.CustomOnly {
			payloadMap["custom_only"] = true
		}
		if req.CustomProduct != "" {
			payloadMap["custom_product"] = req.CustomProduct
		}
		if req.CustomRule != "" {
			payloadMap["custom_rule"] = req.CustomRule
		}
		if len(customRules) > 0 {
			payloadMap["custom_rules"] = customRules
		}
		if req.CustomWfProduct != "" && req.CustomWfPocs != "" {
			payloadMap["custom_wf_product"] = req.CustomWfProduct
			payloadMap["custom_wf_types"] = req.CustomWfTypes
			payloadMap["custom_wf_pocs"] = req.CustomWfPocs
		}
		if req.CustomPocContent != "" {
			payloadMap["custom_poc_content"] = req.CustomPocContent
		}
		payload, _ := json.Marshal(payloadMap)
		pocContent = string(payload)
	}

	session, _, status, err := startTrackedDebugSession(tenantID, req.AgentID, action, pocContent, req.TargetURL, req.Proxy, req.TimeoutSec, 0)
	if err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}

	Hub.BroadcastToTenant(tenantID, map[string]interface{}{
		"type":       "debug_log",
		"session_id": session.SessionID,
		"agent_id":   req.AgentID,
		"timestamp":  time.Now().UnixMilli(),
		"level":      "INFO",
		"message":    "debug command dispatched to agent",
	})

	c.JSON(http.StatusOK, gin.H{"session_id": session.SessionID, "status": "started"})
}

func cancelDebugSession(c *gin.Context) {
	if routerRuntime().NotifyHub == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "agent notify hub is not ready"})
		return
	}

	sessionID := strings.TrimSpace(c.Param("filename"))
	session, ok := pocDebugSessions.get(sessionID)
	if !ok || session.TenantID != currentTenantID(c) {
		c.JSON(http.StatusNotFound, gin.H{"error": "debug session not found"})
		return
	}

	cmd := &pb.DebugCommand{
		Action:    "cancel_debug",
		SessionId: session.SessionID,
		TenantId:  session.TenantID,
	}
	if err := routerRuntime().NotifyHub.SendDebugCommand(session.AgentID, cmd); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to send cancel command to agent"})
		return
	}

	Hub.BroadcastToTenant(session.TenantID, map[string]interface{}{
		"type":       "debug_log",
		"session_id": session.SessionID,
		"agent_id":   session.AgentID,
		"timestamp":  time.Now().UnixMilli(),
		"level":      "WARN",
		"message":    "cancel command dispatched to agent",
	})
	c.JSON(http.StatusOK, gin.H{"status": "cancelled"})
}

func handleAgentDebugEvent(event *pb.DebugEvent) {
	if event == nil {
		return
	}

	session, ok := pocDebugSessions.get(event.SessionId)
	if !ok || session.AgentID != event.AgentId || session.TenantID != event.TenantId {
		return
	}

	payload := map[string]interface{}{
		"type":        event.Type,
		"session_id":  event.SessionId,
		"agent_id":    event.AgentId,
		"tenant_id":   event.TenantId,
		"timestamp":   event.Timestamp,
		"level":       event.Level,
		"message":     event.Message,
		"matched":     event.Matched,
		"template_id": event.TemplateId,
		"severity":    event.Severity,
		"matched_at":  event.MatchedAt,
		"request":     event.Request,
		"response":    event.Response,
		"extracted":   event.Extracted,
		"duration_ms": event.DurationMs,
		"error":       event.Error,
	}
	Hub.BroadcastToTenant(session.TenantID, payload)

	if session.ResultChan != nil && (event.Type == "debug_log" || event.Type == "debug_result" || event.Type == "debug_complete") {
		select {
		case session.ResultChan <- payload:
		default:
		}
	}

	if event.Type == "debug_complete" {
		pocDebugSessions.finish(event.SessionId)
	}
}

func expireDebugSession(session *debugSession) {
	timer := time.NewTimer(session.Timeout + 15*time.Second)
	defer timer.Stop()

	select {
	case <-session.done:
		return
	case <-timer.C:
		if _, ok := pocDebugSessions.get(session.SessionID); !ok {
			return
		}
		payload := map[string]interface{}{
			"type":        "debug_complete",
			"session_id":  session.SessionID,
			"agent_id":    session.AgentID,
			"tenant_id":   session.TenantID,
			"timestamp":   time.Now().UnixMilli(),
			"duration_ms": time.Since(session.StartedAt).Milliseconds(),
			"error":       "debug session timed out waiting for agent completion",
		}
		Hub.BroadcastToTenant(session.TenantID, payload)
		if session.ResultChan != nil {
			select {
			case session.ResultChan <- payload:
			default:
			}
		}
		pocDebugSessions.finish(session.SessionID)
	}
}

func validateDebugTargetURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errString("target_url must be an absolute http or https URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errString("target_url only supports http and https")
	}
	return nil
}

func validateDebugProxy(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errString("proxy must be an absolute proxy URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5":
		return nil
	default:
		return errString("proxy only supports http, https and socks5")
	}
}

func isDebugCapableAgent(version string) bool {
	return isAgentVersionAtLeast(version, 2, 2)
}

func isFingerprintDebugCapableAgent(version string) bool {
	return isAgentVersionAtLeast(version, 2, 3)
}

func isAgentVersionAtLeast(version string, minMajor int, minMinor int) bool {
	version = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(version), "v"))
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return strings.Contains(version, "debug")
	}
	return major > minMajor || (major == minMajor && minor >= minMinor)
}

type errString string

func (e errString) Error() string { return string(e) }

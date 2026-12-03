package mcp

import (
	"strings"

	argusmcp "github.com/TokEat/argus/mcp/internal/mcp"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// ToolCallRecord is one auditable MCP tools/call.
type ToolCallRecord = argusmcp.ToolCallRecord

// ToolAuditor receives high-risk MCP tool calls after elicitation succeeds.
type ToolAuditor = argusmcp.ToolAuditor

// ServerOption configures NewServer.
type ServerOption = argusmcp.ServerOption

// WithToolAuditor records auditable tools/call traffic. Standalone argus-mcp may omit it.
func WithToolAuditor(auditor ToolAuditor) ServerOption {
	return argusmcp.WithToolAuditor(auditor)
}

// AuditableToolAction reports whether a tools/call should be persisted.
func AuditableToolAction(tool string, args map[string]interface{}) (string, bool) {
	return argusmcp.AuditableToolAction(tool, args)
}

// ToolCatalogEntry is a read-only admin projection of one runtime MCP tool.
type ToolCatalogEntry = argusmcp.ToolCatalogEntry

// ToolCatalog returns the current tools() list with schema-generated call examples.
func ToolCatalog() []ToolCatalogEntry {
	return argusmcp.ToolCatalog()
}

// NewServer builds an MCP server that calls Argus HTTP APIs with the given bearer token.
func NewServer(apiBaseURL, bearerToken string, opts ...ServerOption) *sdkmcp.Server {
	return NewServerWithYakshaURL(apiBaseURL, bearerToken, "", opts...)
}

// NewServerWithYakshaURL builds an MCP server configured with an explicit Yaksha runtime origin.
func NewServerWithYakshaURL(apiBaseURL, bearerToken, yakshaURL string, opts ...ServerOption) *sdkmcp.Server {
	yakshaURL = strings.TrimSpace(yakshaURL)
	if yakshaURL == "" {
		yakshaURL = "http://127.0.0.1:8790"
	}
	return argusmcp.NewServer(argusmcp.NewClientWithYakshaURL(apiBaseURL, bearerToken, yakshaURL), opts...)
}

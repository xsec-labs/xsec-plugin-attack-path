// Package attackpath is the attack-path MCP server. XSEC Desktop owns the graph and its rules; every tool here is
// one host.tasktree method, run for the task the call belongs to.
package attackpath

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/xsec-labs/xsec-plugins/sdk/go/hostsdk"
)

const (
	serverName = "xsec-attack-path-mcp"
	// Version is the sidecar version reported in the MCP initialize result. It follows the plugin's own
	// version (com.xsec.attack-path), not the app version.
	Version = "2.5.0"

	// hostRequestTimeout bounds one Host call, so a hung Host cannot block a tool forever.
	hostRequestTimeout = 60 * time.Second
)

// NewServer builds the MCP server that forwards its tools to the Host at endpoint.
func NewServer(endpoint string) (*mcp.Server, error) {
	host, err := hostsdk.New(endpoint, hostRequestTimeout)
	if err != nil {
		return nil, err
	}
	server := mcp.NewServer(&mcp.Implementation{Name: serverName, Version: Version}, nil)
	for _, t := range treeTools {
		server.AddTool(t.descriptor(), func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			payload, err := forward(ctx, host, t, request)
			if err != nil {
				return errorResult(err), nil
			}
			return textResult(string(payload)), nil
		})
	}
	return server, nil
}

// forward runs t for the caller of request. Resolving the context first makes the Host refuse a tool that is not
// in the caller's allowlist; the tree method itself only checks the plugin's permissions and the caller's role.
func forward(ctx context.Context, host *hostsdk.Client, t treeTool, request *mcp.CallToolRequest) (json.RawMessage, error) {
	handle := hostsdk.Handle(request.Params.Meta)
	if _, err := host.ResolveContext(ctx, handle, t.name); err != nil {
		return nil, hostReason(err)
	}
	params := request.Params.Arguments
	if len(params) == 0 {
		params = json.RawMessage("{}")
	}
	var payload json.RawMessage
	if err := host.Call(ctx, handle, t.hostMethod, params, &payload); err != nil {
		return nil, hostReason(err)
	}
	return payload, nil
}

// hostReason keeps only the Host's own message when it refused a call: it says what to change (a missing field, a
// stale revision), and the RPC method and code do not help an Agent.
func hostReason(err error) error {
	if refused, ok := errors.AsType[*hostsdk.Error](err); ok {
		return errors.New(refused.Message)
	}
	return err
}

func errorResult(err error) *mcp.CallToolResult {
	text, _ := json.Marshal(map[string]string{"error": err.Error()})
	result := textResult(string(text))
	result.IsError = true
	return result
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

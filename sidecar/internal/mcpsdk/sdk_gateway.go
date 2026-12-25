package mcpsdk

import (
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// SDK gateway for the stdio MCP sidecars (attack-path, asset-discovery, browser). go-sdk may only be imported directly
// by this package (go/test/release TestReleaseBuildOnlyEmbeddedMCPImportsGoSDK), so the sidecars take the SDK's types
// and constructor from here. Names that clash with this package's own Server and ToolHandler carry a Stdio prefix, and
// the JSON-RPC types carry a JSONRPC prefix.
type (
	StdioServer      = sdk.Server
	StdioToolHandler = sdk.ToolHandler
	StdioTransport   = sdk.StdioTransport

	Transport  = sdk.Transport
	Connection = sdk.Connection

	Tool            = sdk.Tool
	ToolAnnotations = sdk.ToolAnnotations
	Content         = sdk.Content
	TextContent     = sdk.TextContent
	CallToolRequest = sdk.CallToolRequest
	CallToolResult  = sdk.CallToolResult

	Implementation                    = sdk.Implementation
	ServerOptions                     = sdk.ServerOptions
	ServerCapabilities                = sdk.ServerCapabilities
	ToolCapabilities                  = sdk.ToolCapabilities
	ResourceCapabilities              = sdk.ResourceCapabilities
	SubscribeRequest                  = sdk.SubscribeRequest
	UnsubscribeRequest                = sdk.UnsubscribeRequest
	ResourceUpdatedNotificationParams = sdk.ResourceUpdatedNotificationParams

	JSONRPCMessage  = jsonrpc.Message
	JSONRPCRequest  = jsonrpc.Request
	JSONRPCResponse = jsonrpc.Response
	JSONRPCError    = jsonrpc.Error
)

const (
	JSONRPCCodeInvalidParams  = jsonrpc.CodeInvalidParams
	JSONRPCCodeInvalidRequest = jsonrpc.CodeInvalidRequest
	JSONRPCCodeInternalError  = jsonrpc.CodeInternalError
)

// NewStdioServer is go-sdk's NewServer.
func NewStdioServer(implementation *Implementation, options *ServerOptions) *StdioServer {
	return sdk.NewServer(implementation, options)
}

package attackpath

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/mcpsdk"
)

const (
	serverName = "xsec-attack-path-mcp"
	// Version is the sidecar version reported in the MCP initialize result. It follows the plugin's own
	// version (com.xsec.attack-path), not the app version.
	Version = "2.4.1"

	resourceURIOrigin = "xsec://attack-path/"
)

// Server is the attack-path MCP server: graph tools over one store, resource-update notifications for mutations,
// and the Host control method.
type Server struct {
	store    *Store
	resolver ContextResolver
	mcp      *mcpsdk.StdioServer
}

// NewServer builds the MCP server over store. Each call's identity comes from resolver.
func NewServer(store *Store, resolver ContextResolver) *Server {
	s := &Server{store: store, resolver: resolver}
	s.mcp = mcpsdk.NewStdioServer(&mcpsdk.Implementation{Name: serverName, Version: Version}, &mcpsdk.ServerOptions{
		Capabilities: &mcpsdk.ServerCapabilities{
			Tools:     &mcpsdk.ToolCapabilities{},
			Resources: &mcpsdk.ResourceCapabilities{Subscribe: true},
		},
		SubscribeHandler:   s.subscribe,
		UnsubscribeHandler: s.unsubscribe,
	})
	for _, descriptor := range toolDescriptors() {
		s.mcp.AddTool(descriptor, s.handleCall)
	}
	return s
}

// Run serves the sidecar over transport until the peer disconnects. Control requests are answered before the MCP
// server sees them, because the SDK rejects methods it does not know.
func (s *Server) Run(ctx context.Context, transport mcpsdk.Transport) error {
	return s.mcp.Run(ctx, controlTransport{inner: transport, server: s})
}

func (s *Server) handleCall(ctx context.Context, request *mcpsdk.CallToolRequest) (*mcpsdk.CallToolResult, error) {
	result, err := s.execute(ctx, request)
	if err != nil {
		return toolError(err.Error()), nil
	}
	if result.mutated {
		s.notifyResourceUpdated(ctx, result.context, result.revision)
	}
	return toolResult(result.payload)
}

func (s *Server) execute(ctx context.Context, request *mcpsdk.CallToolRequest) (execution, error) {
	name := request.Params.Name
	host, err := s.resolver.Resolve(ctx, contextHandleFrom(request.Params.Meta), name)
	if err != nil {
		return execution{}, err
	}
	return dispatch(ctx, s.store, host, name, request.Params.Arguments)
}

func (s *Server) subscribe(_ context.Context, request *mcpsdk.SubscribeRequest) error {
	if !strings.HasPrefix(request.Params.URI, resourceURIOrigin) {
		return rpcError(mcpsdk.JSONRPCCodeInvalidParams, errors.New("attack-path resource URI is invalid"))
	}
	return nil
}

// unsubscribe accepts every unsubscribe: the SDK requires a handler whenever subscribe is set, and there is no
// per-URI state to release here.
func (s *Server) unsubscribe(context.Context, *mcpsdk.UnsubscribeRequest) error {
	return nil
}

// execution is one dispatched tool call: its payload and, for a mutation, the revision it produced.
type execution struct {
	context  HostContext
	payload  any
	mutated  bool
	revision int64
}

func dispatch(ctx context.Context, store *Store, host HostContext, name string, arguments json.RawMessage) (execution, error) {
	scope, err := attackPathScope(host)
	if err != nil {
		return execution{}, err
	}
	switch name {
	case "attack_path_node_create":
		var input CreateNode
		if err := decodeArguments(arguments, &input); err != nil {
			return execution{}, err
		}
		result, err := store.CreateNode(ctx, scope, input)
		return mutation(host, result, err)
	case "attack_path_node_update":
		var input UpdateNode
		if err := decodeArguments(arguments, &input); err != nil {
			return execution{}, err
		}
		result, err := store.UpdateNode(ctx, scope, input)
		return mutation(host, result, err)
	case "attack_path_node_get":
		var input struct {
			NodeID string `json:"nodeId"`
		}
		if err := decodeArguments(arguments, &input); err != nil {
			return execution{}, err
		}
		if input.NodeID == "" {
			return execution{}, errors.New("invalid attack-path arguments: missing field `nodeId`")
		}
		result, err := store.GetNode(ctx, scope, input.NodeID)
		return single(host, result, err)
	case "attack_path_node_delete":
		var input DeleteNode
		if err := decodeArguments(arguments, &input); err != nil {
			return execution{}, err
		}
		result, err := store.DeleteNode(ctx, scope, input)
		return mutation(host, result, err)
	case "attack_path_list":
		var filter ListNodesFilter
		if err := decodeArguments(arguments, &filter); err != nil {
			return execution{}, err
		}
		result, err := store.ListNodesFiltered(ctx, scope, filter)
		return list(host, result, err)
	case "attack_path_finding_add":
		var input AddFinding
		if err := decodeArguments(arguments, &input); err != nil {
			return execution{}, err
		}
		result, err := store.AddFinding(ctx, scope, input)
		return mutation(host, result, err)
	case "attack_path_finding_delete":
		var input DeleteFinding
		if err := decodeArguments(arguments, &input); err != nil {
			return execution{}, err
		}
		result, err := store.DeleteFinding(ctx, scope, input)
		return mutation(host, result, err)
	case "attack_path_findings_list":
		var filter ListFindingsFilter
		if err := decodeArguments(arguments, &filter); err != nil {
			return execution{}, err
		}
		result, err := store.ListFindingsFiltered(ctx, scope, filter)
		return list(host, result, err)
	case "attack_path_edge_create":
		var input CreateEdge
		if err := decodeArguments(arguments, &input); err != nil {
			return execution{}, err
		}
		result, err := store.CreateEdge(ctx, scope, input)
		return mutation(host, result, err)
	case "attack_path_edge_delete":
		var input DeleteEdge
		if err := decodeArguments(arguments, &input); err != nil {
			return execution{}, err
		}
		result, err := store.DeleteEdge(ctx, scope, input)
		return mutation(host, result, err)
	case "attack_path_edge_list":
		result, err := store.ListEdges(ctx, scope)
		return list(host, result, err)
	}
	return execution{}, fmt.Errorf("unknown attack-path MCP tool: %s", name)
}

// attackPathScope narrows a subagent identity to its node; every other role gets the assignment-level scope.
func attackPathScope(host HostContext) (Scope, error) {
	if host.Role == "sub" {
		if host.SubagentID == nil {
			return Scope{}, errors.New("subagent identity missing")
		}
		if host.NodeID == nil {
			return Scope{}, errors.New("subagent node scope missing")
		}
		return ForSubagent(host.AssignmentID, host.LeaseGeneration, *host.SubagentID, *host.NodeID)
	}
	return NewScope(host.AssignmentID, host.LeaseGeneration, host.Role)
}

// mutation is the payload of a write: the revision it left the scope at, and the item it wrote.
func mutation[T any](host HostContext, result Mutation[T], err error) (execution, error) {
	if err != nil {
		return execution{}, err
	}
	return execution{
		context:  host,
		payload:  map[string]any{"revision": result.Revision, "item": result.Value},
		mutated:  true,
		revision: result.Revision,
	}, nil
}

// list is the payload of a collection read.
func list[T any](host HostContext, result Read[T], err error) (execution, error) {
	if err != nil {
		return execution{}, err
	}
	return execution{
		context: host,
		payload: map[string]any{"revision": result.Revision, "items": result.Value},
	}, nil
}

// single is the payload of a one-node read: {"revision", "item"}, the same shape as mutation().
func single[T any](host HostContext, result Read[T], err error) (execution, error) {
	if err != nil {
		return execution{}, err
	}
	return execution{
		context: host,
		payload: map[string]any{"revision": result.Revision, "item": result.Value},
	}, nil
}

// decodeArguments reads one tool's argument object. Unknown fields are rejected, as the Rust deny_unknown_fields did.
func decodeArguments(arguments json.RawMessage, target any) error {
	raw := bytes.TrimSpace(arguments)
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("invalid attack-path arguments: %w", err)
	}
	return nil
}

// controlWire is the control request as the Host sends it: the ControlRequest fields plus the _meta that carries
// the context handle.
type controlWire struct {
	ControlRequest
	Meta map[string]any `json:"_meta"`
}

// control applies one Host operation under the identity its handle resolves to.
func (s *Server) control(ctx context.Context, params json.RawMessage) (json.RawMessage, *mcpsdk.JSONRPCError) {
	wire, err := decodeControl(params)
	if err != nil {
		return nil, rpcError(mcpsdk.JSONRPCCodeInvalidParams, err)
	}
	host, err := s.resolver.ResolveControl(ctx, contextHandleFrom(wire.Meta))
	if err != nil {
		return nil, rpcError(mcpsdk.JSONRPCCodeInvalidRequest, err)
	}
	scope, err := NewScope(host.AssignmentID, host.LeaseGeneration, host.Role)
	if err != nil {
		return nil, rpcError(mcpsdk.JSONRPCCodeInvalidRequest, err)
	}
	response, err := s.store.Control(ctx, scope, wire.ControlRequest)
	if err != nil {
		return nil, rpcError(mcpsdk.JSONRPCCodeInternalError, err)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		return nil, rpcError(mcpsdk.JSONRPCCodeInternalError, err)
	}
	return encoded, nil
}

// decodeControl reads a control request. operationId, expectedRevision and operation are required; resume is
// optional, and unknown fields are rejected.
func decodeControl(params json.RawMessage) (controlWire, error) {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return controlWire{}, errors.New("attack-path control params required")
	}
	var present map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &present); err != nil {
		return controlWire{}, err
	}
	for _, field := range []string{"operationId", "expectedRevision", "operation"} {
		if _, ok := present[field]; !ok {
			return controlWire{}, fmt.Errorf("missing field `%s`", field)
		}
	}
	var wire controlWire
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return controlWire{}, err
	}
	return wire, nil
}

// answerControl builds the JSON-RPC reply to one control request.
func (s *Server) answerControl(ctx context.Context, request *mcpsdk.JSONRPCRequest) *mcpsdk.JSONRPCResponse {
	result, rpcErr := s.control(ctx, request.Params)
	if rpcErr != nil {
		return &mcpsdk.JSONRPCResponse{ID: request.ID, Error: rpcErr}
	}
	return &mcpsdk.JSONRPCResponse{ID: request.ID, Result: result}
}

func (s *Server) notifyResourceUpdated(ctx context.Context, host HostContext, revision int64) {
	err := s.mcp.ResourceUpdated(ctx, &mcpsdk.ResourceUpdatedNotificationParams{URI: resourceURI(host, revision)})
	if err != nil {
		fmt.Fprintf(os.Stderr, "attack_path_mcp.resource_update_failed error=%v\n", err)
		return
	}
	fmt.Fprintln(os.Stderr, "attack_path_mcp.resource_update_sent")
}

// resourceURI is xsec://attack-path/<assignment>/<lease generation>/<revision>, with each segment escaped.
func resourceURI(host HostContext, revision int64) string {
	segments := []string{host.AssignmentID, strconv.FormatInt(host.LeaseGeneration, 10), strconv.FormatInt(revision, 10)}
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return resourceURIOrigin + strings.Join(segments, "/")
}

func contextHandleFrom(meta map[string]any) string {
	handle, _ := meta[contextHandleMetaKey].(string)
	return handle
}

func rpcError(code int64, err error) *mcpsdk.JSONRPCError {
	return &mcpsdk.JSONRPCError{Code: code, Message: err.Error()}
}

func toolResult(payload any) (*mcpsdk.CallToolResult, error) {
	text, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("serialize attack-path MCP response: %w", err)
	}
	return &mcpsdk.CallToolResult{Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: string(text)}}}, nil
}

func toolError(message string) *mcpsdk.CallToolResult {
	text, _ := json.Marshal(map[string]string{"error": message})
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: string(text)}},
		IsError: true,
	}
}

// controlTransport wraps the production transport so that control requests reach the sidecar's handler.
type controlTransport struct {
	inner  mcpsdk.Transport
	server *Server
}

func (t controlTransport) Connect(ctx context.Context) (mcpsdk.Connection, error) {
	connection, err := t.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &controlConnection{Connection: connection, server: t.server}, nil
}

// controlConnection answers ControlMethod requests itself and passes every other message to the SDK.
type controlConnection struct {
	mcpsdk.Connection
	server *Server
}

func (c *controlConnection) Read(ctx context.Context) (mcpsdk.JSONRPCMessage, error) {
	for {
		message, err := c.Connection.Read(ctx)
		if err != nil {
			return nil, err
		}
		request, ok := message.(*mcpsdk.JSONRPCRequest)
		if !ok || request.Method != ControlMethod {
			return message, nil
		}
		if !request.ID.IsValid() {
			// A control notification has no reply, so there is nothing to answer.
			continue
		}
		if err := c.Connection.Write(ctx, c.server.answerControl(ctx, request)); err != nil {
			return nil, err
		}
	}
}

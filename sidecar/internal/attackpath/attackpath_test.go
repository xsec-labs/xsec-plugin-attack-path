package attackpath

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const testAssignment = "assignment-1"

func openTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("open attack-path store: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func parentScope(t *testing.T) Scope {
	t.Helper()
	scope, err := NewScope(testAssignment, 0, "parent")
	if err != nil {
		t.Fatalf("parent scope: %v", err)
	}
	return scope
}

func subagentScope(t *testing.T, nodeID string) Scope {
	t.Helper()
	scope, err := ForSubagent(testAssignment, 0, "sub-1", nodeID)
	if err != nil {
		t.Fatalf("subagent scope: %v", err)
	}
	return scope
}

func stringPtr(value string) *string { return &value }

func int64Ptr(value int64) *int64 { return &value }

// fakeHost serves the Host's context route (host.context.resolve) for one parent identity and rejects every other handle.
func fakeHost(t *testing.T) *HostClient {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer handle-1" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var req struct {
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if req.Method != "host.context.resolve" {
			http.Error(w, "unexpected method: "+req.Method, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"pluginId":"attack-path","assignmentId":"assignment-1","leaseGeneration":0,`+
			`"role":"parent","scopes":["findings:write"],"artifactSha256":"artifact","capabilityHash":"capability",`+
			`"allowedTools":["attack_path_list"]}}`)
	}))
	t.Cleanup(server.Close)
	client, err := NewHostClient(server.URL + "/plugin-host-rpc")
	if err != nil {
		t.Fatalf("host client: %v", err)
	}
	return client
}

func TestNodeLifecycleAndRevisionGuards(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	root, err := store.CreateNode(ctx, scope, CreateNode{Title: "root"})
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	if root.Value.Kind != "trigger" || root.Value.TestValue != "unknown" || root.Value.Status != "pending" {
		t.Fatalf("new node defaults = kind %q test %q status %q", root.Value.Kind, root.Value.TestValue, root.Value.Status)
	}
	child, err := store.CreateNode(ctx, scope, CreateNode{Title: "child", ParentID: stringPtr(root.Value.ID)})
	if err != nil {
		t.Fatalf("create child: %v", err)
	}
	if _, err := store.DeleteNode(ctx, scope, DeleteNode{NodeID: root.Value.ID}); err == nil {
		t.Fatal("deleted a node that still has children")
	}

	status := "running"
	if _, err := store.UpdateNode(ctx, scope, UpdateNode{NodeID: child.Value.ID, Status: &status, ExpectedRevision: int64Ptr(0)}); err == nil {
		t.Fatal("update accepted a stale expected revision")
	}
	read, err := store.GetNode(ctx, scope, child.Value.ID)
	if err != nil {
		t.Fatalf("read child: %v", err)
	}
	updated, err := store.UpdateNode(ctx, scope, UpdateNode{NodeID: child.Value.ID, Status: &status, ExpectedRevision: &read.Revision})
	if err != nil {
		t.Fatalf("update child at current revision: %v", err)
	}
	if updated.Value.Status != "running" || updated.Revision <= read.Revision {
		t.Fatalf("update status %q revision %d after %d", updated.Value.Status, updated.Revision, read.Revision)
	}
	if _, err := store.DeleteNode(ctx, scope, DeleteNode{NodeID: child.Value.ID}); err != nil {
		t.Fatalf("delete empty child: %v", err)
	}
	if _, err := store.DeleteNode(ctx, scope, DeleteNode{NodeID: root.Value.ID}); err != nil {
		t.Fatalf("delete root after its child: %v", err)
	}
}

// 同一分配、同一租约代只能有一个 kind=root 节点；另一租约代或另一分配不受影响，已有非根节点照常可写。
func TestSecondRootIsRejectedOnlyWithinItsLeaseGeneration(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	root, err := store.CreateNode(ctx, scope, CreateNode{Title: "root", Kind: stringPtr("root")})
	if err != nil {
		t.Fatalf("create first root: %v", err)
	}
	if root.Value.Kind != "root" || root.Value.NodeType != "root" {
		t.Fatalf("first root kind %q node type %q, want root and root", root.Value.Kind, root.Value.NodeType)
	}
	if _, err := store.CreateNode(ctx, scope, CreateNode{Title: "second root", Kind: stringPtr("root")}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second root error = %v, want a rejection saying the root already exists", err)
	}
	if _, err := store.CreateNode(ctx, scope, CreateNode{Title: "phase", ParentID: stringPtr(root.Value.ID), Kind: stringPtr("phase")}); err != nil {
		t.Fatalf("create non-root node after the rejected root: %v", err)
	}
	list, err := store.ListNodes(ctx, scope)
	if err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	if len(list.Value) != 2 {
		t.Fatalf("nodes after the rejected root = %d, want the first root and the phase node only", len(list.Value))
	}

	nextLease, err := NewScope(testAssignment, 1, "parent")
	if err != nil {
		t.Fatalf("next lease scope: %v", err)
	}
	// 这一租约代里先有非根节点：规则只看 kind=root 的节点，根照常能建。
	if _, err := store.CreateNode(ctx, nextLease, CreateNode{Title: "loose fact", Kind: stringPtr("fact")}); err != nil {
		t.Fatalf("non-root node in lease generation 1: %v", err)
	}
	if _, err := store.CreateNode(ctx, nextLease, CreateNode{Title: "root of lease 1", Kind: stringPtr("root")}); err != nil {
		t.Fatalf("root in lease generation 1: %v", err)
	}
	otherAssignment, err := NewScope("assignment-2", 0, "parent")
	if err != nil {
		t.Fatalf("other assignment scope: %v", err)
	}
	if _, err := store.CreateNode(ctx, otherAssignment, CreateNode{Title: "root of assignment-2", Kind: stringPtr("root")}); err != nil {
		t.Fatalf("root in another assignment: %v", err)
	}
}

// node_get 与写操作一样只返回 {revision, item}，不再把同一个节点重复放进 items。
func TestNodeGetPayloadIsOneItemLikeMutations(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	created, err := store.CreateNode(ctx, parentScope(t), CreateNode{Title: "root"})
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	host := HostContext{AssignmentID: testAssignment, Role: "parent"}
	got, err := dispatch(ctx, store, host, "attack_path_node_get", json.RawMessage(`{"nodeId":"`+created.Value.ID+`"}`))
	if err != nil {
		t.Fatalf("node_get: %v", err)
	}
	payload, ok := got.payload.(map[string]any)
	if !ok {
		t.Fatalf("node_get payload is %T, want an object", got.payload)
	}
	if _, ok := payload["revision"]; !ok {
		t.Fatal("node_get payload has no revision")
	}
	if _, ok := payload["item"]; !ok {
		t.Fatal("node_get payload has no item")
	}
	if _, ok := payload["items"]; ok {
		t.Fatal("node_get payload repeats the node under items")
	}
}

func TestSubagentScopeOnlyTouchesItsOwnNode(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	parent := parentScope(t)
	first, err := store.CreateNode(ctx, parent, CreateNode{Title: "first"})
	if err != nil {
		t.Fatalf("create first: %v", err)
	}
	second, err := store.CreateNode(ctx, parent, CreateNode{Title: "second"})
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	sub := subagentScope(t, first.Value.ID)

	if _, err := store.CreateNode(ctx, sub, CreateNode{Title: "nested"}); err == nil {
		t.Fatal("subagent created a node")
	}
	if _, err := store.DeleteNode(ctx, sub, DeleteNode{NodeID: first.Value.ID}); err == nil {
		t.Fatal("subagent deleted a node")
	}
	status := "running"
	if _, err := store.UpdateNode(ctx, sub, UpdateNode{NodeID: second.Value.ID, Status: &status}); err == nil {
		t.Fatal("subagent updated another node")
	}
	if _, err := store.GetNode(ctx, sub, second.Value.ID); err == nil {
		t.Fatal("subagent read another node")
	}
	if _, err := store.GetNode(ctx, sub, first.Value.ID); err != nil {
		t.Fatalf("subagent read its own node: %v", err)
	}
}

func TestFindingsKeepCanonicalDataAndUpsertByFingerprint(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)
	node, err := store.CreateNode(ctx, scope, CreateNode{Title: "target"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	added, err := store.AddFinding(ctx, scope, AddFinding{
		Fingerprint: "fp-1",
		Title:       "one",
		NodeID:      &node.Value.ID,
		Data:        json.RawMessage(`{"b":2,"a":{"z":1,"y":[1,2]}}`),
	})
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}
	const wantData = `{"a":{"y":[1,2],"z":1},"b":2}`
	if string(added.Value.Data) != wantData {
		t.Fatalf("stored data = %s, want %s", added.Value.Data, wantData)
	}
	renamed, err := store.AddFinding(ctx, scope, AddFinding{Fingerprint: "fp-1", Title: "renamed"})
	if err != nil {
		t.Fatalf("upsert finding: %v", err)
	}
	if renamed.Value.Title != "renamed" || string(renamed.Value.Data) != wantData {
		t.Fatalf("upsert title %q data %s; want renamed with data kept", renamed.Value.Title, renamed.Value.Data)
	}

	sub := subagentScope(t, node.Value.ID)
	if _, err := store.DeleteFinding(ctx, sub, DeleteFinding{Fingerprint: "fp-1"}); err == nil {
		t.Fatal("subagent deleted a finding")
	}
	if _, err := store.AddFinding(ctx, sub, AddFinding{Fingerprint: "fp-2", Title: "elsewhere"}); err == nil {
		t.Fatal("subagent filed a finding without its node")
	}
	if _, err := store.DeleteFinding(ctx, scope, DeleteFinding{Fingerprint: "fp-1"}); err != nil {
		t.Fatalf("parent delete finding: %v", err)
	}
}

func TestControlBindReplayConflictAndComplete(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)
	node, err := store.CreateNode(ctx, scope, CreateNode{Title: "work"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	bind := ControlRequest{
		OperationID:      "op-bind-1",
		ExpectedRevision: node.Revision,
		Operation:        ControlOperation{Type: "bind", NodeID: node.Value.ID, SubagentID: "sub-1", PageGroupID: "group-1"},
	}
	first, err := store.Control(ctx, scope, bind)
	if err != nil || first.Status != "completed" || first.Replayed {
		t.Fatalf("bind = %+v, %v", first, err)
	}
	again, err := store.Control(ctx, scope, bind)
	if err != nil || !again.Replayed || again.Status != "completed" {
		t.Fatalf("replay = %+v, %v", again, err)
	}
	other := bind
	other.Operation.SubagentID = "sub-2"
	if _, err := store.Control(ctx, scope, other); err == nil {
		t.Fatal("reused an operation ID for a different request")
	}

	stale := ControlRequest{
		OperationID:      "op-stale-1",
		ExpectedRevision: 0,
		Operation:        ControlOperation{Type: "release", NodeID: node.Value.ID, SubagentID: "sub-1"},
	}
	failed, err := store.Control(ctx, scope, stale)
	if err != nil || failed.Status != "failed" {
		t.Fatalf("stale release = %+v, %v; want a recorded failure", failed, err)
	}

	complete := ControlRequest{
		OperationID:      "op-complete-1",
		ExpectedRevision: first.Revision,
		Operation:        ControlOperation{Type: "complete", SubagentID: "sub-1", Status: "done", Conclusion: stringPtr("checked")},
	}
	done, err := store.Control(ctx, scope, complete)
	if err != nil || done.Status != "completed" {
		t.Fatalf("complete = %+v, %v", done, err)
	}
	read, err := store.GetNode(ctx, scope, node.Value.ID)
	if err != nil || read.Value.Status != "done" {
		t.Fatalf("node after complete = %+v, %v", read.Value, err)
	}
}

func TestReleaseRequiresTheNodeThatOwnsTheSession(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)
	owner, err := store.CreateNode(ctx, scope, CreateNode{Title: "owner"})
	if err != nil {
		t.Fatalf("create owner node: %v", err)
	}
	other, err := store.CreateNode(ctx, scope, CreateNode{Title: "other"})
	if err != nil {
		t.Fatalf("create other node: %v", err)
	}
	bound, err := store.Control(ctx, scope, ControlRequest{
		OperationID:      "op-bind",
		ExpectedRevision: other.Revision,
		Operation:        ControlOperation{Type: "bind", NodeID: owner.Value.ID, SubagentID: "sub-1", PageGroupID: "group-1"},
	})
	if err != nil || bound.Status != "completed" {
		t.Fatalf("bind = %+v, %v", bound, err)
	}
	count := func(query string) int {
		t.Helper()
		var n int
		if err := store.db.QueryRowContext(ctx, query).Scan(&n); err != nil {
			t.Fatalf("count %q: %v", query, err)
		}
		return n
	}

	wrong, err := store.Control(ctx, scope, ControlRequest{
		OperationID:      "op-release-other",
		ExpectedRevision: bound.Revision,
		Operation:        ControlOperation{Type: "release", NodeID: other.Value.ID, SubagentID: "sub-1"},
	})
	if err != nil || wrong.Status != "failed" {
		t.Fatalf("release through another node = %+v, %v; want a recorded failure", wrong, err)
	}
	if n := count("SELECT COUNT(*) FROM subagent_sessions WHERE id='sub-1'"); n != 1 {
		t.Fatalf("failed release left %d sessions; want the session kept", n)
	}
	if n := count("SELECT COUNT(*) FROM tree_nodes WHERE id='" + owner.Value.ID + "' AND subagent_id='sub-1'"); n != 1 {
		t.Fatal("failed release unbound the owner node")
	}

	released, err := store.Control(ctx, scope, ControlRequest{
		OperationID:      "op-release-owner",
		ExpectedRevision: wrong.Revision,
		Operation:        ControlOperation{Type: "release", NodeID: owner.Value.ID, SubagentID: "sub-1"},
	})
	if err != nil || released.Status != "completed" {
		t.Fatalf("release through the owner = %+v, %v", released, err)
	}
	if n := count("SELECT COUNT(*) FROM subagent_sessions WHERE id='sub-1'"); n != 0 {
		t.Fatalf("release left %d sessions; want none", n)
	}
	if n := count("SELECT COUNT(*) FROM tree_nodes WHERE id='" + owner.Value.ID + "' AND subagent_id IS NULL"); n != 1 {
		t.Fatal("release did not unbind the owner node")
	}
}

func TestControlOperationWireForm(t *testing.T) {
	encoded, err := json.Marshal(ControlOperation{Type: "cleanup"})
	if err != nil || string(encoded) != `{"type":"cleanup"}` {
		t.Fatalf("cleanup wire form = %s, %v", encoded, err)
	}
	var op ControlOperation
	if err := json.Unmarshal([]byte(`{"type":"release","nodeId":"n","subagentId":"s"}`), &op); err != nil || op.NodeID != "n" {
		t.Fatalf("release decode = %+v, %v", op, err)
	}
	rejected := []string{
		`{"type":"release","nodeId":"n","subagentId":"s","extra":1}`,
		`{"type":"bind","nodeId":"n","subagentId":"s"}`,
		`{"type":"nope"}`,
		`{"nodeId":"n"}`,
	}
	for _, raw := range rejected {
		if err := json.Unmarshal([]byte(raw), &op); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestHostEndpointMustBeLoopbackRoute(t *testing.T) {
	if err := validateEndpoint("http://127.0.0.1:4321/plugin-host-rpc"); err != nil {
		t.Fatalf("valid endpoint rejected: %v", err)
	}
	invalid := []string{
		"",
		"https://127.0.0.1:4321/plugin-host-rpc",
		"http://localhost:4321/plugin-host-rpc",
		"http://127.0.0.1/plugin-host-rpc",
		"http://127.0.0.1:0/plugin-host-rpc",
		"http://127.0.0.1:4321/other",
		"http://127.0.0.1:4321/plugin-host-rpc?x=1",
		"http://127.0.0.1:4321/plugin-host-rpc#",
		"http://user@127.0.0.1:4321/plugin-host-rpc",
	}
	for _, endpoint := range invalid {
		if err := validateEndpoint(endpoint); err == nil {
			t.Fatalf("accepted endpoint %q", endpoint)
		}
	}
}

func TestHostContextRoleAndAllowlistRules(t *testing.T) {
	parent := HostContext{
		AssignmentID:   testAssignment,
		Role:           "parent",
		Scopes:         []string{"findings:write"},
		ArtifactSHA256: stringPtr("artifact"),
		CapabilityHash: stringPtr("capability"),
		AllowedTools:   []string{"attack_path_list"},
	}
	if err := parent.validate("attack_path_list"); err != nil {
		t.Fatalf("parent with allowed tool rejected: %v", err)
	}
	if err := parent.validate("attack_path_node_delete"); err == nil {
		t.Fatal("tool outside the allowlist accepted")
	}
	if err := parent.validate(ControlMethod); err != nil {
		t.Fatalf("parent control rejected: %v", err)
	}
	incomplete := parent
	incomplete.CapabilityHash = nil
	if err := incomplete.validate("attack_path_list"); err == nil {
		t.Fatal("context without a capability hash accepted")
	}

	sub := HostContext{
		AssignmentID:   testAssignment,
		Role:           "sub",
		SubagentID:     stringPtr("sub-1"),
		NodeID:         stringPtr("node-1"),
		ArtifactSHA256: stringPtr("artifact"),
		CapabilityHash: stringPtr("capability"),
		AllowedTools:   []string{"attack_path_node_get"},
	}
	if err := sub.validate("attack_path_node_get"); err != nil {
		t.Fatalf("subagent read rejected: %v", err)
	}
	if err := sub.validate("attack_path_node_create"); err == nil {
		t.Fatal("subagent allowed to create nodes")
	}
	if err := sub.validate(ControlMethod); err == nil {
		t.Fatal("subagent allowed to call control")
	}
}

func TestEmbeddedContextUsesBearerHandle(t *testing.T) {
	client := fakeHost(t)
	host, err := client.Context(context.Background(), "handle-1", "attack_path_list")
	if err != nil || host.AssignmentID != testAssignment || host.Role != "parent" {
		t.Fatalf("context = %+v, %v", host, err)
	}
	if _, err := client.Context(context.Background(), "other", "attack_path_list"); err == nil {
		t.Fatal("host accepted a foreign handle")
	}
}

// scriptedConnection feeds canned messages to a wrapped connection and records what it writes back.
type scriptedConnection struct {
	reads  []jsonrpc.Message
	writes []jsonrpc.Message
}

func (c *scriptedConnection) Read(context.Context) (jsonrpc.Message, error) {
	if len(c.reads) == 0 {
		return nil, io.EOF
	}
	next := c.reads[0]
	c.reads = c.reads[1:]
	return next, nil
}

func (c *scriptedConnection) Write(_ context.Context, message jsonrpc.Message) error {
	c.writes = append(c.writes, message)
	return nil
}

func (c *scriptedConnection) Close() error { return nil }

func (c *scriptedConnection) SessionID() string { return "" }

func TestControlRequestsAreAnsweredBeforeTheSDKSeesThem(t *testing.T) {
	store := openTestStore(t)
	server := NewServer(store, EmbeddedResolver(fakeHost(t)))
	id1, err := jsonrpc.MakeID(float64(1))
	if err != nil {
		t.Fatal(err)
	}
	id2, err := jsonrpc.MakeID(float64(2))
	if err != nil {
		t.Fatal(err)
	}
	id3, err := jsonrpc.MakeID(float64(3))
	if err != nil {
		t.Fatal(err)
	}
	good := &jsonrpc.Request{ID: id1, Method: ControlMethod, Params: json.RawMessage(
		`{"operationId":"op-1","expectedRevision":0,"operation":{"type":"cleanup"},` +
			`"_meta":{"com.xsec.desktop/contextHandle":"handle-1"}}`)}
	missingRevision := &jsonrpc.Request{ID: id2, Method: ControlMethod, Params: json.RawMessage(
		`{"operationId":"op-2","operation":{"type":"cleanup"},` +
			`"_meta":{"com.xsec.desktop/contextHandle":"handle-1"}}`)}
	listTools := &jsonrpc.Request{ID: id3, Method: "tools/list"}

	inner := &scriptedConnection{reads: []jsonrpc.Message{good, missingRevision, listTools}}
	wrapped := &controlConnection{Connection: inner, server: server}

	forwarded, err := wrapped.Read(context.Background())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if request, ok := forwarded.(*jsonrpc.Request); !ok || request.Method != "tools/list" {
		t.Fatalf("forwarded %#v; want only the non-control request", forwarded)
	}
	if _, err := wrapped.Read(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("second read error = %v; want EOF", err)
	}
	if len(inner.writes) != 2 {
		t.Fatalf("wrote %d replies, want 2", len(inner.writes))
	}
	okReply, ok := inner.writes[0].(*jsonrpc.Response)
	if !ok || okReply.Error != nil {
		t.Fatalf("control reply = %#v", inner.writes[0])
	}
	var response ControlResponse
	if err := json.Unmarshal(okReply.Result, &response); err != nil || response.Status != "completed" {
		t.Fatalf("control result = %s, %v", okReply.Result, err)
	}
	badReply, ok := inner.writes[1].(*jsonrpc.Response)
	if !ok || badReply.Error == nil {
		t.Fatalf("missing expectedRevision reply = %#v; want an error", inner.writes[1])
	}
	if wire, ok := badReply.Error.(*jsonrpc.Error); !ok || wire.Code != jsonrpc.CodeInvalidParams {
		t.Fatalf("missing expectedRevision error = %#v; want invalid params", badReply.Error)
	}
}

func TestControlIsUnavailableStandalone(t *testing.T) {
	server := NewServer(openTestStore(t), StandaloneResolver())
	_, rpcErr := server.control(context.Background(), json.RawMessage(
		`{"operationId":"op-1","expectedRevision":0,"operation":{"type":"cleanup"}}`))
	if rpcErr == nil || rpcErr.Code != jsonrpc.CodeInvalidRequest {
		t.Fatalf("standalone control error = %#v; want invalid request", rpcErr)
	}
}

func TestMCPServerOverInMemoryTransport(t *testing.T) {
	store := openTestStore(t)
	server := NewServer(store, StandaloneResolver())
	clientTransport, serverTransport := sdk.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.Run(ctx, serverTransport)

	client := sdk.NewClient(&sdk.Implementation{Name: "attack-path-test", Version: "0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer session.Close()

	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != len(toolDescriptors()) {
		t.Fatalf("list tools = %d, %v; want %d", len(tools.Tools), err, len(toolDescriptors()))
	}
	listed := map[string]bool{}
	for _, tool := range tools.Tools {
		listed[tool.Name] = true
	}
	for _, name := range []string{"attack_path_edge_create", "attack_path_edge_list"} {
		if !listed[name] {
			t.Fatalf("%s is not listed over MCP", name)
		}
	}

	created, err := session.CallTool(ctx, &sdk.CallToolParams{
		Name:      "attack_path_node_create",
		Arguments: map[string]any{"title": "from mcp"},
	})
	if err != nil || created.IsError {
		t.Fatalf("create over MCP = %+v, %v", created, err)
	}
	text := created.Content[0].(*sdk.TextContent).Text
	if !strings.Contains(text, `"revision":1`) || !strings.Contains(text, `"title":"from mcp"`) {
		t.Fatalf("create payload = %s", text)
	}

	typed, err := session.CallTool(ctx, &sdk.CallToolParams{
		Name:      "attack_path_node_create",
		Arguments: map[string]any{"title": "typed over mcp", "type": "vuln", "priority": 7},
	})
	if err != nil || typed.IsError {
		t.Fatalf("create typed node over MCP = %+v, %v", typed, err)
	}
	typedText := typed.Content[0].(*sdk.TextContent).Text
	if !strings.Contains(typedText, `"nodeType":"vuln"`) || !strings.Contains(typedText, `"priority":7`) {
		t.Fatalf("typed node payload = %s", typedText)
	}
	var created0, typed0 struct {
		Item struct {
			ID string `json:"id"`
		} `json:"item"`
	}
	if err := json.Unmarshal([]byte(text), &created0); err != nil {
		t.Fatalf("decode created node: %v", err)
	}
	if err := json.Unmarshal([]byte(typedText), &typed0); err != nil {
		t.Fatalf("decode typed node: %v", err)
	}
	edge, err := session.CallTool(ctx, &sdk.CallToolParams{
		Name:      "attack_path_edge_create",
		Arguments: map[string]any{"fromId": created0.Item.ID, "toId": typed0.Item.ID, "type": "prove", "label": "proof"},
	})
	if err != nil || edge.IsError {
		t.Fatalf("create edge over MCP = %+v, %v", edge, err)
	}
	edges, err := session.CallTool(ctx, &sdk.CallToolParams{Name: "attack_path_edge_list", Arguments: map[string]any{}})
	if err != nil || edges.IsError {
		t.Fatalf("list edges over MCP = %+v, %v", edges, err)
	}
	if edgeText := edges.Content[0].(*sdk.TextContent).Text; !strings.Contains(edgeText, `"type":"prove"`) || !strings.Contains(edgeText, `"fromId":"`+created0.Item.ID+`"`) {
		t.Fatalf("edge list = %s", edgeText)
	}

	// The SDK refuses unregistered tool names with a protocol error before the handler runs; either form is a failure.
	unknown, err := session.CallTool(ctx, &sdk.CallToolParams{Name: "attack_path_nope", Arguments: map[string]any{}})
	if err == nil && !unknown.IsError {
		t.Fatalf("unknown tool = %+v; want a failure", unknown)
	}

	extra, err := session.CallTool(ctx, &sdk.CallToolParams{
		Name:      "attack_path_node_create",
		Arguments: map[string]any{"title": "x", "unexpected": true},
	})
	if err != nil || !extra.IsError {
		t.Fatalf("unknown field = %+v, %v; want a tool error", extra, err)
	}

	if err := session.Subscribe(ctx, &sdk.SubscribeParams{URI: "xsec://attack-path/standalone/0/1"}); err != nil {
		t.Fatalf("subscribe to attack-path resource: %v", err)
	}
	// The new-protocol client returns from Subscribe before the server answers, so the URI rule is checked on the
	// handler itself.
	if err := server.subscribe(ctx, &sdk.SubscribeRequest{Params: &sdk.SubscribeParams{URI: "file:///etc/passwd"}}); err == nil {
		t.Fatal("handler accepted a non attack-path URI")
	}
	if err := server.subscribe(ctx, &sdk.SubscribeRequest{Params: &sdk.SubscribeParams{URI: "xsec://attack-path/a/0/1"}}); err != nil {
		t.Fatalf("handler rejected an attack-path URI: %v", err)
	}
}

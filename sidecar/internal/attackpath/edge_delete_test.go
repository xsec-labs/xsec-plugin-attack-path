package attackpath

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/treetype"
)

func TestDeleteEdgeValidationScopingAndFence(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	root := createTypedNode(t, store, scope, CreateNode{Title: "root", Type: stringPtr(treetype.NodeRoot)})
	fact := createTypedNode(t, store, scope, CreateNode{Title: "fact", Type: stringPtr(treetype.NodeFact), ParentID: stringPtr(root.ID)})
	vuln := createTypedNode(t, store, scope, CreateNode{Title: "vuln", Type: stringPtr(treetype.NodeVuln), ParentID: stringPtr(root.ID)})
	label := "confirmed"
	if _, err := store.CreateEdge(ctx, scope, CreateEdge{
		FromID: fact.ID, ToID: vuln.ID, Type: treetype.EdgeProve, Label: &label,
	}); err != nil {
		t.Fatalf("create prove edge: %v", err)
	}

	deleted, err := store.DeleteEdge(ctx, scope, DeleteEdge{FromID: fact.ID, ToID: vuln.ID, Type: treetype.EdgeProve})
	if err != nil {
		t.Fatalf("delete prove edge: %v", err)
	}
	if deleted.Value.FromID != fact.ID || deleted.Value.ToID != vuln.ID || deleted.Value.Label == nil || *deleted.Value.Label != label {
		t.Fatalf("deleted edge = %+v", deleted.Value)
	}

	// Deleting again fails fast and does not advance revision.
	if _, err := store.DeleteEdge(ctx, scope, DeleteEdge{FromID: fact.ID, ToID: vuln.ID, Type: treetype.EdgeProve}); err == nil {
		t.Fatal("deleting missing edge succeeded")
	}
	edgesAfter, err := store.ListEdges(ctx, scope)
	if err != nil || edgesAfter.Revision != deleted.Revision {
		t.Fatalf("revision after failed delete = %d (err=%v), want %d", edgesAfter.Revision, err, deleted.Revision)
	}

	for i, bad := range []DeleteEdge{
		{FromID: root.ID, ToID: fact.ID, Type: treetype.EdgeDerive},
		{FromID: fact.ID, ToID: vuln.ID, Type: treetype.EdgeProduce},
		{FromID: fact.ID, ToID: fact.ID, Type: treetype.EdgeProve},
		{FromID: fact.ID, ToID: createForeignNode(t, store, ctx), Type: treetype.EdgeProve},
	} {
		if _, err := store.DeleteEdge(ctx, scope, bad); err == nil {
			t.Fatalf("invalid edge delete %d accepted", i)
		}
	}

	sub := subagentScope(t, fact.ID)
	if _, err := store.DeleteEdge(ctx, sub, DeleteEdge{FromID: fact.ID, ToID: vuln.ID, Type: treetype.EdgeProve}); err == nil {
		t.Fatal("subagent deleted an edge")
	}
}

func TestDeleteEdgeRejectsFencedScope(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	a := createTypedNode(t, store, scope, CreateNode{Title: "intent a", Type: stringPtr(treetype.NodeIntent)})
	b := createTypedNode(t, store, scope, CreateNode{Title: "intent b", Type: stringPtr(treetype.NodeIntent)})
	edge, err := store.CreateEdge(ctx, scope, CreateEdge{FromID: a.ID, ToID: b.ID, Type: treetype.EdgeIntentChain})
	if err != nil {
		t.Fatalf("create edge: %v", err)
	}
	if _, err := store.db.ExecContext(ctx,
		"INSERT INTO scope_write_fences(assignment_id,lease_generation,revision,reason,created_at) VALUES(?1,?2,?3,'report_finalization',1)",
		scope.assignmentID, scope.leaseGeneration, edge.Revision,
	); err != nil {
		t.Fatalf("install write fence: %v", err)
	}
	if _, err := store.DeleteEdge(ctx, scope, DeleteEdge{FromID: a.ID, ToID: b.ID, Type: treetype.EdgeIntentChain}); err == nil {
		t.Fatal("deleted edge behind report write fence")
	}
}

func TestMCPUsabilityToolsRoundTrip(t *testing.T) {
	store := openTestStore(t)
	server := NewServer(store, StandaloneResolver())
	clientTransport, serverTransport := sdk.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.Run(ctx, serverTransport)

	client := sdk.NewClient(&sdk.Implementation{Name: "attack-path-usability-test", Version: "0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer session.Close()

	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	descriptions := map[string]string{}
	for _, tool := range tools.Tools {
		descriptions[tool.Name] = tool.Description
	}
	if _, ok := descriptions["attack_path_edge_delete"]; !ok {
		t.Fatal("attack_path_edge_delete is missing from MCP tools/list")
	}
	if strings.Contains(strings.ToLower(descriptions["attack_path_node_delete"]), "empty") {
		t.Fatalf("attack_path_node_delete description still says empty: %q", descriptions["attack_path_node_delete"])
	}

	rootID := mcpCreateNode(t, ctx, session, map[string]any{"title": "root", "type": "root"})
	goalA := mcpCreateNode(t, ctx, session, map[string]any{"title": "goal A", "type": "goal", "priority": 9, "parentId": rootID})
	goalB := mcpCreateNode(t, ctx, session, map[string]any{"title": "goal B", "type": "goal", "priority": 7, "parentId": rootID})
	intent := mcpCreateNode(t, ctx, session, map[string]any{"title": "try login", "type": "intent", "priority": 5, "parentId": goalA})

	updated := mcpCallOK(t, ctx, session, "attack_path_node_update", map[string]any{
		"nodeId": intent, "title": "test /api/login sqli", "priority": 8, "parentId": goalB,
	})
	if !strings.Contains(updated, `"title":"test /api/login sqli"`) || !strings.Contains(updated, `"priority":8`) ||
		!strings.Contains(updated, `"parentId":"`+goalB+`"`) {
		t.Fatalf("updated payload = %s", updated)
	}

	mcpCallOK(t, ctx, session, "attack_path_edge_create", map[string]any{
		"fromId": goalA, "toId": intent, "type": "intent_chain",
	})
	mcpCallOK(t, ctx, session, "attack_path_edge_delete", map[string]any{
		"fromId": goalA, "toId": intent, "type": "intent_chain",
	})
	edges := mcpCallOK(t, ctx, session, "attack_path_edge_list", map[string]any{})
	if strings.Contains(edges, `"type":"intent_chain"`) {
		t.Fatalf("deleted edge still listed: %s", edges)
	}

	listed := mcpCallOK(t, ctx, session, "attack_path_list", map[string]any{
		"type": "intent", "status": "pending", "minPriority": 8, "sortBy": "priority",
	})
	if !strings.Contains(listed, intent) || strings.Contains(listed, goalA) {
		t.Fatalf("filtered list = %s", listed)
	}

	mcpCallOK(t, ctx, session, "attack_path_finding_add", map[string]any{
		"fingerprint": "sqli:login", "title": "SQLi", "nodeId": intent, "severity": "high",
	})
	findings := mcpCallOK(t, ctx, session, "attack_path_findings_list", map[string]any{"nodeId": intent})
	if !strings.Contains(findings, `"fingerprint":"sqli:login"`) {
		t.Fatalf("filtered findings = %s", findings)
	}
}

func mcpCreateNode(t *testing.T, ctx context.Context, session *sdk.ClientSession, args map[string]any) string {
	t.Helper()
	text := mcpCallOK(t, ctx, session, "attack_path_node_create", args)
	var out struct {
		Item struct {
			ID string `json:"id"`
		} `json:"item"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil || out.Item.ID == "" {
		t.Fatalf("decode created node from %s: %v", text, err)
	}
	return out.Item.ID
}

func mcpCallOK(t *testing.T, ctx context.Context, session *sdk.ClientSession, name string, args map[string]any) string {
	t.Helper()
	res, err := session.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil || res.IsError {
		t.Fatalf("%s failed: res=%+v err=%v", name, res, err)
	}
	return res.Content[0].(*sdk.TextContent).Text
}

package attackpath

import (
	"context"
	"strings"
	"testing"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/treetype"
)

func TestUpdateNodeMutableFieldsAndSubagentRestrictions(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	created := createTypedNode(t, store, scope, CreateNode{
		Title: "initial", Type: stringPtr(treetype.NodeIntent), Priority: int64Ptr(4),
		Target: stringPtr("https://a.test"), Brief: stringPtr("old brief"),
	})

	updated, err := store.UpdateNode(ctx, scope, UpdateNode{
		NodeID: created.ID, Title: stringPtr("refined"), Priority: int64Ptr(8),
		Target: stringPtr("https://b.test"), Brief: stringPtr("new brief"),
	})
	if err != nil {
		t.Fatalf("parent update mutable fields: %v", err)
	}
	got := updated.Value
	if got.Title != "refined" || got.NodeType != treetype.NodeIntent || got.Priority == nil || *got.Priority != 8 {
		t.Fatalf("updated node = %+v, want refined intent with priority 8", got)
	}
	if got.Target == nil || *got.Target != "https://b.test" || got.Brief == nil || *got.Brief != "new brief" {
		t.Fatalf("updated target/brief = %v / %v", got.Target, got.Brief)
	}

	for i, bad := range []UpdateNode{
		{NodeID: created.ID, Priority: int64Ptr(-1)},
		{NodeID: created.ID, Priority: int64Ptr(10)},
		{NodeID: created.ID, Title: stringPtr("   ")},
		{NodeID: created.ID, ExpectedRevision: int64Ptr(-1)},
	} {
		if _, err := store.UpdateNode(ctx, scope, bad); err == nil {
			t.Fatalf("invalid update %d accepted", i)
		}
	}

	sub := subagentScope(t, created.ID)
	if _, err := store.UpdateNode(ctx, sub, UpdateNode{NodeID: created.ID, Status: stringPtr("done"), Conclusion: stringPtr("ok")}); err != nil {
		t.Fatalf("subagent status/conclusion update failed: %v", err)
	}
	for i, blocked := range []UpdateNode{
		{NodeID: created.ID, Title: stringPtr("hijack")},
		{NodeID: created.ID, Brief: stringPtr("hijack")},
		{NodeID: created.ID, Target: stringPtr("hijack")},
		{NodeID: created.ID, Priority: int64Ptr(9)},
		{NodeID: created.ID, ParentID: stringPtr(created.ID)},
	} {
		if _, err := store.UpdateNode(ctx, sub, blocked); err == nil {
			t.Fatalf("subagent parent-only update %d accepted", i)
		}
	}
}

func TestReparentNodeSyncsDeriveEdgeAndRejectsCycles(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	root := createTypedNode(t, store, scope, CreateNode{Title: "root", Type: stringPtr(treetype.NodeRoot)})
	goalA := createTypedNode(t, store, scope, CreateNode{Title: "goal A", Type: stringPtr(treetype.NodeGoal), ParentID: stringPtr(root.ID)})
	goalB := createTypedNode(t, store, scope, CreateNode{Title: "goal B", Type: stringPtr(treetype.NodeGoal), ParentID: stringPtr(root.ID)})
	intent := createTypedNode(t, store, scope, CreateNode{Title: "intent", Type: stringPtr(treetype.NodeIntent), ParentID: stringPtr(goalA.ID)})
	fact := createTypedNode(t, store, scope, CreateNode{Title: "fact", Type: stringPtr(treetype.NodeFact), ParentID: stringPtr(intent.ID)})

	moved, err := store.UpdateNode(ctx, scope, UpdateNode{NodeID: intent.ID, ParentID: stringPtr(goalB.ID)})
	if err != nil {
		t.Fatalf("reparent intent to goalB: %v", err)
	}
	if moved.Value.ParentID == nil || *moved.Value.ParentID != goalB.ID {
		t.Fatalf("parentId = %v, want %s", moved.Value.ParentID, goalB.ID)
	}
	assertDeriveEdge(t, store, scope, goalA.ID, intent.ID, false)
	assertDeriveEdge(t, store, scope, goalB.ID, intent.ID, true)
	assertDeriveEdge(t, store, scope, intent.ID, fact.ID, true)

	// Re-applying the current parent is idempotent and keeps the derive edge intact.
	if _, err := store.UpdateNode(ctx, scope, UpdateNode{NodeID: intent.ID, ParentID: stringPtr(goalB.ID)}); err != nil {
		t.Fatalf("reparent to same parent: %v", err)
	}

	for name, bad := range map[string]UpdateNode{
		"reparent root":  {NodeID: root.ID, ParentID: stringPtr(goalA.ID)},
		"self parent":    {NodeID: intent.ID, ParentID: stringPtr(intent.ID)},
		"child cycle":    {NodeID: intent.ID, ParentID: stringPtr(fact.ID)},
		"missing parent": {NodeID: intent.ID, ParentID: stringPtr("node-missing")},
		"foreign parent": {NodeID: intent.ID, ParentID: stringPtr(createForeignNode(t, store, ctx))},
	} {
		if _, err := store.UpdateNode(ctx, scope, bad); err == nil {
			t.Fatalf("%s unexpectedly accepted", name)
		}
	}
}

func TestEnsureNoSecondRootRejectsTypedRoot(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	createTypedNode(t, store, scope, CreateNode{Title: "typed root", Type: stringPtr(treetype.NodeRoot)})
	for name, second := range map[string]CreateNode{
		"second typed root": {Title: "dup type", Type: stringPtr(treetype.NodeRoot)},
		"second kind root":  {Title: "dup kind", Kind: stringPtr("root")},
	} {
		_, err := store.CreateNode(ctx, scope, second)
		if err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("%s error = %v, want duplicate root rejection", name, err)
		}
	}

	other, err := NewScope("assignment-other-root", 0, "parent")
	if err != nil {
		t.Fatalf("other scope: %v", err)
	}
	createTypedNode(t, store, other, CreateNode{Title: "legacy root", Kind: stringPtr("root")})
	if _, err := store.CreateNode(ctx, other, CreateNode{Title: "typed root 2", Type: stringPtr(treetype.NodeRoot)}); err == nil {
		t.Fatal("typed root accepted when kind=root already existed")
	}
}

func TestListNodesAndFindingsFilters(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	root := createTypedNode(t, store, scope, CreateNode{Title: "root", Type: stringPtr(treetype.NodeRoot)})
	iLow := createTypedNode(t, store, scope, CreateNode{Title: "low", Type: stringPtr(treetype.NodeIntent), Priority: int64Ptr(3), ParentID: stringPtr(root.ID)})
	iHigh := createTypedNode(t, store, scope, CreateNode{Title: "high", Type: stringPtr(treetype.NodeIntent), Priority: int64Ptr(8), ParentID: stringPtr(root.ID)})
	iNil := createTypedNode(t, store, scope, CreateNode{Title: "unranked", Type: stringPtr(treetype.NodeIntent), ParentID: stringPtr(root.ID)})
	iDone := createTypedNode(t, store, scope, CreateNode{Title: "done", Type: stringPtr(treetype.NodeIntent), Priority: int64Ptr(9), ParentID: stringPtr(root.ID)})
	if _, err := store.UpdateNode(ctx, scope, UpdateNode{NodeID: iDone.ID, Status: stringPtr("done")}); err != nil {
		t.Fatalf("mark done: %v", err)
	}

	queue, err := store.ListNodesFiltered(ctx, scope, ListNodesFilter{
		Type: stringPtr(treetype.NodeIntent), Status: stringPtr("pending"), SortBy: stringPtr(sortByPriority),
	})
	if err != nil {
		t.Fatalf("list priority queue: %v", err)
	}
	if len(queue.Value) != 3 || queue.Value[0].ID != iHigh.ID || queue.Value[1].ID != iLow.ID || queue.Value[2].ID != iNil.ID {
		t.Fatalf("queue order = %+v, want [high, low, unranked]", queue.Value)
	}

	highOnly, err := store.ListNodesFiltered(ctx, scope, ListNodesFilter{
		ParentID: stringPtr(root.ID), MinPriority: int64Ptr(8),
	})
	if err != nil || len(highOnly.Value) != 2 {
		t.Fatalf("minPriority=8 got %d items, err=%v; want 2", len(highOnly.Value), err)
	}

	for i, bad := range []ListNodesFilter{
		{Type: stringPtr("bogus")},
		{Status: stringPtr("bogus")},
		{ParentID: stringPtr(" ")},
		{MinPriority: int64Ptr(10)},
		{SortBy: stringPtr("bogus")},
	} {
		if _, err := store.ListNodesFiltered(ctx, scope, bad); err == nil {
			t.Fatalf("invalid node filter %d accepted", i)
		}
	}

	assertFindingsFilterAndPartialUpsert(t, store, scope, iHigh.ID, iLow.ID)
}

func assertFindingsFilterAndPartialUpsert(t *testing.T, store *Store, scope Scope, nodeA, nodeB string) {
	t.Helper()
	ctx := context.Background()
	first, err := store.AddFinding(ctx, scope, AddFinding{
		Fingerprint: "fp-a", Title: "SQLi", NodeID: stringPtr(nodeA),
		Kind: stringPtr("web"), Severity: stringPtr("high"), Data: []byte(`{"param":"id"}`),
	})
	if err != nil {
		t.Fatalf("add finding a: %v", err)
	}
	if _, err := store.AddFinding(ctx, scope, AddFinding{
		Fingerprint: "fp-b", Title: "XSS", NodeID: stringPtr(nodeB), Severity: stringPtr("medium"),
	}); err != nil {
		t.Fatalf("add finding b: %v", err)
	}

	patched, err := store.AddFinding(ctx, scope, AddFinding{
		Fingerprint: "fp-a", Title: "SQLi confirmed", Severity: stringPtr("critical"),
	})
	if err != nil {
		t.Fatalf("partial upsert finding a: %v", err)
	}
	if patched.Value.NodeID == nil || *patched.Value.NodeID != nodeA || patched.Value.Kind != "web" ||
		patched.Value.Severity != "critical" || string(patched.Value.Data) != `{"param":"id"}` ||
		patched.Value.UpdatedAt <= first.Value.CreatedAt {
		t.Fatalf("partial upsert lost fields or timestamp: %+v", patched.Value)
	}

	onlyA, err := store.ListFindingsFiltered(ctx, scope, ListFindingsFilter{NodeID: stringPtr(nodeA)})
	if err != nil || len(onlyA.Value) != 1 || onlyA.Value[0].Fingerprint != "fp-a" {
		t.Fatalf("findings filtered by nodeA = %+v, err=%v", onlyA.Value, err)
	}
	sub := subagentScope(t, nodeA)
	if _, err := store.ListFindingsFiltered(ctx, sub, ListFindingsFilter{NodeID: stringPtr(nodeA)}); err != nil {
		t.Fatalf("subagent list own node findings: %v", err)
	}
	if _, err := store.ListFindingsFiltered(ctx, sub, ListFindingsFilter{NodeID: stringPtr(nodeB)}); err == nil {
		t.Fatal("subagent listed another node's findings")
	}
}

func assertDeriveEdge(t *testing.T, store *Store, scope Scope, fromID, toID string, want bool) {
	t.Helper()
	edges, err := store.ListEdges(context.Background(), scope)
	if err != nil {
		t.Fatalf("list edges: %v", err)
	}
	found := false
	for _, edge := range edges.Value {
		if edge.FromID == fromID && edge.ToID == toID && edge.Type == treetype.EdgeDerive {
			found = true
			break
		}
	}
	if found != want {
		t.Fatalf("derive edge %s -> %s present=%v, want %v", fromID, toID, found, want)
	}
}

func createForeignNode(t *testing.T, store *Store, ctx context.Context) string {
	t.Helper()
	other, err := NewScope("assignment-foreign", 0, "parent")
	if err != nil {
		t.Fatalf("foreign scope: %v", err)
	}
	node, err := store.CreateNode(ctx, other, CreateNode{Title: "foreign"})
	if err != nil {
		t.Fatalf("create foreign node: %v", err)
	}
	return node.Value.ID
}

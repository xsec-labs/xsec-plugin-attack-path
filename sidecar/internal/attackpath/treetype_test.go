package attackpath

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/treetype"
)

func TestNodeTypeAndPriorityFollowKindAndTestValue(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	root, err := store.CreateNode(ctx, scope, CreateNode{Title: "root"})
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	if root.Value.NodeType != treetype.NodeIntent || root.Value.Priority != nil {
		t.Fatalf("default node type %q priority %v, want intent and no priority", root.Value.NodeType, root.Value.Priority)
	}
	vuln, err := store.CreateNode(ctx, scope, CreateNode{Title: "vuln", Kind: stringPtr("vuln"), TestValue: stringPtr("high")})
	if err != nil {
		t.Fatalf("create vuln: %v", err)
	}
	if vuln.Value.NodeType != treetype.NodeVuln || vuln.Value.Priority == nil || *vuln.Value.Priority != 8 {
		t.Fatalf("vuln node type %q priority %v, want vuln and 8", vuln.Value.NodeType, vuln.Value.Priority)
	}
	explicit, err := store.CreateNode(ctx, scope, CreateNode{
		Title: "goal", Type: stringPtr(treetype.NodeGoal), Priority: int64Ptr(3), TestValue: stringPtr("high"),
	})
	if err != nil {
		t.Fatalf("create explicit: %v", err)
	}
	read, err := store.GetNode(ctx, scope, explicit.Value.ID)
	if err != nil {
		t.Fatalf("read explicit: %v", err)
	}
	if read.Value.NodeType != treetype.NodeGoal || read.Value.Priority == nil || *read.Value.Priority != 3 {
		t.Fatalf("explicit node type %q priority %v, want goal and 3", read.Value.NodeType, read.Value.Priority)
	}
	invalid := []CreateNode{
		{Title: "unknown type", Type: stringPtr("bogus")},
		{Title: "priority above range", Priority: int64Ptr(10)},
		{Title: "priority below range", Priority: int64Ptr(-1)},
	}
	for i, input := range invalid {
		if _, err := store.CreateNode(ctx, scope, input); err == nil {
			t.Fatalf("invalid node input %d accepted", i)
		}
	}
}

// 子进程写入的节点与宿主一样：同一租约代内按类型从 1 起编号，其它类型不占用这个序号。
func TestSidecarNodesNumberPerTypeInCreationOrder(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)
	seqOf := func(id string) int64 {
		t.Helper()
		var seq int64
		if err := store.db.QueryRowContext(ctx, "SELECT seq FROM tree_nodes WHERE id=?1", id).Scan(&seq); err != nil {
			t.Fatalf("read seq of %s: %v", id, err)
		}
		return seq
	}
	create := func(input CreateNode) string {
		t.Helper()
		node, err := store.CreateNode(ctx, scope, input)
		if err != nil {
			t.Fatalf("create %q: %v", input.Title, err)
		}
		return node.Value.ID
	}
	firstIntent := create(CreateNode{Title: "first"})
	vuln := create(CreateNode{Title: "vuln", Kind: stringPtr("vuln"), TestValue: stringPtr("high")})
	secondIntent := create(CreateNode{Title: "second"})
	if seqOf(firstIntent) != 1 || seqOf(vuln) != 1 || seqOf(secondIntent) != 2 {
		t.Fatalf("seq intent %d vuln %d intent %d, want 1 1 2", seqOf(firstIntent), seqOf(vuln), seqOf(secondIntent))
	}
}

func TestChildNodeWritesDeriveEdge(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	root, err := store.CreateNode(ctx, scope, CreateNode{Title: "root"})
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	child, err := store.CreateNode(ctx, scope, CreateNode{Title: "child", ParentID: stringPtr(root.Value.ID)})
	if err != nil {
		t.Fatalf("create child: %v", err)
	}
	edges, err := store.ListEdges(ctx, scope)
	if err != nil {
		t.Fatalf("list edges: %v", err)
	}
	if len(edges.Value) != 1 || edges.Value[0].FromID != root.Value.ID || edges.Value[0].ToID != child.Value.ID ||
		edges.Value[0].Type != treetype.EdgeDerive {
		t.Fatalf("edges = %+v, want one derive edge from the root to the child", edges.Value)
	}
}

func TestEdgesAreValidatedScopedAndListed(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	first, err := store.CreateNode(ctx, scope, CreateNode{Title: "first", Kind: stringPtr("fact")})
	if err != nil {
		t.Fatalf("create first: %v", err)
	}
	second, err := store.CreateNode(ctx, scope, CreateNode{Title: "second", Kind: stringPtr("vuln")})
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	third, err := store.CreateNode(ctx, scope, CreateNode{Title: "third", Kind: stringPtr("summary")})
	if err != nil {
		t.Fatalf("create third: %v", err)
	}

	label := "proved by the fact"
	proof, err := store.CreateEdge(ctx, scope, CreateEdge{
		FromID: first.Value.ID, ToID: second.Value.ID, Type: treetype.EdgeProve, Label: &label,
	})
	if err != nil {
		t.Fatalf("create prove edge: %v", err)
	}
	if proof.Value.Type != treetype.EdgeProve || proof.Value.Label == nil || *proof.Value.Label != label {
		t.Fatalf("created edge = %+v", proof.Value)
	}
	if _, err := store.CreateEdge(ctx, scope, CreateEdge{
		FromID: second.Value.ID, ToID: third.Value.ID, Type: treetype.EdgeIntentChain,
	}); err != nil {
		t.Fatalf("create intent_chain edge: %v", err)
	}

	// Agents create only intent_chain and prove edges; derive comes from parentId and produce from a finding's nodeId.
	invalid := []CreateEdge{
		{FromID: first.Value.ID, ToID: second.Value.ID, Type: "derived"},
		{FromID: first.Value.ID, ToID: second.Value.ID, Type: treetype.EdgeDerive},
		{FromID: first.Value.ID, ToID: second.Value.ID, Type: treetype.EdgeProduce},
		{FromID: first.Value.ID, ToID: second.Value.ID, Type: treetype.EdgeProve},
		{FromID: first.Value.ID, ToID: first.Value.ID, Type: treetype.EdgeProve},
		{FromID: first.Value.ID, ToID: "missing", Type: treetype.EdgeProve},
		{FromID: "", ToID: second.Value.ID, Type: treetype.EdgeProve},
	}
	for i, input := range invalid {
		if _, err := store.CreateEdge(ctx, scope, input); err == nil {
			t.Fatalf("invalid edge %d accepted", i)
		}
	}

	sub := subagentScope(t, first.Value.ID)
	if _, err := store.CreateEdge(ctx, sub, CreateEdge{
		FromID: first.Value.ID, ToID: third.Value.ID, Type: treetype.EdgeProve,
	}); err == nil {
		t.Fatal("subagent created an edge")
	}
	visible, err := store.ListEdges(ctx, sub)
	if err != nil {
		t.Fatalf("list subagent edges: %v", err)
	}
	if len(visible.Value) != 1 || visible.Value[0].ToID != second.Value.ID {
		t.Fatalf("subagent edges = %+v, want only the edge that touches its node", visible.Value)
	}
	all, err := store.ListEdges(ctx, scope)
	if err != nil {
		t.Fatalf("list edges: %v", err)
	}
	if len(all.Value) != 2 {
		t.Fatalf("parent edges = %+v, want the prove and intent_chain edges", all.Value)
	}
}

// Agent 经 sidecar 建出 7 类节点（三档优先级都覆盖），并用 4 类边把它们连起来：derive 由 parentId 产生，
// intent_chain 与 prove 经 CreateEdge，produce 是发现的 nodeId。
func TestAgentBuildsSevenNodeTypesAndFourEdgeKinds(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	scope := parentScope(t)

	root := createTypedNode(t, store, scope, CreateNode{Title: "root", Type: stringPtr(treetype.NodeRoot), Priority: int64Ptr(9)})
	goal := createTypedNode(t, store, scope, CreateNode{Title: "goal", Type: stringPtr(treetype.NodeGoal), Priority: int64Ptr(9), ParentID: stringPtr(root.ID)})
	intentA := createTypedNode(t, store, scope, CreateNode{Title: "intent a", Type: stringPtr(treetype.NodeIntent), Priority: int64Ptr(7), ParentID: stringPtr(goal.ID)})
	intentB := createTypedNode(t, store, scope, CreateNode{Title: "intent b", Type: stringPtr(treetype.NodeIntent), Priority: int64Ptr(6), ParentID: stringPtr(goal.ID)})
	fact := createTypedNode(t, store, scope, CreateNode{Title: "fact", Type: stringPtr(treetype.NodeFact), Priority: int64Ptr(5), ParentID: stringPtr(intentA.ID)})
	vuln := createTypedNode(t, store, scope, CreateNode{Title: "vuln", Type: stringPtr(treetype.NodeVuln), Priority: int64Ptr(3), ParentID: stringPtr(intentB.ID)})
	hint := createTypedNode(t, store, scope, CreateNode{Title: "hint", Type: stringPtr(treetype.NodeHint), Priority: int64Ptr(1), ParentID: stringPtr(goal.ID)})
	createTypedNode(t, store, scope, CreateNode{Title: "summary", Type: stringPtr(treetype.NodeSummary), Priority: int64Ptr(0), ParentID: stringPtr(goal.ID)})

	nodes, err := store.ListNodes(ctx, scope)
	if err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	seen := map[string]bool{}
	for _, node := range nodes.Value {
		if node.Priority == nil {
			t.Fatalf("node %s lost its priority", node.ID)
		}
		seen[node.NodeType] = true
	}
	for _, nodeType := range treetype.NodeTypes {
		if !seen[nodeType] {
			t.Fatalf("no node of type %s after building the seven types: %+v", nodeType, nodes.Value)
		}
	}

	for _, edge := range []CreateEdge{
		{FromID: intentA.ID, ToID: intentB.ID, Type: treetype.EdgeIntentChain, Label: stringPtr("依赖登录后的会话")},
		{FromID: fact.ID, ToID: vuln.ID, Type: treetype.EdgeProve},
	} {
		if _, err := store.CreateEdge(ctx, scope, edge); err != nil {
			t.Fatalf("create %s edge: %v", edge.Type, err)
		}
	}
	if _, err := store.AddFinding(ctx, scope, AddFinding{
		Fingerprint: "fp-internal-host", Title: "发现内网主机", NodeID: stringPtr(hint.ID), Kind: stringPtr("info"), Severity: stringPtr("low"),
	}); err != nil {
		t.Fatalf("add finding: %v", err)
	}

	edges, err := store.ListEdges(ctx, scope)
	if err != nil {
		t.Fatalf("list edges: %v", err)
	}
	kinds := map[string]bool{}
	for _, edge := range edges.Value {
		kinds[edge.Type] = true
	}
	for _, edgeType := range []string{treetype.EdgeDerive, treetype.EdgeIntentChain, treetype.EdgeProve} {
		if !kinds[edgeType] {
			t.Fatalf("no %s edge in %+v", edgeType, edges.Value)
		}
	}
	findings, err := store.ListFindings(ctx, scope)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings.Value) != 1 || findings.Value[0].NodeID == nil || *findings.Value[0].NodeID != hint.ID {
		t.Fatalf("produce link: findings = %+v, want one finding on the hint", findings.Value)
	}
}

// createTypedNode 调用 CreateNode 并返回节点；调用失败直接终止测试。
func createTypedNode(t *testing.T, store *Store, scope Scope, input CreateNode) TreeNode {
	t.Helper()
	node, err := store.CreateNode(context.Background(), scope, input)
	if err != nil {
		t.Fatalf("create %s: %v", input.Title, err)
	}
	return node.Value
}

// legacyTreeDDL is tree_nodes as the sidecar created it before node types, priorities and edges.
const legacyTreeDDL = `CREATE TABLE tree_nodes (
  id TEXT PRIMARY KEY,
  assignment_id TEXT NOT NULL,
  lease_generation INTEGER NOT NULL DEFAULT 0,
  parent_id TEXT REFERENCES tree_nodes(id),
  title TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'trigger',
  target TEXT,
  test_value TEXT NOT NULL DEFAULT 'unknown',
  status TEXT NOT NULL DEFAULT 'pending',
  brief TEXT,
  conclusion TEXT,
  subagent_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
)`

func TestLegacyTreeGainsTypesPrioritiesAndDeriveEdgesOnOpen(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, databaseFile))
	if err != nil {
		t.Fatalf("open legacy file: %v", err)
	}
	seeds := []string{
		legacyTreeDDL,
		`INSERT INTO tree_nodes(id,assignment_id,lease_generation,parent_id,title,kind,test_value,status,created_at,updated_at)
		VALUES('root','assignment-1',0,NULL,'root','trigger','unknown','pending',1,1)`,
		`INSERT INTO tree_nodes(id,assignment_id,lease_generation,parent_id,title,kind,test_value,status,created_at,updated_at)
		VALUES('child','assignment-1',0,'root','child','vuln','high','pending',2,2)`,
	}
	for _, query := range seeds {
		if _, err := db.Exec(query); err != nil {
			t.Fatalf("seed legacy tree: %v", err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close legacy file: %v", err)
	}

	ctx := context.Background()
	store, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("open legacy store: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	scope := parentScope(t)
	root, err := store.GetNode(ctx, scope, "root")
	if err != nil {
		t.Fatalf("read legacy root: %v", err)
	}
	if root.Value.NodeType != treetype.NodeIntent || root.Value.Priority != nil {
		t.Fatalf("legacy root type %q priority %v, want intent and no priority", root.Value.NodeType, root.Value.Priority)
	}
	child, err := store.GetNode(ctx, scope, "child")
	if err != nil {
		t.Fatalf("read legacy child: %v", err)
	}
	if child.Value.NodeType != treetype.NodeVuln || child.Value.Priority == nil || *child.Value.Priority != 8 {
		t.Fatalf("legacy child type %q priority %v, want vuln and 8", child.Value.NodeType, child.Value.Priority)
	}
	edges, err := store.ListEdges(ctx, scope)
	if err != nil {
		t.Fatalf("list legacy edges: %v", err)
	}
	if len(edges.Value) != 1 || edges.Value[0].FromID != "root" || edges.Value[0].ToID != "child" ||
		edges.Value[0].Type != treetype.EdgeDerive {
		t.Fatalf("legacy edges = %+v, want one derive edge root→child", edges.Value)
	}
}

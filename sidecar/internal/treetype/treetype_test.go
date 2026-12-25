package treetype

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestNodeTypeForKind(t *testing.T) {
	cases := map[string]string{
		"root":    NodeRoot,
		"vuln":    NodeVuln,
		"trigger": NodeIntent,
		"weird":   NodeFact,
		"":        NodeFact,
	}
	for kind, want := range cases {
		if got := NodeTypeForKind(kind); got != want {
			t.Errorf("NodeTypeForKind(%q) = %q, want %q", kind, got, want)
		}
	}
}

func TestPriorityForTestValue(t *testing.T) {
	cases := map[string]int64{"high": 8, "medium": 5, "low": 2}
	for value, want := range cases {
		if got := PriorityForTestValue(value); got == nil || *got != want {
			t.Errorf("PriorityForTestValue(%q) = %v, want %d", value, got, want)
		}
	}
	for _, value := range []string{"unknown", ""} {
		if got := PriorityForTestValue(value); got != nil {
			t.Errorf("PriorityForTestValue(%q) = %d, want nil", value, *got)
		}
	}
}

func TestResolve(t *testing.T) {
	stored := "vuln"
	p := int64(3)
	if nodeType, priority := Resolve(nil, nil, "trigger", "high"); nodeType != NodeIntent || priority == nil || *priority != 8 {
		t.Fatalf("legacy row: got (%q, %v), want (intent, 8)", nodeType, priority)
	}
	if nodeType, priority := Resolve(nil, nil, "trigger", "unknown"); nodeType != NodeIntent || priority != nil {
		t.Fatalf("unknown testValue: got (%q, %v), want (intent, nil)", nodeType, priority)
	}
	if nodeType, priority := Resolve(&stored, &p, "trigger", "high"); nodeType != NodeVuln || priority == nil || *priority != 3 {
		t.Fatalf("stored values must win: got (%q, %v), want (vuln, 3)", nodeType, priority)
	}
	// 已有节点类型的行，优先级为空就是空，不按 testValue 推算。
	if nodeType, priority := Resolve(&stored, nil, "trigger", "high"); nodeType != NodeVuln || priority != nil {
		t.Fatalf("typed row with NULL priority: got (%q, %v), want (vuln, nil)", nodeType, priority)
	}
}

func TestEnumsMatchSchemaLiterals(t *testing.T) {
	if !ValidNodeType(NodeSummary) || ValidNodeType("trigger") {
		t.Fatal("node type enum does not match the seven schema values")
	}
	if !ValidEdgeType(EdgeIntentChain) || ValidEdgeType("derived") {
		t.Fatal("edge type enum does not match the four schema values")
	}
	if !ValidPriority(MaxPriority) || ValidPriority(MaxPriority+1) || ValidPriority(-1) {
		t.Fatal("priority range must be 0..9 inclusive")
	}
}

// legacyTreeNodes 是改动前宿主与边车共用的 tree_nodes 建表语句（14 列）。edgesDDL 与两份 schema 文件里的 edges 保持一致。
const legacyTreeNodes = `CREATE TABLE tree_nodes (
  id TEXT PRIMARY KEY, assignment_id TEXT NOT NULL, lease_generation INTEGER NOT NULL DEFAULT 0,
  parent_id TEXT, title TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'trigger', target TEXT,
  test_value TEXT NOT NULL DEFAULT 'unknown', status TEXT NOT NULL DEFAULT 'pending', brief TEXT,
  conclusion TEXT, subagent_id TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);`

const edgesDDL = `CREATE TABLE edges (
  from_id TEXT NOT NULL REFERENCES tree_nodes(id) ON DELETE CASCADE,
  to_id TEXT NOT NULL REFERENCES tree_nodes(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('derive', 'produce', 'intent_chain', 'prove')),
  label TEXT, created_at INTEGER NOT NULL, PRIMARY KEY (from_id, to_id, type));`

func openLegacyDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "store.sqlite")+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	mustExec(t, db, legacyTreeNodes)
	mustExec(t, db, `INSERT INTO tree_nodes(id, assignment_id, parent_id, title, kind, test_value, created_at, updated_at) VALUES
		('n_root', 'asg', NULL, 'root', 'trigger', 'high', 1, 1),
		('n_child', 'asg', 'n_root', 'child', 'trigger', 'medium', 2, 2),
		('n_grand', 'asg', 'n_child', 'grand', 'vuln', 'unknown', 3, 3),
		('n_orphan', 'asg', 'n_missing', 'orphan', 'weird', 'low', 4, 4)`)
	return db
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func scalar(t *testing.T, db *sql.DB, query string, args ...any) any {
	t.Helper()
	var v any
	if err := db.QueryRowContext(context.Background(), query, args...).Scan(&v); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return v
}

func TestMigrateLegacyTreeIsIdempotentAndRollsBack(t *testing.T) {
	ctx := context.Background()
	db := openLegacyDB(t)
	mustExec(t, db, edgesDDL)

	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("first migrate: %v", err)
	}
	for id, want := range map[string]struct {
		nodeType string
		priority any
	}{
		"n_root":   {NodeIntent, int64(8)},
		"n_child":  {NodeIntent, int64(5)},
		"n_grand":  {NodeVuln, nil},
		"n_orphan": {NodeFact, int64(2)},
	} {
		if got := scalar(t, db, "SELECT node_type FROM tree_nodes WHERE id = ?1", id); got != want.nodeType {
			t.Errorf("%s node_type = %v, want %s", id, got, want.nodeType)
		}
		if got := scalar(t, db, "SELECT priority FROM tree_nodes WHERE id = ?1", id); got != want.priority {
			t.Errorf("%s priority = %v, want %v", id, got, want.priority)
		}
	}
	if got := scalar(t, db, "SELECT COUNT(*) FROM edges WHERE type = 'derive'"); got != int64(2) {
		t.Errorf("derive edges = %v, want 2 (the orphan has no parent row)", got)
	}
	if got := scalar(t, db, "SELECT kind || '/' || test_value FROM tree_nodes WHERE id = 'n_orphan'"); got != "weird/low" {
		t.Errorf("legacy kind and test_value must be kept, got %v", got)
	}

	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if got := scalar(t, db, "SELECT COUNT(*) FROM edges"); got != int64(2) {
		t.Errorf("edges after second migrate = %v, want 2", got)
	}

	// 旧二进制在迁移之后写入的行没有 node_type，下一次 Migrate 要接着补上。
	mustExec(t, db, `INSERT INTO tree_nodes(id, assignment_id, parent_id, title, kind, test_value, created_at, updated_at)
		VALUES('n_late', 'asg', 'n_root', 'late', 'trigger', 'low', 5, 5)`)
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate after old-binary write: %v", err)
	}
	if got := scalar(t, db, "SELECT node_type FROM tree_nodes WHERE id = 'n_late'"); got != NodeIntent {
		t.Errorf("late row node_type = %v, want intent", got)
	}

	if err := Rollback(ctx, db); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got := scalar(t, db, "SELECT COUNT(*) FROM pragma_table_info('tree_nodes') WHERE name IN ('node_type', 'priority', 'seq', 'origin')"); got != int64(0) {
		t.Errorf("rollback left %v new columns", got)
	}
	if got := scalar(t, db, "SELECT COUNT(*) FROM sqlite_master WHERE name = 'edges'"); got != int64(0) {
		t.Errorf("rollback left the edges table")
	}
	if got := scalar(t, db, "SELECT kind || '/' || test_value FROM tree_nodes WHERE id = 'n_child'"); got != "trigger/medium" {
		t.Errorf("rollback changed kind/test_value: %v", got)
	}

	mustExec(t, db, edgesDDL)
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate after rollback: %v", err)
	}
	if got := scalar(t, db, "SELECT priority FROM tree_nodes WHERE id = 'n_child'"); got != int64(5) {
		t.Errorf("re-migrate priority = %v, want 5", got)
	}
}

// legacyFindings 是改动前的 shared_findings 建表语句（没有 origin 列）。
const legacyFindings = `CREATE TABLE shared_findings (
  id TEXT PRIMARY KEY, assignment_id TEXT NOT NULL, lease_generation INTEGER NOT NULL DEFAULT 0,
  node_id TEXT, fingerprint TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'info',
  title TEXT NOT NULL, data_json TEXT NOT NULL DEFAULT '{}', found_by TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL DEFAULT 0);`

// 老库里的发现没有 origin 列：Migrate 补上并回填为 sidecar（拿不准的按边车处理），重复调用不改动，Rollback 撤掉这一列。
func TestMigrateAddsFindingOriginAsSidecarAndRollsBack(t *testing.T) {
	ctx := context.Background()
	db := openLegacyDB(t)
	mustExec(t, db, edgesDDL)
	mustExec(t, db, legacyFindings)
	mustExec(t, db, `INSERT INTO shared_findings(id, assignment_id, fingerprint, kind, title, created_at)
		VALUES ('f_old', 'asg', 'fp-old', 'vuln', 'old', 1)`)

	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("first migrate: %v", err)
	}
	if got := scalar(t, db, "SELECT origin FROM shared_findings WHERE id = 'f_old'"); got != "sidecar" {
		t.Errorf("pre-existing finding origin = %v, want sidecar", got)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if got := scalar(t, db, "SELECT COUNT(*) FROM shared_findings"); got != int64(1) {
		t.Errorf("findings after second migrate = %v, want 1", got)
	}

	if err := Rollback(ctx, db); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got := scalar(t, db, "SELECT COUNT(*) FROM pragma_table_info('shared_findings') WHERE name = 'origin'"); got != int64(0) {
		t.Errorf("rollback left shared_findings.origin: %v", got)
	}
}

// 没有 shared_findings 表的库（只有 tree_nodes）迁移与回滚都不报错，也不会凭空建出这张表。
func TestMigrateSkipsFindingOriginWhenTheTableIsMissing(t *testing.T) {
	ctx := context.Background()
	db := openLegacyDB(t)
	mustExec(t, db, edgesDDL)
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate without shared_findings: %v", err)
	}
	if err := Rollback(ctx, db); err != nil {
		t.Fatalf("rollback without shared_findings: %v", err)
	}
	if got := scalar(t, db, "SELECT COUNT(*) FROM sqlite_master WHERE name = 'shared_findings'"); got != int64(0) {
		t.Errorf("migrate created shared_findings: %v", got)
	}
}

// 序号按任务、租约代和类型各自从 1 编号，顺序是 created_at 而不是插入顺序；再次 Migrate 不改号；
// 旧二进制迁移后写入的行接着同任务同类型的最大号编。
func TestMigrateNumbersNodesPerTypeInCreationOrder(t *testing.T) {
	ctx := context.Background()
	db := openLegacyDB(t)
	mustExec(t, db, edgesDDL)
	// n_early 的创建时间最早，却是最后插入的行。
	mustExec(t, db, `INSERT INTO tree_nodes(id, assignment_id, parent_id, title, kind, test_value, created_at, updated_at)
		VALUES('n_early', 'asg', NULL, 'early', 'trigger', 'low', 0, 0)`)
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("first migrate: %v", err)
	}
	want := map[string]int64{"n_early": 1, "n_root": 2, "n_child": 3, "n_grand": 1, "n_orphan": 1}
	checkSeq := func(stage string) {
		t.Helper()
		for id, n := range want {
			if got := scalar(t, db, "SELECT seq FROM tree_nodes WHERE id = ?1", id); got != n {
				t.Errorf("%s: %s seq = %v, want %d", stage, id, got, n)
			}
		}
	}
	checkSeq("first migrate")
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	checkSeq("second migrate")

	mustExec(t, db, `INSERT INTO tree_nodes(id, assignment_id, parent_id, title, kind, test_value, created_at, updated_at)
		VALUES('n_late', 'asg', 'n_root', 'late', 'trigger', 'low', 5, 5),
		('n_other', 'other', NULL, 'other', 'trigger', 'low', 6, 6)`)
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate after old-binary write: %v", err)
	}
	if got := scalar(t, db, "SELECT seq FROM tree_nodes WHERE id = 'n_late'"); got != int64(4) {
		t.Errorf("late row seq = %v, want 4", got)
	}
	if got := scalar(t, db, "SELECT seq FROM tree_nodes WHERE id = 'n_other'"); got != int64(1) {
		t.Errorf("n_other (first intent of another assignment) seq = %v, want 1", got)
	}
	checkSeq("after the late write")
}

func TestMigrateCheckConstraints(t *testing.T) {
	ctx := context.Background()
	db := openLegacyDB(t)
	mustExec(t, db, edgesDDL)
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE tree_nodes SET node_type = 'trigger' WHERE id = 'n_root'"); err == nil {
		t.Error("node_type outside the enum was accepted")
	}
	if _, err := db.ExecContext(ctx, "UPDATE tree_nodes SET priority = 10 WHERE id = 'n_root'"); err == nil {
		t.Error("priority 10 was accepted")
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO edges(from_id, to_id, type, created_at) VALUES('n_root', 'n_child', 'derived', 1)"); err == nil {
		t.Error("edge type outside the enum was accepted")
	}
}

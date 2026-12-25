package treetype

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// newColumn 是 table 上后加的一列。CHECK 由取值列表生成，建表脚本里的字面量必须与之一致（测试校验）。
type newColumn struct {
	table string
	name  string
	def   string
}

// originDef 是 origin 列的定义，tree_nodes 与 shared_findings 共用：宿主写入的行为 'host'，边车写入的行为 'sidecar'。
// 插件库补加 origin 列时，已有行的默认值为 sidecar。核心库和旧宿主副本的行搬入时显式写入 host。
const originDef = "TEXT NOT NULL DEFAULT 'sidecar' CHECK (origin IN ('host', 'sidecar'))"

var newColumns = []newColumn{
	{"tree_nodes", "node_type", "TEXT CHECK (node_type IS NULL OR node_type IN (" + quoteList(NodeTypes) + "))"},
	{"tree_nodes", "priority", fmt.Sprintf("INTEGER CHECK (priority IS NULL OR priority BETWEEN %d AND %d)", MinPriority, MaxPriority)},
	{"tree_nodes", "seq", "INTEGER NOT NULL DEFAULT 0"},
	{"tree_nodes", "origin", originDef},
	{"shared_findings", "origin", originDef},
}

// Migrate 把库补到当前结构。每次打开库时都可以调用，重复调用没有副作用。
//
// 整个过程在一个事务里完成。两份 DSN 都带 _txlock=immediate，BeginTx 直接取写锁，所以宿主与边车同时打开
// 同一个文件时，列检查和行迁移不会交错（先查后加且没有写锁时，两边会撞上 duplicate column）。
//
//  1. tree_nodes 缺 node_type、priority、seq、origin 列，shared_findings 缺 origin 列时补上（表不存在则跳过）。
//     边表与索引由建表脚本创建，所以调用前必须已执行建表脚本。
//  2. node_type 为空的行（旧行）：先按 parent_id 补 derive 边（父节点不存在的跳过），再按 kind 写 node_type、
//     按 testValue 写 priority（unknown 等没有对应优先级的写 NULL）。
//  3. seq 为 0 的行（还没有序号）：按创建顺序，在同一任务、同一租约代、同一类型内接着已有的最大序号往下编号。
//     已有序号的行不动，所以重复调用不改号。
//
// 新代码写入的行总带 node_type 与 seq（序号从 1 起），所以 node_type 为空表示这行还没迁移过，seq 为 0 表示还没编号。
func Migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin treetype migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, col := range newColumns {
		ok, err := tableExists(ctx, tx, col.table)
		if err != nil {
			return err
		}
		if !ok {
			// 表不存在时不补列：建表脚本建表时已带上这一列；tree_nodes 缺失由下面的查询报错。
			continue
		}
		exists, err := columnExists(ctx, tx, col.table, col.name)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := tx.ExecContext(ctx, "ALTER TABLE "+col.table+" ADD COLUMN "+col.name+" "+col.def); err != nil {
			return fmt.Errorf("add %s.%s: %w", col.table, col.name, err)
		}
	}
	nodes, err := legacyNodes(ctx, tx)
	if err != nil {
		return err
	}
	if len(nodes) > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO edges(from_id, to_id, type, label, created_at)
			SELECT n.parent_id, n.id, 'derive', NULL, n.created_at
			FROM tree_nodes n JOIN tree_nodes p ON p.id = n.parent_id
			WHERE n.node_type IS NULL`); err != nil {
			return fmt.Errorf("derive edges from parent_id: %w", err)
		}
	}
	for _, n := range nodes {
		if _, err := tx.ExecContext(ctx, "UPDATE tree_nodes SET node_type = ?1, priority = ?2 WHERE id = ?3",
			NodeTypeForKind(n.kind), PriorityForTestValue(n.testValue), n.id); err != nil {
			return fmt.Errorf("migrate tree node %s: %w", n.id, err)
		}
	}
	if err := backfillSeq(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Rollback 撤销 Migrate 补上的结构：边表，tree_nodes 上的 node_type、priority、seq、origin 列，以及 shared_findings 的 origin 列。
// kind 与 test_value 没有改动，所以回滚后旧二进制照常读写。代价是新列里的节点类型、优先级、序号、来源与边都会丢失；
// 再次 Migrate 时会按旧值重新推算、按创建顺序重新编号，来源一律回填为 sidecar，但手工设置过的优先级不会回来。
func Rollback(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin treetype rollback: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "DROP TABLE IF EXISTS edges"); err != nil {
		return fmt.Errorf("drop edges: %w", err)
	}
	for _, col := range newColumns {
		ok, err := tableExists(ctx, tx, col.table)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		exists, err := columnExists(ctx, tx, col.table, col.name)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if _, err := tx.ExecContext(ctx, "ALTER TABLE "+col.table+" DROP COLUMN "+col.name); err != nil {
			return fmt.Errorf("drop %s.%s: %w", col.table, col.name, err)
		}
	}
	return tx.Commit()
}

type legacyNode struct {
	id, kind, testValue string
}

// legacyNodes 读完并关闭结果集后才返回：同一事务里接着还要写，结果集未关闭时不能发新语句。
func legacyNodes(ctx context.Context, tx *sql.Tx) ([]legacyNode, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, kind, test_value FROM tree_nodes WHERE node_type IS NULL")
	if err != nil {
		return nil, fmt.Errorf("list unmigrated tree nodes: %w", err)
	}
	defer rows.Close()
	var out []legacyNode
	for rows.Next() {
		var n legacyNode
		if err := rows.Scan(&n.id, &n.kind, &n.testValue); err != nil {
			return nil, fmt.Errorf("scan unmigrated tree node: %w", err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate unmigrated tree nodes: %w", err)
	}
	return out, nil
}

// unnumberedNode 是 seq 为 0 的节点；编号要用它所在的任务、租约代与类型。
type unnumberedNode struct {
	id, assignmentID, nodeType string
	leaseGeneration            int64
}

// unnumberedNodes 读完并关闭结果集后才返回，理由同 legacyNodes。调用时 Migrate 上一步已为所有 node_type 为空的行写入类型
// （NodeTypeForKind 不返回空串），所以这里扫描到的 node_type 不会是 NULL。
func unnumberedNodes(ctx context.Context, tx *sql.Tx) ([]unnumberedNode, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, assignment_id, lease_generation, node_type FROM tree_nodes WHERE seq = 0 ORDER BY created_at, rowid")
	if err != nil {
		return nil, fmt.Errorf("list unnumbered tree nodes: %w", err)
	}
	defer rows.Close()
	var out []unnumberedNode
	for rows.Next() {
		var n unnumberedNode
		if err := rows.Scan(&n.id, &n.assignmentID, &n.leaseGeneration, &n.nodeType); err != nil {
			return nil, fmt.Errorf("scan unnumbered tree node: %w", err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate unnumbered tree nodes: %w", err)
	}
	return out, nil
}

// backfillSeq 按创建顺序给 seq 为 0 的节点编号。每个节点取同一任务、租约代、类型里的当前最大序号加一，
// 所以编号连续，且不会改动已有的序号。逐行执行：后一行要看到前一行刚写入的序号。
func backfillSeq(ctx context.Context, tx *sql.Tx) error {
	nodes, err := unnumberedNodes(ctx, tx)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if _, err := tx.ExecContext(ctx, `UPDATE tree_nodes SET seq = (
				SELECT COALESCE(MAX(seq), 0) + 1 FROM tree_nodes
				WHERE assignment_id = ?2 AND lease_generation = ?3 AND node_type = ?4) WHERE id = ?1`,
			n.id, n.assignmentID, n.leaseGeneration, n.nodeType); err != nil {
			return fmt.Errorf("number tree node %s: %w", n.id, err)
		}
	}
	return nil
}

func tableExists(ctx context.Context, tx *sql.Tx, table string) (bool, error) {
	var n int64
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1", table).Scan(&n); err != nil {
		return false, fmt.Errorf("inspect table %s: %w", table, err)
	}
	return n > 0, nil
}

func columnExists(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	var n int64
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2", table, column).Scan(&n); err != nil {
		return false, fmt.Errorf("inspect %s.%s: %w", table, column, err)
	}
	return n > 0, nil
}

func quoteList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = "'" + v + "'"
	}
	return strings.Join(quoted, ", ")
}

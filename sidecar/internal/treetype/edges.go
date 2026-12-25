package treetype

import (
	"context"
	"database/sql"
)

// Execer 是 *sql.DB 与 *sql.Tx 共有的执行方法，写边的调用方可以在任一种上调用。
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// InsertEdge 写入一条边；label 为 nil 时写 NULL。同一对节点上的同类边已存在时，SQLite 返回唯一约束冲突错误，调用方原样包装返回。
func InsertEdge(ctx context.Context, ex Execer, fromID, toID, edgeType string, label *string, createdAt int64) error {
	_, err := ex.ExecContext(ctx,
		"INSERT INTO edges(from_id,to_id,type,label,created_at) VALUES(?1,?2,?3,?4,?5)",
		fromID, toID, edgeType, label, createdAt)
	return err
}

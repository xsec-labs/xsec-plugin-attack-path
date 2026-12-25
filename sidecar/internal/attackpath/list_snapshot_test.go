package attackpath

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// TestListNodesWaitsForAHostWriteInFlight 守住 ListNodes 的节点内容与范围修订号取自同一个写锁下的事务：
// 宿主在另一个连接里改了节点并推进修订号、还没提交时，ListNodes 必须等它提交，返回的节点与修订号要对得上。
// 若 ListNodes 逐条语句各读各的，它会在宿主提交前读到旧节点，这里就会失败。
func TestListNodesWaitsForAHostWriteInFlight(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := Open(ctx, dataDir)
	if err != nil {
		t.Fatalf("open attack-path store: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	scope := parentScope(t)
	created, err := store.CreateNode(ctx, scope, CreateNode{Title: "root"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	path, err := CanonicalDatabasePath(dataDir)
	if err != nil {
		t.Fatalf("database path: %v", err)
	}
	holder, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open host connection: %v", err)
	}
	defer holder.Close()
	conn, err := holder.Conn(ctx)
	if err != nil {
		t.Fatalf("host connection: %v", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("begin host write: %v", err)
	}
	defer func() { _, _ = conn.ExecContext(ctx, "ROLLBACK") }()
	if _, err := conn.ExecContext(ctx, "UPDATE tree_nodes SET conclusion = 'host-confirmed' WHERE id = ?1", created.Value.ID); err != nil {
		t.Fatalf("host node write: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "INSERT INTO scope_revisions(assignment_id,lease_generation,revision) VALUES(?1,?2,1) ON CONFLICT(assignment_id,lease_generation) DO UPDATE SET revision=revision+1", testAssignment, 0); err != nil {
		t.Fatalf("host revision bump: %v", err)
	}

	type listed struct {
		read Read[[]TreeNode]
		err  error
	}
	done := make(chan listed, 1)
	go func() {
		read, err := store.ListNodes(ctx, scope)
		done <- listed{read, err}
	}()
	time.Sleep(300 * time.Millisecond)
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		t.Fatalf("commit host write: %v", err)
	}
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("list nodes: %v", got.err)
		}
		if got.read.Revision != 2 || len(got.read.Value) != 1 || got.read.Value[0].Revision != 2 {
			t.Fatalf("list nodes revision = %d, nodes = %+v; want revision 2 for the one node", got.read.Revision, got.read.Value)
		}
		if c := got.read.Value[0].Conclusion; c == nil || *c != "host-confirmed" {
			t.Fatalf("list nodes conclusion = %v; want the host write it was waiting for", c)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("ListNodes did not return after the host write committed")
	}
}

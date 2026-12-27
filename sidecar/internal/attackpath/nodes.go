package attackpath

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/treetype"
)

// CreateNode inserts a node under the active scope. Subagent scopes cannot create nodes.
func (s *Store) CreateNode(ctx context.Context, scope Scope, input CreateNode) (Mutation[TreeNode], error) {
	if scope.nodeID != nil {
		return Mutation[TreeNode]{}, errors.New("subagent scope cannot create attack-path nodes")
	}
	if err := validateCreate(input); err != nil {
		return Mutation[TreeNode]{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at := now()
	kind := valueOr(input.Kind, "trigger")
	testValue := valueOr(input.TestValue, "unknown")
	nodeType, priority := treetype.ForCreate(input.Type, input.Priority, kind, testValue)
	node := TreeNode{
		ID:              newID("node"),
		AssignmentID:    scope.assignmentID,
		LeaseGeneration: scope.leaseGeneration,
		ParentID:        input.ParentID,
		Title:           input.Title,
		Kind:            kind,
		NodeType:        nodeType,
		Target:          input.Target,
		TestValue:       testValue,
		Priority:        priority,
		Status:          "pending",
		Brief:           input.Brief,
		CreatedAt:       at,
		UpdatedAt:       at,
	}
	return withTx(ctx, s.db, func(ctx context.Context, tx *sql.Tx) (Mutation[TreeNode], error) {
		if err := ensureScopeWritable(ctx, tx, scope); err != nil {
			return Mutation[TreeNode]{}, err
		}
		if err := ensureParent(ctx, tx, scope, node.ParentID); err != nil {
			return Mutation[TreeNode]{}, err
		}
		if err := ensureNoSecondRoot(ctx, tx, scope, node.NodeType, kind); err != nil {
			return Mutation[TreeNode]{}, err
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO tree_nodes(id,assignment_id,lease_generation,parent_id,title,kind,target,test_value,status,brief,subagent_id,created_at,updated_at,node_type,priority,seq,origin) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,(SELECT COALESCE(MAX(seq), 0) + 1 FROM tree_nodes WHERE assignment_id=?2 AND lease_generation=?3 AND node_type=?14),'sidecar')",
			node.ID, node.AssignmentID, node.LeaseGeneration, node.ParentID, node.Title, node.Kind, node.Target,
			node.TestValue, node.Status, node.Brief, node.SubagentID, at, at, node.NodeType, node.Priority,
		); err != nil {
			return Mutation[TreeNode]{}, fmt.Errorf("insert attack-path node: %w", err)
		}
		if node.ParentID != nil {
			if err := treetype.InsertEdge(ctx, tx, *node.ParentID, node.ID, treetype.EdgeDerive, nil, at); err != nil {
				return Mutation[TreeNode]{}, fmt.Errorf("insert attack-path edge: %w", err)
			}
		}
		rev, err := bumpRevision(ctx, tx, scope)
		if err != nil {
			return Mutation[TreeNode]{}, err
		}
		node.Revision = rev
		return Mutation[TreeNode]{Value: node, Revision: rev}, nil
	})
}

// UpdateNode changes mutable attributes of one node. Subagents may only update status, testValue, or conclusion.
// A stale graph-level expectedRevision is rejected.
func (s *Store) UpdateNode(ctx context.Context, scope Scope, input UpdateNode) (Mutation[TreeNode], error) {
	if scope.nodeID != nil && hasParentOnlyUpdateFields(input) {
		return Mutation[TreeNode]{}, errors.New("subagent scope can only update status, testValue, or conclusion")
	}
	if err := validateUpdate(input); err != nil {
		return Mutation[TreeNode]{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return withTx(ctx, s.db, func(ctx context.Context, tx *sql.Tx) (Mutation[TreeNode], error) {
		return updateNodeTx(ctx, tx, scope, input)
	})
}

func updateNodeTx(ctx context.Context, tx *sql.Tx, scope Scope, input UpdateNode) (Mutation[TreeNode], error) {
	if err := ensureScopeWritable(ctx, tx, scope); err != nil {
		return Mutation[TreeNode]{}, err
	}
	existing, err := readNode(ctx, tx, scope, input.NodeID)
	if err != nil {
		return Mutation[TreeNode]{}, err
	}
	current, err := revision(ctx, tx, scope)
	if err != nil {
		return Mutation[TreeNode]{}, err
	}
	if input.ExpectedRevision != nil && *input.ExpectedRevision != current {
		return Mutation[TreeNode]{}, errors.New("attack-path revision changed; reread before updating")
	}
	if err := prepareReparent(ctx, tx, scope, existing, input.ParentID); err != nil {
		return Mutation[TreeNode]{}, err
	}
	at := max64(now(), existing.UpdatedAt+1)
	result, err := tx.ExecContext(ctx,
		`UPDATE tree_nodes
		SET title=COALESCE(?1,title),parent_id=COALESCE(?2,parent_id),target=COALESCE(?3,target),
			brief=COALESCE(?4,brief),priority=COALESCE(?5,priority),status=COALESCE(?6,status),
			test_value=COALESCE(?7,test_value),conclusion=COALESCE(?8,conclusion),updated_at=?9
		WHERE id=?10 AND assignment_id=?11 AND lease_generation=?12`,
		input.Title, input.ParentID, input.Target, input.Brief, input.Priority,
		input.Status, input.TestValue, input.Conclusion, at, input.NodeID, scope.assignmentID, scope.leaseGeneration,
	)
	if err != nil {
		return Mutation[TreeNode]{}, fmt.Errorf("update attack-path node: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed == 0 {
		return Mutation[TreeNode]{}, errors.New("attack-path revision changed; reread before updating")
	}
	if err := syncDeriveEdge(ctx, tx, existing, input.ParentID, at); err != nil {
		return Mutation[TreeNode]{}, err
	}
	rev, err := bumpRevision(ctx, tx, scope)
	if err != nil {
		return Mutation[TreeNode]{}, err
	}
	node, err := readNode(ctx, tx, scope, input.NodeID)
	if err != nil {
		return Mutation[TreeNode]{}, err
	}
	node.Revision = rev
	return Mutation[TreeNode]{Value: node, Revision: rev}, nil
}

// GetNode reads one node at the current scope revision.
func (s *Store) GetNode(ctx context.Context, scope Scope, nodeID string) (Read[TreeNode], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Read[TreeNode]{}, fmt.Errorf("start attack-path transaction: %w", err)
	}
	defer tx.Rollback()
	rev, err := revision(ctx, tx, scope)
	if err != nil {
		return Read[TreeNode]{}, err
	}
	node, err := readNode(ctx, tx, scope, nodeID)
	if err != nil {
		return Read[TreeNode]{}, err
	}
	node.Revision = rev
	return Read[TreeNode]{Value: node, Revision: rev}, nil
}

// DeleteNode removes an empty node. Subagent scopes cannot delete nodes.
func (s *Store) DeleteNode(ctx context.Context, scope Scope, input DeleteNode) (Mutation[TreeNode], error) {
	if scope.nodeID != nil {
		return Mutation[TreeNode]{}, errors.New("subagent scope cannot delete attack-path nodes")
	}
	if err := validateDelete(input); err != nil {
		return Mutation[TreeNode]{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return withTx(ctx, s.db, func(ctx context.Context, tx *sql.Tx) (Mutation[TreeNode], error) {
		if err := ensureScopeWritable(ctx, tx, scope); err != nil {
			return Mutation[TreeNode]{}, err
		}
		node, err := readNode(ctx, tx, scope, input.NodeID)
		if err != nil {
			return Mutation[TreeNode]{}, err
		}
		current, err := revision(ctx, tx, scope)
		if err != nil {
			return Mutation[TreeNode]{}, err
		}
		if input.ExpectedRevision != nil && *input.ExpectedRevision != current {
			return Mutation[TreeNode]{}, errors.New("attack-path revision changed; reread before deleting")
		}
		if err := ensureNodeIsEmpty(ctx, tx, scope, node.ID); err != nil {
			return Mutation[TreeNode]{}, err
		}
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM tree_nodes WHERE id=?1 AND assignment_id=?2 AND lease_generation=?3",
			node.ID, scope.assignmentID, scope.leaseGeneration,
		); err != nil {
			return Mutation[TreeNode]{}, fmt.Errorf("delete attack-path node: %w", err)
		}
		rev, err := bumpRevision(ctx, tx, scope)
		if err != nil {
			return Mutation[TreeNode]{}, err
		}
		node.Revision = rev
		return Mutation[TreeNode]{Value: node, Revision: rev}, nil
	})
}

// ListNodes returns the nodes visible to scope, oldest first.
func (s *Store) ListNodes(ctx context.Context, scope Scope) (Read[[]TreeNode], error) {
	return s.ListNodesFiltered(ctx, scope, ListNodesFilter{})
}

// ListNodesFiltered returns the nodes visible to scope matching filter, ordered by created_at or priority.
func (s *Store) ListNodesFiltered(ctx context.Context, scope Scope, filter ListNodesFilter) (Read[[]TreeNode], error) {
	if err := validateListNodesFilter(filter); err != nil {
		return Read[[]TreeNode]{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Read[[]TreeNode]{}, fmt.Errorf("start attack-path transaction: %w", err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx,
		"SELECT "+nodeColumns+" FROM tree_nodes WHERE assignment_id=?1 AND lease_generation=?2 AND (?3 IS NULL OR id=?3) ORDER BY created_at,id",
		scope.assignmentID, scope.leaseGeneration, scope.nodeID)
	if err != nil {
		return Read[[]TreeNode]{}, err
	}
	nodes := []TreeNode{}
	for rows.Next() {
		node, err := scanNode(rows)
		if err != nil {
			rows.Close()
			return Read[[]TreeNode]{}, err
		}
		nodes = append(nodes, node)
	}
	if err := rows.Close(); err != nil {
		return Read[[]TreeNode]{}, err
	}
	if err := rows.Err(); err != nil {
		return Read[[]TreeNode]{}, err
	}
	rev, err := revision(ctx, tx, scope)
	if err != nil {
		return Read[[]TreeNode]{}, err
	}
	nodes = filterAndSortNodes(nodes, filter)
	for i := range nodes {
		nodes[i].Revision = rev
	}
	return Read[[]TreeNode]{Value: nodes, Revision: rev}, nil
}

// withTx runs fn inside BEGIN IMMEDIATE and commits when fn succeeds.
func withTx[T any](ctx context.Context, db *sql.DB, fn func(context.Context, *sql.Tx) (T, error)) (T, error) {
	var zero T
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return zero, fmt.Errorf("start attack-path transaction: %w", err)
	}
	defer tx.Rollback()
	value, err := fn(ctx, tx)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, fmt.Errorf("commit attack-path transaction: %w", err)
	}
	return value, nil
}

func valueOr(value *string, fallback string) string {
	if value == nil {
		return fallback
	}
	return *value
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

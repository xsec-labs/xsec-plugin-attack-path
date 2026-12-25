package attackpath

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/treetype"
)

// Edge is a directed relation between two nodes of one assignment and lease generation.
type Edge struct {
	FromID    string  `json:"fromId"`
	ToID      string  `json:"toId"`
	Type      string  `json:"type"`
	Label     *string `json:"label"`
	CreatedAt int64   `json:"createdAt"`
}

// CreateEdge is the input of Store.CreateEdge. Type is one of treetype.EdgeTypes.
type CreateEdge struct {
	FromID string  `json:"fromId"`
	ToID   string  `json:"toId"`
	Type   string  `json:"type"`
	Label  *string `json:"label"`
}

// CreateEdge inserts an edge between two nodes of the active scope. Subagent scopes cannot create edges.
func (s *Store) CreateEdge(ctx context.Context, scope Scope, input CreateEdge) (Mutation[Edge], error) {
	if scope.nodeID != nil {
		return Mutation[Edge]{}, errors.New("subagent scope cannot create attack-path edges")
	}
	if err := validateEdge(input); err != nil {
		return Mutation[Edge]{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at := now()
	edge := Edge{FromID: input.FromID, ToID: input.ToID, Type: input.Type, Label: input.Label, CreatedAt: at}
	return withTx(ctx, s.db, func(ctx context.Context, tx *sql.Tx) (Mutation[Edge], error) {
		if err := ensureScopeWritable(ctx, tx, scope); err != nil {
			return Mutation[Edge]{}, err
		}
		for _, nodeID := range []string{edge.FromID, edge.ToID} {
			exists, err := scopedRowExists(ctx, tx, scope, "tree_nodes", "id", nodeID)
			if err != nil {
				return Mutation[Edge]{}, err
			}
			if !exists {
				return Mutation[Edge]{}, fmt.Errorf("attack-path edge node %s is outside the active assignment scope", nodeID)
			}
		}
		var duplicate bool
		if err := tx.QueryRowContext(ctx,
			"SELECT EXISTS(SELECT 1 FROM edges WHERE from_id=?1 AND to_id=?2 AND type=?3)",
			edge.FromID, edge.ToID, edge.Type,
		).Scan(&duplicate); err != nil {
			return Mutation[Edge]{}, err
		}
		if duplicate {
			return Mutation[Edge]{}, errors.New("attack-path edge already exists")
		}
		if err := treetype.InsertEdge(ctx, tx, edge.FromID, edge.ToID, edge.Type, edge.Label, at); err != nil {
			return Mutation[Edge]{}, fmt.Errorf("insert attack-path edge: %w", err)
		}
		rev, err := bumpRevision(ctx, tx, scope)
		if err != nil {
			return Mutation[Edge]{}, err
		}
		return Mutation[Edge]{Value: edge, Revision: rev}, nil
	})
}

// ListEdges returns the edges between nodes visible to scope, oldest first. A subagent scope sees only the edges
// that touch its own node.
func (s *Store) ListEdges(ctx context.Context, scope Scope) (Read[[]Edge], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx,
		`SELECT e.from_id,e.to_id,e.type,e.label,e.created_at
		FROM edges e
		JOIN tree_nodes f ON f.id=e.from_id
		JOIN tree_nodes t ON t.id=e.to_id
		WHERE f.assignment_id=?1 AND f.lease_generation=?2 AND t.assignment_id=?1 AND t.lease_generation=?2
		AND (?3 IS NULL OR e.from_id=?3 OR e.to_id=?3)
		ORDER BY e.created_at,e.from_id,e.to_id,e.type`,
		scope.assignmentID, scope.leaseGeneration, scope.nodeID)
	if err != nil {
		return Read[[]Edge]{}, err
	}
	edges := []Edge{}
	for rows.Next() {
		var edge Edge
		if err := rows.Scan(&edge.FromID, &edge.ToID, &edge.Type, &edge.Label, &edge.CreatedAt); err != nil {
			rows.Close()
			return Read[[]Edge]{}, err
		}
		edges = append(edges, edge)
	}
	if err := rows.Close(); err != nil {
		return Read[[]Edge]{}, err
	}
	if err := rows.Err(); err != nil {
		return Read[[]Edge]{}, err
	}
	rev, err := revision(ctx, s.db, scope)
	if err != nil {
		return Read[[]Edge]{}, err
	}
	return Read[[]Edge]{Value: edges, Revision: rev}, nil
}

func validateEdge(input CreateEdge) error {
	if err := requiredText(input.FromID, "fromId"); err != nil {
		return err
	}
	if err := requiredText(input.ToID, "toId"); err != nil {
		return err
	}
	if input.FromID == input.ToID {
		return errors.New("attack-path edge must connect two different nodes")
	}
	if err := optionalText(input.Label, "label"); err != nil {
		return err
	}
	if !treetype.ValidAgentEdgeType(input.Type) {
		return fmt.Errorf("type must be one of: %s", strings.Join(treetype.AgentEdgeTypes, ", "))
	}
	return nil
}

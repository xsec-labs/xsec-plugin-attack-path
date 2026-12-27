package attackpath

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/treetype"
)

const (
	sortByCreated  = "created"
	sortByPriority = "priority"
)

var nodeSortOptions = []string{sortByCreated, sortByPriority}

// ListNodesFilter filters and orders attack_path_list results. Nil fields leave behavior unchanged.
type ListNodesFilter struct {
	Type        *string `json:"type"`
	Status      *string `json:"status"`
	ParentID    *string `json:"parentId"`
	MinPriority *int64  `json:"minPriority"`
	SortBy      *string `json:"sortBy"`
}

// ListFindingsFilter filters attack_path_findings_list results. Nil fields leave behavior unchanged.
type ListFindingsFilter struct {
	NodeID *string `json:"nodeId"`
}

func validateListNodesFilter(filter ListNodesFilter) error {
	if err := optionalEnum(filter.Type, "type", treetype.NodeTypes); err != nil {
		return err
	}
	if err := optionalEnum(filter.Status, "status", nodeStatuses); err != nil {
		return err
	}
	if err := optionalText(filter.ParentID, "parentId"); err != nil {
		return err
	}
	if filter.MinPriority != nil && !treetype.ValidPriority(*filter.MinPriority) {
		return fmt.Errorf("minPriority must be %d..%d", treetype.MinPriority, treetype.MaxPriority)
	}
	return optionalEnum(filter.SortBy, "sortBy", nodeSortOptions)
}

func validateListFindingsFilter(filter ListFindingsFilter) error {
	return optionalText(filter.NodeID, "nodeId")
}

func hasParentOnlyUpdateFields(input UpdateNode) bool {
	return input.Title != nil ||
		input.ParentID != nil ||
		input.Target != nil ||
		input.Brief != nil ||
		input.Priority != nil
}

func prepareReparent(ctx context.Context, tx *sql.Tx, scope Scope, existing TreeNode, newParentID *string) error {
	if newParentID == nil {
		return nil
	}
	if existing.NodeType == treetype.NodeRoot || existing.Kind == rootKind {
		return errors.New("attack-path root node cannot be reparented")
	}
	if *newParentID == existing.ID {
		return errors.New("attack-path node cannot be its own parent")
	}
	if err := ensureParent(ctx, tx, scope, newParentID); err != nil {
		return err
	}
	return ensureNoCycle(ctx, tx, scope, existing.ID, *newParentID)
}

func ensureNoCycle(ctx context.Context, q querier, scope Scope, nodeID, candidateParentID string) error {
	visited := map[string]bool{nodeID: true}
	current := candidateParentID
	for current != "" {
		if visited[current] {
			return errors.New("attack-path reparent would create a cycle")
		}
		visited[current] = true
		var next *string
		err := q.QueryRowContext(ctx,
			"SELECT parent_id FROM tree_nodes WHERE id=?1 AND assignment_id=?2 AND lease_generation=?3",
			current, scope.assignmentID, scope.leaseGeneration,
		).Scan(&next)
		if errors.Is(err, sql.ErrNoRows) || next == nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("check attack-path ancestor chain: %w", err)
		}
		current = *next
	}
	return nil
}

func syncDeriveEdge(ctx context.Context, tx *sql.Tx, existing TreeNode, newParentID *string, at int64) error {
	if newParentID == nil {
		return nil
	}
	if existing.ParentID != nil && *existing.ParentID == *newParentID {
		return nil
	}
	if existing.ParentID != nil {
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM edges WHERE from_id=?1 AND to_id=?2 AND type=?3",
			*existing.ParentID, existing.ID, treetype.EdgeDerive,
		); err != nil {
			return fmt.Errorf("delete old attack-path derive edge: %w", err)
		}
	}
	if err := treetype.InsertEdge(ctx, tx, *newParentID, existing.ID, treetype.EdgeDerive, nil, at); err != nil {
		return fmt.Errorf("insert attack-path derive edge: %w", err)
	}
	return nil
}

func filterAndSortNodes(nodes []TreeNode, filter ListNodesFilter) []TreeNode {
	filtered := make([]TreeNode, 0, len(nodes))
	for _, node := range nodes {
		if matchesNodeFilter(node, filter) {
			filtered = append(filtered, node)
		}
	}
	if filter.SortBy != nil && *filter.SortBy == sortByPriority {
		slices.SortStableFunc(filtered, compareNodesByPriority)
	}
	return filtered
}

func matchesNodeFilter(node TreeNode, filter ListNodesFilter) bool {
	if filter.Type != nil && node.NodeType != *filter.Type {
		return false
	}
	if filter.Status != nil && node.Status != *filter.Status {
		return false
	}
	if filter.ParentID != nil && (node.ParentID == nil || *node.ParentID != *filter.ParentID) {
		return false
	}
	if filter.MinPriority != nil && (node.Priority == nil || *node.Priority < *filter.MinPriority) {
		return false
	}
	return true
}

func compareNodesByPriority(a, b TreeNode) int {
	switch {
	case a.Priority != nil && b.Priority == nil:
		return -1
	case a.Priority == nil && b.Priority != nil:
		return 1
	case a.Priority != nil && b.Priority != nil && *a.Priority != *b.Priority:
		if *a.Priority > *b.Priority {
			return -1
		}
		return 1
	case a.CreatedAt != b.CreatedAt:
		if a.CreatedAt < b.CreatedAt {
			return -1
		}
		return 1
	case a.ID < b.ID:
		return -1
	case a.ID > b.ID:
		return 1
	default:
		return 0
	}
}

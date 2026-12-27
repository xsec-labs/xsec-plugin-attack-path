package attackpath

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// AddFinding upserts a shared finding by fingerprint. A subagent may only file findings on its own node.
func (s *Store) AddFinding(ctx context.Context, scope Scope, input AddFinding) (Mutation[SharedFinding], error) {
	input.Data = optionalRaw(input.Data)
	if err := validateFinding(input); err != nil {
		return Mutation[SharedFinding]{}, err
	}
	if scope.nodeID != nil && (input.NodeID == nil || *input.NodeID != *scope.nodeID) {
		return Mutation[SharedFinding]{}, errors.New("subagent finding must belong to its assigned node")
	}
	var data *string
	if len(input.Data) > 0 {
		canonical, err := canonicalJSON(input.Data)
		if err != nil {
			return Mutation[SharedFinding]{}, fmt.Errorf("serialize attack-path finding data: %w", err)
		}
		encoded := string(canonical)
		data = &encoded
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at := now()
	return withTx(ctx, s.db, func(ctx context.Context, tx *sql.Tx) (Mutation[SharedFinding], error) {
		if err := ensureScopeWritable(ctx, tx, scope); err != nil {
			return Mutation[SharedFinding]{}, err
		}
		if err := ensureParent(ctx, tx, scope, input.NodeID); err != nil {
			return Mutation[SharedFinding]{}, err
		}
		if _, err := tx.ExecContext(ctx,
			// origin 只在插入时记为 sidecar；ON CONFLICT 不改它，所以边车更新宿主写的同指纹行时，行仍归宿主（边车门不认）。宿主的 upsert 则总是把它改为 host，两边不对称是有意的。
			"INSERT INTO shared_findings(id,assignment_id,lease_generation,node_id,fingerprint,kind,severity,title,data_json,found_by,created_at,updated_at,origin) VALUES(?1,?2,?3,?4,?5,COALESCE(?6,'info'),COALESCE(?7,'info'),?8,COALESCE(?9,'{}'),?10,?11,?11,'sidecar') ON CONFLICT(assignment_id,lease_generation,fingerprint) DO UPDATE SET node_id=COALESCE(?4,shared_findings.node_id),kind=COALESCE(?6,shared_findings.kind),severity=COALESCE(?7,shared_findings.severity),title=excluded.title,data_json=COALESCE(?9,shared_findings.data_json),found_by=excluded.found_by,updated_at=CASE WHEN excluded.updated_at <= shared_findings.updated_at THEN shared_findings.updated_at + 1 ELSE excluded.updated_at END",
			newID("finding"), scope.assignmentID, scope.leaseGeneration, input.NodeID, input.Fingerprint,
			input.Kind, input.Severity, input.Title, data, scope.role, at,
		); err != nil {
			return Mutation[SharedFinding]{}, fmt.Errorf("upsert attack-path finding: %w", err)
		}
		rev, err := bumpRevision(ctx, tx, scope)
		if err != nil {
			return Mutation[SharedFinding]{}, err
		}
		finding, err := readFinding(ctx, tx, scope, input.Fingerprint)
		if err != nil {
			return Mutation[SharedFinding]{}, err
		}
		return Mutation[SharedFinding]{Value: finding, Revision: rev}, nil
	})
}

// DeleteFinding removes a finding by fingerprint. Subagent scopes cannot delete findings.
func (s *Store) DeleteFinding(ctx context.Context, scope Scope, input DeleteFinding) (Mutation[SharedFinding], error) {
	if scope.nodeID != nil {
		return Mutation[SharedFinding]{}, errors.New("subagent scope cannot delete attack-path findings")
	}
	if err := requiredText(input.Fingerprint, "fingerprint"); err != nil {
		return Mutation[SharedFinding]{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return withTx(ctx, s.db, func(ctx context.Context, tx *sql.Tx) (Mutation[SharedFinding], error) {
		if err := ensureScopeWritable(ctx, tx, scope); err != nil {
			return Mutation[SharedFinding]{}, err
		}
		finding, err := readFinding(ctx, tx, scope, input.Fingerprint)
		if err != nil {
			return Mutation[SharedFinding]{}, err
		}
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM shared_findings WHERE assignment_id=?1 AND lease_generation=?2 AND fingerprint=?3",
			scope.assignmentID, scope.leaseGeneration, input.Fingerprint,
		); err != nil {
			return Mutation[SharedFinding]{}, fmt.Errorf("delete attack-path finding: %w", err)
		}
		rev, err := bumpRevision(ctx, tx, scope)
		if err != nil {
			return Mutation[SharedFinding]{}, err
		}
		return Mutation[SharedFinding]{Value: finding, Revision: rev}, nil
	})
}

// ListFindings returns the findings visible to scope, oldest first.
func (s *Store) ListFindings(ctx context.Context, scope Scope) (Read[[]SharedFinding], error) {
	return s.ListFindingsFiltered(ctx, scope, ListFindingsFilter{})
}

// ListFindingsFiltered returns findings visible to scope, optionally filtered by nodeId, oldest first.
func (s *Store) ListFindingsFiltered(ctx context.Context, scope Scope, filter ListFindingsFilter) (Read[[]SharedFinding], error) {
	if err := validateListFindingsFilter(filter); err != nil {
		return Read[[]SharedFinding]{}, err
	}
	if filter.NodeID != nil {
		if err := scope.requireNode(*filter.NodeID); err != nil {
			return Read[[]SharedFinding]{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+findingColumns+" FROM shared_findings WHERE assignment_id=?1 AND lease_generation=?2 AND (?3 IS NULL OR node_id=?3) AND (?4 IS NULL OR node_id=?4) ORDER BY created_at,id",
		scope.assignmentID, scope.leaseGeneration, scope.nodeID, filter.NodeID)
	if err != nil {
		return Read[[]SharedFinding]{}, err
	}
	findings := []SharedFinding{}
	for rows.Next() {
		finding, err := scanFinding(rows)
		if err != nil {
			rows.Close()
			return Read[[]SharedFinding]{}, err
		}
		findings = append(findings, finding)
	}
	if err := rows.Close(); err != nil {
		return Read[[]SharedFinding]{}, err
	}
	if err := rows.Err(); err != nil {
		return Read[[]SharedFinding]{}, err
	}
	rev, err := revision(ctx, s.db, scope)
	if err != nil {
		return Read[[]SharedFinding]{}, err
	}
	return Read[[]SharedFinding]{Value: findings, Revision: rev}, nil
}

// optionalRaw treats a JSON null (or empty) field as absent, as serde does for Option<Value>.
func optionalRaw(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	return trimmed
}

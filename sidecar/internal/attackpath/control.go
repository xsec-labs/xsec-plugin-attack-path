package attackpath

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/treestatus"
)

const maxOperationIDLength = 256

const (
	reportFenceReason  = "report_finalization"
	cleanupFenceReason = "scope_cleanup"
)

// ControlOperation is one Host-issued change. Its JSON is the Rust wire form: a "type" tag first, then camelCase
// fields, with the same optional fields omitted.
type ControlOperation struct {
	Type string

	// bind and release
	NodeID      string
	SubagentID  string
	PageGroupID string // bind only
	// bind only
	ParentProcessID *string
	RootSessionID   *string

	// complete
	Status     string
	Conclusion *string
	Reason     *string
	ExitCode   *int64

	// cleanup
	ReportFenceRevision *int64
}

// ControlRequest is the custom "xsec/attack-path/control" request body.
type ControlRequest struct {
	OperationID      string           `json:"operationId"`
	ExpectedRevision int64            `json:"expectedRevision"`
	Resume           bool             `json:"resume"`
	Operation        ControlOperation `json:"operation"`
}

// ControlResponse is the reply to a control request. Result is JSON with sorted keys.
type ControlResponse struct {
	OperationID string          `json:"operationId"`
	Status      string          `json:"status"`
	Revision    int64           `json:"revision"`
	Replayed    bool            `json:"replayed"`
	Result      json.RawMessage `json:"result"`
}

// MarshalJSON writes the tagged wire form.
func (op ControlOperation) MarshalJSON() ([]byte, error) {
	switch op.Type {
	case "bind":
		return marshalCanonical(struct {
			Type            string  `json:"type"`
			NodeID          string  `json:"nodeId"`
			SubagentID      string  `json:"subagentId"`
			PageGroupID     string  `json:"pageGroupId"`
			ParentProcessID *string `json:"parentProcessId,omitempty"`
			RootSessionID   *string `json:"rootSessionId,omitempty"`
		}{op.Type, op.NodeID, op.SubagentID, op.PageGroupID, op.ParentProcessID, op.RootSessionID})
	case "complete":
		return marshalCanonical(struct {
			Type       string  `json:"type"`
			SubagentID string  `json:"subagentId"`
			Status     string  `json:"status"`
			Conclusion *string `json:"conclusion"`
			Reason     *string `json:"reason"`
			ExitCode   *int64  `json:"exitCode"`
		}{op.Type, op.SubagentID, op.Status, op.Conclusion, op.Reason, op.ExitCode})
	case "release":
		return marshalCanonical(struct {
			Type       string `json:"type"`
			NodeID     string `json:"nodeId"`
			SubagentID string `json:"subagentId"`
		}{op.Type, op.NodeID, op.SubagentID})
	case "cleanup":
		return marshalCanonical(struct {
			Type                string `json:"type"`
			ReportFenceRevision *int64 `json:"reportFenceRevision,omitempty"`
		}{op.Type, op.ReportFenceRevision})
	}
	return nil, fmt.Errorf("unknown attack-path control operation %q", op.Type)
}

// UnmarshalJSON reads the tagged wire form. Unknown fields and missing required fields are rejected.
func (op *ControlOperation) UnmarshalJSON(data []byte) error {
	var tag struct {
		Type *string `json:"type"`
	}
	if err := json.Unmarshal(data, &tag); err != nil {
		return err
	}
	if tag.Type == nil {
		return errors.New("missing field `type`")
	}
	strict := func(target any) error {
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		return decoder.Decode(target)
	}
	switch *tag.Type {
	case "bind":
		var in struct {
			Type            string  `json:"type"`
			NodeID          *string `json:"nodeId"`
			SubagentID      *string `json:"subagentId"`
			PageGroupID     *string `json:"pageGroupId"`
			ParentProcessID *string `json:"parentProcessId"`
			RootSessionID   *string `json:"rootSessionId"`
		}
		if err := strict(&in); err != nil {
			return err
		}
		if in.NodeID == nil || in.SubagentID == nil || in.PageGroupID == nil {
			return errors.New("missing field in bind operation")
		}
		*op = ControlOperation{Type: "bind", NodeID: *in.NodeID, SubagentID: *in.SubagentID, PageGroupID: *in.PageGroupID,
			ParentProcessID: in.ParentProcessID, RootSessionID: in.RootSessionID}
	case "complete":
		var in struct {
			Type       string  `json:"type"`
			SubagentID *string `json:"subagentId"`
			Status     *string `json:"status"`
			Conclusion *string `json:"conclusion"`
			Reason     *string `json:"reason"`
			ExitCode   *int64  `json:"exitCode"`
		}
		if err := strict(&in); err != nil {
			return err
		}
		if in.SubagentID == nil || in.Status == nil {
			return errors.New("missing field in complete operation")
		}
		*op = ControlOperation{Type: "complete", SubagentID: *in.SubagentID, Status: *in.Status,
			Conclusion: in.Conclusion, Reason: in.Reason, ExitCode: in.ExitCode}
	case "release":
		var in struct {
			Type       string  `json:"type"`
			NodeID     *string `json:"nodeId"`
			SubagentID *string `json:"subagentId"`
		}
		if err := strict(&in); err != nil {
			return err
		}
		if in.NodeID == nil || in.SubagentID == nil {
			return errors.New("missing field in release operation")
		}
		*op = ControlOperation{Type: "release", NodeID: *in.NodeID, SubagentID: *in.SubagentID}
	case "cleanup":
		var in struct {
			Type                string `json:"type"`
			ReportFenceRevision *int64 `json:"reportFenceRevision"`
		}
		if err := strict(&in); err != nil {
			return err
		}
		*op = ControlOperation{Type: "cleanup", ReportFenceRevision: in.ReportFenceRevision}
	default:
		return fmt.Errorf("unknown variant `%s`", *tag.Type)
	}
	return nil
}

// Control applies one Host operation under scope. Operation IDs are idempotent: a completed operation replays
// its stored response, and an interrupted one runs again only when the caller resumes it explicitly.
func (s *Store) Control(ctx context.Context, scope Scope, request ControlRequest) (ControlResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return executeControl(ctx, s.db, scope, request)
}

type storedOperation struct {
	assignmentID    string
	leaseGeneration int64
	requestJSON     string
	status          string
	result          *string
}

func executeControl(ctx context.Context, db *sql.DB, scope Scope, request ControlRequest) (ControlResponse, error) {
	if strings.TrimSpace(request.OperationID) == "" || len(request.OperationID) > maxOperationIDLength || request.ExpectedRevision < 0 {
		return ControlResponse{}, errors.New("attack-path control operation identity is invalid")
	}
	canonical := request
	canonical.Resume = false
	encoded, err := marshalCanonical(canonical)
	if err != nil {
		return ControlResponse{}, fmt.Errorf("serialize attack-path Host operation: %w", err)
	}
	response, done, err := beginOperation(ctx, db, scope, request, string(encoded))
	if err != nil || done {
		return response, err
	}
	applied, err := applyOperation(ctx, db, scope, request)
	if err != nil {
		return recordFailure(ctx, db, scope, request, err)
	}
	return applied, nil
}

// beginOperation records a new operation, or returns the stored outcome of an existing one. done reports that
// response is final and nothing should be applied.
func beginOperation(ctx context.Context, db *sql.DB, scope Scope, request ControlRequest, requestJSON string) (ControlResponse, bool, error) {
	stored, found, err := readOperation(ctx, db, request.OperationID)
	if err != nil {
		return ControlResponse{}, false, err
	}
	if !found {
		if _, err := db.ExecContext(ctx,
			"INSERT INTO host_operations(operation_id,assignment_id,lease_generation,expected_revision,request_json,status,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,'pending',?6,?6)",
			request.OperationID, scope.assignmentID, scope.leaseGeneration, request.ExpectedRevision, requestJSON, now(),
		); err != nil {
			return ControlResponse{}, false, fmt.Errorf("record attack-path Host operation: %w", err)
		}
		return ControlResponse{}, false, nil
	}
	if stored.assignmentID != scope.assignmentID || stored.leaseGeneration != scope.leaseGeneration || stored.requestJSON != requestJSON {
		return ControlResponse{}, false, errors.New("attack-path operation ID was already used for a different request")
	}
	if stored.status == "completed" {
		if stored.result == nil {
			return ControlResponse{}, false, errors.New("completed attack-path operation has no result")
		}
		var response ControlResponse
		if err := json.Unmarshal([]byte(*stored.result), &response); err != nil {
			return ControlResponse{}, false, err
		}
		response.Replayed = true
		return response, true, nil
	}
	if !request.Resume {
		rev, err := revision(ctx, db, scope)
		if err != nil {
			return ControlResponse{}, false, err
		}
		return ControlResponse{
			OperationID: request.OperationID,
			Status:      stored.status,
			Revision:    rev,
			Replayed:    true,
			Result:      json.RawMessage(`{"diagnostic":"explicit resume is required"}`),
		}, true, nil
	}
	if _, err := db.ExecContext(ctx,
		"UPDATE host_operations SET status='pending',result_json=NULL,updated_at=?2 WHERE operation_id=?1",
		request.OperationID, now(),
	); err != nil {
		return ControlResponse{}, false, err
	}
	return ControlResponse{}, false, nil
}

func readOperation(ctx context.Context, q querier, operationID string) (storedOperation, bool, error) {
	var stored storedOperation
	var result sql.NullString
	err := q.QueryRowContext(ctx,
		"SELECT assignment_id,lease_generation,request_json,status,result_json FROM host_operations WHERE operation_id=?1",
		operationID,
	).Scan(&stored.assignmentID, &stored.leaseGeneration, &stored.requestJSON, &stored.status, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return storedOperation{}, false, nil
	}
	if err != nil {
		return storedOperation{}, false, fmt.Errorf("read attack-path Host operation: %w", err)
	}
	if result.Valid {
		stored.result = &result.String
	}
	return stored, true, nil
}

func applyOperation(ctx context.Context, db *sql.DB, scope Scope, request ControlRequest) (ControlResponse, error) {
	return withTx(ctx, db, func(ctx context.Context, tx *sql.Tx) (ControlResponse, error) {
		actual, err := revision(ctx, tx, scope)
		if err != nil {
			return ControlResponse{}, err
		}
		if actual != request.ExpectedRevision {
			return ControlResponse{}, fmt.Errorf("attack-path revision conflict: expected %d, actual %d", request.ExpectedRevision, actual)
		}
		value, changed, err := mutate(ctx, tx, scope, request.Operation)
		if err != nil {
			return ControlResponse{}, err
		}
		rev := actual
		if changed {
			rev, err = bumpRevision(ctx, tx, scope)
			if err != nil {
				return ControlResponse{}, err
			}
		}
		result, err := marshalCanonical(value)
		if err != nil {
			return ControlResponse{}, err
		}
		response := ControlResponse{OperationID: request.OperationID, Status: "completed", Revision: rev, Replayed: false, Result: result}
		responseJSON, err := marshalCanonical(response)
		if err != nil {
			return ControlResponse{}, err
		}
		if _, err := tx.ExecContext(ctx,
			"UPDATE host_operations SET status='completed',result_json=?2,updated_at=?3 WHERE operation_id=?1",
			request.OperationID, string(responseJSON), now(),
		); err != nil {
			return ControlResponse{}, err
		}
		return response, nil
	})
}

func recordFailure(ctx context.Context, db *sql.DB, scope Scope, request ControlRequest, cause error) (ControlResponse, error) {
	rev, err := revision(ctx, db, scope)
	if err != nil {
		return ControlResponse{}, err
	}
	diagnostic, err := marshalCanonical(map[string]string{"diagnostic": cause.Error()})
	if err != nil {
		return ControlResponse{}, err
	}
	response := ControlResponse{OperationID: request.OperationID, Status: "failed", Revision: rev, Replayed: false, Result: diagnostic}
	responseJSON, err := marshalCanonical(response)
	if err != nil {
		return ControlResponse{}, err
	}
	if _, err := db.ExecContext(ctx,
		"UPDATE host_operations SET status='failed',result_json=?2,updated_at=?3 WHERE operation_id=?1",
		request.OperationID, string(responseJSON), now(),
	); err != nil {
		return ControlResponse{}, err
	}
	return response, nil
}

// mutate applies one operation inside the transaction. changed reports whether the scope revision must advance.
func mutate(ctx context.Context, tx *sql.Tx, scope Scope, operation ControlOperation) (map[string]any, bool, error) {
	switch operation.Type {
	case "bind":
		if err := ensureScopeWritable(ctx, tx, scope); err != nil {
			return nil, false, err
		}
		value, err := bind(ctx, tx, scope, operation)
		return value, err == nil, err
	case "complete":
		return complete(ctx, tx, scope, operation)
	case "release":
		if err := ensureScopeWritable(ctx, tx, scope); err != nil {
			return nil, false, err
		}
		value, err := release(ctx, tx, scope, operation)
		return value, err == nil, err
	case "cleanup":
		value, err := cleanup(ctx, tx, scope, operation.ReportFenceRevision)
		return value, err == nil, err
	}
	return nil, false, fmt.Errorf("unknown attack-path control operation %q", operation.Type)
}

func bind(ctx context.Context, tx *sql.Tx, scope Scope, op ControlOperation) (map[string]any, error) {
	at := now()
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO subagent_sessions(id,assignment_id,root_session_id,lease_generation,node_id,role,page_group_id,status,parent_process_id,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,'sub',?6,'dispatched',?7,?8,?8)",
		op.SubagentID, scope.assignmentID, op.RootSessionID, scope.leaseGeneration, op.NodeID, op.PageGroupID, op.ParentProcessID, at,
	); err != nil {
		return nil, fmt.Errorf("insert attack-path subagent: %w", err)
	}
	result, err := tx.ExecContext(ctx,
		"UPDATE tree_nodes SET subagent_id=?1,status='running',updated_at=?2 WHERE id=?3 AND assignment_id=?4 AND lease_generation=?5 AND subagent_id IS NULL AND status NOT IN ('done','vuln','skipped','failed','cancelled','completed')",
		op.SubagentID, at, op.NodeID, scope.assignmentID, scope.leaseGeneration,
	)
	if err != nil {
		return nil, fmt.Errorf("bind attack-path node: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return nil, errors.New("attack-path node cannot be bound in the active scope")
	}
	return map[string]any{"nodeId": op.NodeID, "subagentId": op.SubagentID}, nil
}

func complete(ctx context.Context, tx *sql.Tx, scope Scope, op ControlOperation) (map[string]any, bool, error) {
	if !treestatus.Verdict(op.Status) {
		return nil, false, errors.New("invalid terminal subagent status")
	}
	var nodeID *string
	var currentStatus string
	err := tx.QueryRowContext(ctx,
		"SELECT node_id,status FROM subagent_sessions WHERE id=?1 AND assignment_id=?2 AND lease_generation=?3",
		op.SubagentID, scope.assignmentID, scope.leaseGeneration,
	).Scan(&nodeID, &currentStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, errors.New("attack-path subagent not found")
	}
	if err != nil {
		return nil, false, err
	}
	if treestatus.SubagentEnded(currentStatus) {
		return map[string]any{
			"nodeId":          nodeID,
			"subagentId":      op.SubagentID,
			"status":          currentStatus,
			"alreadyTerminal": true,
		}, false, nil
	}
	if err := ensureScopeWritable(ctx, tx, scope); err != nil {
		return nil, false, err
	}
	if nodeID == nil {
		return nil, false, errors.New("active attack-path subagent has no node")
	}
	at := now()
	sessionStatus := op.Status
	if op.Status == "vuln" {
		sessionStatus = "done"
	}
	subagents, err := execCount(ctx, tx,
		"UPDATE subagent_sessions SET status=?2,status_reason=COALESCE(?3,status_reason),heartbeat_at=?4,completed_at=?4,exit_code=COALESCE(?5,exit_code),version=version+1,updated_at=?4 WHERE id=?1 AND assignment_id=?6 AND lease_generation=?7 AND status NOT IN ('done','failed','cancelled','completed')",
		op.SubagentID, sessionStatus, op.Reason, at, op.ExitCode, scope.assignmentID, scope.leaseGeneration,
	)
	if err != nil {
		return nil, false, err
	}
	nodes, err := execCount(ctx, tx,
		"UPDATE tree_nodes SET status=?2,conclusion=COALESCE(?3,conclusion),updated_at=?4 WHERE id=?1 AND assignment_id=?5 AND lease_generation=?6 AND subagent_id=?7",
		*nodeID, op.Status, op.Conclusion, at, scope.assignmentID, scope.leaseGeneration, op.SubagentID,
	)
	if err != nil {
		return nil, false, err
	}
	if subagents != 1 || nodes != 1 {
		return nil, false, errors.New("attack-path completion did not update exactly one session and node")
	}
	return map[string]any{"nodeId": *nodeID, "subagentId": op.SubagentID, "status": op.Status}, true, nil
}

func release(ctx context.Context, tx *sql.Tx, scope Scope, op ControlOperation) (map[string]any, error) {
	at := now()
	nodes, err := execCount(ctx, tx,
		"UPDATE tree_nodes SET subagent_id=NULL,status='pending',updated_at=?4 WHERE id=?1 AND assignment_id=?2 AND lease_generation=?3 AND subagent_id=?5",
		op.NodeID, scope.assignmentID, scope.leaseGeneration, at, op.SubagentID,
	)
	if err != nil {
		return nil, err
	}
	if nodes != 1 {
		return nil, errors.New("attack-path release did not update exactly one node")
	}
	// The session is deleted only when no node still references it, so a release cannot strand another node's reference.
	subagents, err := execCount(ctx, tx,
		"DELETE FROM subagent_sessions WHERE id=?1 AND assignment_id=?2 AND lease_generation=?3 AND NOT EXISTS (SELECT 1 FROM tree_nodes WHERE tree_nodes.subagent_id=subagent_sessions.id)",
		op.SubagentID, scope.assignmentID, scope.leaseGeneration,
	)
	if err != nil {
		return nil, err
	}
	if subagents != 1 {
		return nil, errors.New("attack-path release did not delete exactly one session")
	}
	return map[string]any{"nodes": nodes, "subagents": subagents}, nil
}

func cleanup(ctx context.Context, tx *sql.Tx, scope Scope, reportFence *int64) (map[string]any, error) {
	if err := prepareCleanupFence(ctx, tx, scope, reportFence); err != nil {
		return nil, err
	}
	subagents, err := execCount(ctx, tx,
		"DELETE FROM subagent_sessions WHERE assignment_id=?1 AND lease_generation=?2",
		scope.assignmentID, scope.leaseGeneration)
	if err != nil {
		return nil, err
	}
	findings, err := execCount(ctx, tx,
		"DELETE FROM shared_findings WHERE assignment_id=?1 AND lease_generation=?2",
		scope.assignmentID, scope.leaseGeneration)
	if err != nil {
		return nil, err
	}
	nodes, err := execCount(ctx, tx,
		"DELETE FROM tree_nodes WHERE assignment_id=?1 AND lease_generation=?2",
		scope.assignmentID, scope.leaseGeneration)
	if err != nil {
		return nil, err
	}
	return map[string]any{"nodes": nodes, "findings": findings, "subagents": subagents}, nil
}

type writeFence struct {
	revision int64
	reason   string
}

func readWriteFence(ctx context.Context, q querier, scope Scope) (*writeFence, error) {
	var fence writeFence
	err := q.QueryRowContext(ctx,
		"SELECT revision,reason FROM scope_write_fences WHERE assignment_id=?1 AND lease_generation=?2",
		scope.assignmentID, scope.leaseGeneration,
	).Scan(&fence.revision, &fence.reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read attack-path write fence: %w", err)
	}
	return &fence, nil
}

// prepareCleanupFence fences the scope before a cleanup, or takes over a report-finalization fence when the
// caller names its exact revision.
func prepareCleanupFence(ctx context.Context, tx *sql.Tx, scope Scope, expected *int64) error {
	fence, err := readWriteFence(ctx, tx, scope)
	if err != nil {
		return err
	}
	switch {
	case fence == nil && expected != nil:
		return errors.New("attack-path report fence changed before cleanup")
	case fence == nil:
		rev, err := revision(ctx, tx, scope)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			"INSERT INTO scope_write_fences(assignment_id,lease_generation,revision,reason,created_at) VALUES(?1,?2,?3,'scope_cleanup',?4)",
			scope.assignmentID, scope.leaseGeneration, rev, now(),
		)
		return err
	case fence.reason == cleanupFenceReason && expected == nil:
		return nil
	case fence.reason == reportFenceReason && expected != nil && fence.revision == *expected:
		return replaceReportFence(ctx, tx, scope, fence.revision)
	case fence.reason == reportFenceReason:
		return errors.New("attack-path report finalization fence requires an exact cleanup handoff")
	default:
		return fmt.Errorf("unsupported attack-path write fence: %s", fence.reason)
	}
}

func replaceReportFence(ctx context.Context, tx *sql.Tx, scope Scope, rev int64) error {
	current, err := revision(ctx, tx, scope)
	if err != nil {
		return err
	}
	if current != rev {
		return errors.New("attack-path revision changed behind report fence")
	}
	changed, err := execCount(ctx, tx,
		"UPDATE scope_write_fences SET reason='scope_cleanup',created_at=?4 WHERE assignment_id=?1 AND lease_generation=?2 AND revision=?3 AND reason='report_finalization'",
		scope.assignmentID, scope.leaseGeneration, rev, now(),
	)
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("attack-path report fence changed before cleanup")
	}
	return nil
}

// execCount runs a write and returns how many rows it changed.
func execCount(ctx context.Context, tx *sql.Tx, query string, args ...any) (int64, error) {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

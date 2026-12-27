package attackpath

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/treetype"
)

var (
	nodeStatuses = []string{
		"pending", "idle", "waiting", "running", "blocked", "done", "vuln", "not-found",
		"skipped", "failed", "cancelled", "completed", "closed", "stopped",
	}
	testValues = []string{"unknown", "low", "medium", "high"}
	severities = []string{"critical", "high", "medium", "low", "info"}
)

const maxTextBytes = 8192

// TreeNode is the node shape returned to the caller (camelCase, as the Rust sidecar serialized it).
type TreeNode struct {
	ID              string  `json:"id"`
	AssignmentID    string  `json:"assignmentId"`
	LeaseGeneration int64   `json:"leaseGeneration"`
	ParentID        *string `json:"parentId"`
	Title           string  `json:"title"`
	Kind            string  `json:"kind"`
	NodeType        string  `json:"nodeType"`
	Target          *string `json:"target"`
	TestValue       string  `json:"testValue"`
	Priority        *int64  `json:"priority"`
	Status          string  `json:"status"`
	Brief           *string `json:"brief"`
	Conclusion      *string `json:"conclusion"`
	SubagentID      *string `json:"subagentId"`
	CreatedAt       int64   `json:"createdAt"`
	UpdatedAt       int64   `json:"updatedAt"`
	Revision        int64   `json:"revision"`
}

// SharedFinding is a finding keyed by fingerprint within one scope.
type SharedFinding struct {
	ID              string          `json:"id"`
	AssignmentID    string          `json:"assignmentId"`
	LeaseGeneration int64           `json:"leaseGeneration"`
	NodeID          *string         `json:"nodeId"`
	Fingerprint     string          `json:"fingerprint"`
	Kind            string          `json:"kind"`
	Severity        string          `json:"severity"`
	Title           string          `json:"title"`
	Data            json.RawMessage `json:"data"`
	FoundBy         *string         `json:"foundBy"`
	CreatedAt       int64           `json:"createdAt"`
	UpdatedAt       int64           `json:"updatedAt"`
}

// CreateNode is the attack_path_node_create input. Type and Priority are optional: Type defaults from Kind and
// Priority defaults from TestValue.
type CreateNode struct {
	Title     string  `json:"title"`
	ParentID  *string `json:"parentId"`
	Kind      *string `json:"kind"`
	Type      *string `json:"type"`
	Target    *string `json:"target"`
	TestValue *string `json:"testValue"`
	Priority  *int64  `json:"priority"`
	Brief     *string `json:"brief"`
}

// UpdateNode is the attack_path_node_update input.
type UpdateNode struct {
	NodeID           string  `json:"nodeId"`
	Title            *string `json:"title"`
	ParentID         *string `json:"parentId"`
	Target           *string `json:"target"`
	Brief            *string `json:"brief"`
	Priority         *int64  `json:"priority"`
	Status           *string `json:"status"`
	TestValue        *string `json:"testValue"`
	Conclusion       *string `json:"conclusion"`
	ExpectedRevision *int64  `json:"expectedRevision"`
}

// DeleteNode is the attack_path_node_delete input.
type DeleteNode struct {
	NodeID           string `json:"nodeId"`
	ExpectedRevision *int64 `json:"expectedRevision"`
}

// AddFinding is the attack_path_finding_add input.
type AddFinding struct {
	Fingerprint string          `json:"fingerprint"`
	Title       string          `json:"title"`
	NodeID      *string         `json:"nodeId"`
	Kind        *string         `json:"kind"`
	Severity    *string         `json:"severity"`
	Data        json.RawMessage `json:"data"`
}

// DeleteFinding is the attack_path_finding_delete input.
type DeleteFinding struct {
	Fingerprint string `json:"fingerprint"`
}

func validateCreate(input CreateNode) error {
	if err := requiredText(input.Title, "title"); err != nil {
		return err
	}
	for _, field := range []struct {
		value *string
		name  string
	}{{input.ParentID, "parentId"}, {input.Kind, "kind"}, {input.Target, "target"}, {input.Brief, "brief"}} {
		if err := optionalText(field.value, field.name); err != nil {
			return err
		}
	}
	if err := optionalEnum(input.Type, "type", treetype.NodeTypes); err != nil {
		return err
	}
	if input.Priority != nil && !treetype.ValidPriority(*input.Priority) {
		return fmt.Errorf("priority must be %d..%d", treetype.MinPriority, treetype.MaxPriority)
	}
	return optionalEnum(input.TestValue, "testValue", testValues)
}

func validateUpdate(input UpdateNode) error {
	if err := requiredText(input.NodeID, "nodeId"); err != nil {
		return err
	}
	for _, field := range []struct {
		value *string
		name  string
	}{
		{input.Title, "title"}, {input.ParentID, "parentId"},
		{input.Target, "target"}, {input.Brief, "brief"}, {input.Conclusion, "conclusion"},
	} {
		if err := optionalText(field.value, field.name); err != nil {
			return err
		}
	}
	if input.Priority != nil && !treetype.ValidPriority(*input.Priority) {
		return fmt.Errorf("priority must be %d..%d", treetype.MinPriority, treetype.MaxPriority)
	}
	if err := optionalEnum(input.Status, "status", nodeStatuses); err != nil {
		return err
	}
	if err := optionalEnum(input.TestValue, "testValue", testValues); err != nil {
		return err
	}
	if input.ExpectedRevision != nil && *input.ExpectedRevision < 0 {
		return errors.New("expectedRevision must not be negative")
	}
	return nil
}

func validateDelete(input DeleteNode) error {
	if err := requiredText(input.NodeID, "nodeId"); err != nil {
		return err
	}
	if input.ExpectedRevision != nil && *input.ExpectedRevision < 0 {
		return errors.New("expectedRevision must not be negative")
	}
	return nil
}

func validateFinding(input AddFinding) error {
	if err := requiredText(input.Fingerprint, "fingerprint"); err != nil {
		return err
	}
	if err := requiredText(input.Title, "title"); err != nil {
		return err
	}
	if err := optionalText(input.NodeID, "nodeId"); err != nil {
		return err
	}
	if err := optionalText(input.Kind, "kind"); err != nil {
		return err
	}
	if err := optionalEnum(input.Severity, "severity", severities); err != nil {
		return err
	}
	if len(input.Data) > 0 && !isJSONObject(input.Data) {
		return errors.New("data must be an object")
	}
	return nil
}

func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func requiredText(value, name string) error {
	if strings.TrimSpace(value) == "" || len(value) > maxTextBytes {
		return fmt.Errorf("%s must be 1..%d characters", name, maxTextBytes)
	}
	return nil
}

func optionalText(value *string, name string) error {
	if value == nil {
		return nil
	}
	return requiredText(*value, name)
}

func optionalEnum(value *string, name string, allowed []string) error {
	if value == nil {
		return nil
	}
	for _, candidate := range allowed {
		if *value == candidate {
			return nil
		}
	}
	return fmt.Errorf("%s must be one of: %s", name, strings.Join(allowed, ", "))
}

// ensureParent requires an optional parent node to exist in the active assignment scope and to be visible to
// the caller's scope.
func ensureParent(ctx context.Context, q querier, scope Scope, parentID *string) error {
	if parentID == nil {
		return nil
	}
	if err := scope.requireNode(*parentID); err != nil {
		return err
	}
	var exists bool
	if err := q.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM tree_nodes WHERE id=?1 AND assignment_id=?2 AND lease_generation=?3)",
		*parentID, scope.assignmentID, scope.leaseGeneration,
	).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errors.New("attack-path parent node is outside the active assignment scope")
	}
	return nil
}

// ensureNodeIsEmpty refuses to delete a node that still has children or shared findings.
func ensureNodeIsEmpty(ctx context.Context, q querier, scope Scope, nodeID string) error {
	hasChildren, err := scopedRowExists(ctx, q, scope, "tree_nodes", "parent_id", nodeID)
	if err != nil {
		return err
	}
	if hasChildren {
		return errors.New("attack-path node has child nodes and cannot be deleted")
	}
	hasFindings, err := scopedRowExists(ctx, q, scope, "shared_findings", "node_id", nodeID)
	if err != nil {
		return err
	}
	if hasFindings {
		return errors.New("attack-path node has shared findings and cannot be deleted")
	}
	return nil
}

func scopedRowExists(ctx context.Context, q querier, scope Scope, table, column, value string) (bool, error) {
	query := fmt.Sprintf(
		"SELECT EXISTS(SELECT 1 FROM %s WHERE %s=?1 AND assignment_id=?2 AND lease_generation=?3)", table, column)
	var exists bool
	if err := q.QueryRowContext(ctx, query, value, scope.assignmentID, scope.leaseGeneration).Scan(&exists); err != nil {
		return false, fmt.Errorf("check attack-path node references: %w", err)
	}
	return exists, nil
}

const nodeColumns = "id,assignment_id,lease_generation,parent_id,title,kind,target,test_value,status,brief,conclusion,subagent_id,created_at,updated_at,node_type,priority"

func readNode(ctx context.Context, q querier, scope Scope, nodeID string) (TreeNode, error) {
	if err := scope.requireNode(nodeID); err != nil {
		return TreeNode{}, err
	}
	row := q.QueryRowContext(ctx,
		"SELECT "+nodeColumns+" FROM tree_nodes WHERE id=?1 AND assignment_id=?2 AND lease_generation=?3",
		nodeID, scope.assignmentID, scope.leaseGeneration)
	node, err := scanNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TreeNode{}, errors.New("attack-path node not found")
	}
	return node, err
}

func readFinding(ctx context.Context, q querier, scope Scope, fingerprint string) (SharedFinding, error) {
	row := q.QueryRowContext(ctx,
		"SELECT "+findingColumns+" FROM shared_findings WHERE assignment_id=?1 AND lease_generation=?2 AND fingerprint=?3",
		scope.assignmentID, scope.leaseGeneration, fingerprint)
	finding, err := scanFinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SharedFinding{}, errors.New("attack-path finding not found")
	}
	return finding, err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanNode(row rowScanner) (TreeNode, error) {
	var node TreeNode
	var updatedAt int64
	var nodeType *string
	var priority *int64
	if err := row.Scan(&node.ID, &node.AssignmentID, &node.LeaseGeneration, &node.ParentID, &node.Title,
		&node.Kind, &node.Target, &node.TestValue, &node.Status, &node.Brief, &node.Conclusion,
		&node.SubagentID, &node.CreatedAt, &updatedAt, &nodeType, &priority); err != nil {
		return TreeNode{}, err
	}
	node.UpdatedAt = updatedAt
	node.NodeType, node.Priority = treetype.Resolve(nodeType, priority, node.Kind, node.TestValue)
	return node, nil
}

const findingColumns = "id,assignment_id,lease_generation,node_id,fingerprint,kind,severity,title,data_json,found_by,created_at,updated_at"

func scanFinding(row rowScanner) (SharedFinding, error) {
	var finding SharedFinding
	var data string
	if err := row.Scan(&finding.ID, &finding.AssignmentID, &finding.LeaseGeneration, &finding.NodeID,
		&finding.Fingerprint, &finding.Kind, &finding.Severity, &finding.Title, &data, &finding.FoundBy,
		&finding.CreatedAt, &finding.UpdatedAt); err != nil {
		return SharedFinding{}, err
	}
	if !json.Valid([]byte(data)) {
		return SharedFinding{}, errors.New("attack-path finding data is not JSON")
	}
	finding.Data = json.RawMessage(data)
	return finding, nil
}

// bumpRevision advances the scope revision and returns the new value.
func bumpRevision(ctx context.Context, q querier, scope Scope) (int64, error) {
	if _, err := q.ExecContext(ctx,
		"INSERT INTO scope_revisions(assignment_id,lease_generation,revision) VALUES(?1,?2,1) ON CONFLICT(assignment_id,lease_generation) DO UPDATE SET revision=revision+1",
		scope.assignmentID, scope.leaseGeneration,
	); err != nil {
		return 0, err
	}
	return revision(ctx, q, scope)
}

// rootKind is the kind of the root node. A lease generation may have only one root; existing rows are not touched.
const rootKind = "root"

// ensureNoSecondRoot rejects a root when the same assignment and lease generation already has one.
func ensureNoSecondRoot(ctx context.Context, q querier, scope Scope, nodeType, kind string) error {
	if nodeType != treetype.NodeRoot && kind != rootKind {
		return nil
	}
	var exists bool
	if err := q.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM tree_nodes WHERE assignment_id=?1 AND lease_generation=?2 AND (node_type=?3 OR kind=?3))",
		scope.assignmentID, scope.leaseGeneration, rootKind,
	).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return errors.New("attack-path root node already exists in this lease generation; attach the new node under it instead of creating a second root")
	}
	return nil
}

// ensureScopeWritable refuses writes to an assignment that is fenced for report finalization.
func ensureScopeWritable(ctx context.Context, q querier, scope Scope) error {
	var fenced bool
	if err := q.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM scope_write_fences WHERE assignment_id=?1 AND lease_generation=?2)",
		scope.assignmentID, scope.leaseGeneration,
	).Scan(&fenced); err != nil {
		return err
	}
	if fenced {
		return errors.New("attack-path assignment is fenced for report finalization")
	}
	return nil
}

func revision(ctx context.Context, q querier, scope Scope) (int64, error) {
	var value int64
	err := q.QueryRowContext(ctx,
		"SELECT revision FROM scope_revisions WHERE assignment_id=?1 AND lease_generation=?2",
		scope.assignmentID, scope.leaseGeneration,
	).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return value, err
}

// marshalCanonical encodes without HTML escaping so stored JSON matches the bytes the Rust sidecar wrote.
func marshalCanonical(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// canonicalJSON re-encodes a JSON object the way serde_json serializes a Value: sorted keys, no HTML escaping,
// and numbers kept as written.
func canonicalJSON(raw []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return marshalCanonical(value)
}

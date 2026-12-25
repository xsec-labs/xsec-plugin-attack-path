// Package attackpath is the Go port of the attack-path MCP sidecar (formerly crates/xsec-attack-path-mcp and
// the portable store in xsec-storage). The sidecar and the Desktop host share one store.sqlite under the plugin
// data directory; this package keeps the sidecar's schema.sql in step with the host's schema_host.sql (a parity
// test compares the table shapes) and keeps the revision and fence rules, so both sides keep reading the same rows.
package attackpath

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/rustio"
	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/treetype"
)

//go:embed schema.sql
var sqliteSchema string

const (
	databaseFile  = "store.sqlite"
	busyTimeoutMS = 5000
)

// DatabasePath is the store.sqlite inside a plugin data directory (PLUGIN_DATA). The Desktop host reads the same
// file to resolve who owns an attack-path node or finding, so the file name is defined here only.
func DatabasePath(dataDir string) string {
	return filepath.Join(dataDir, databaseFile)
}

// CanonicalDatabasePath is DatabasePath for a data directory resolved the way Open resolves it: a Windows verbatim
// prefix (\\?\C:\...) is removed and symlinks are expanded. The directory must already exist. The owner lookup in
// runtime/ops opens the file through this path, so it reads the same store.sqlite the sidecar writes.
func CanonicalDatabasePath(dataDir string) (string, error) {
	canonicalDir, err := rustio.Canonicalize(dataDir)
	if err != nil {
		return "", fmt.Errorf("canonicalize attack-path plugin data directory: %w", err)
	}
	return DatabasePath(canonicalDir), nil
}

// Store is the sidecar's handle on the attack-path database. Calls are serialized, as the Rust store serialized
// them behind one connection lock.
type Store struct {
	mu sync.Mutex
	db *sql.DB
}

// querier is the subset shared by *sql.DB and *sql.Tx.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Open creates the data directory if needed, opens store.sqlite in WAL mode, applies the portable schema, the
// shared tree-node migration (infra/treetype) and the root-session column migration.
func Open(ctx context.Context, dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create attack-path plugin data directory: %w", err)
	}
	// PortableDataDir passes a Windows verbatim path (\\?\C:\...) in PLUGIN_DATA; CanonicalDatabasePath drops the
	// verbatim prefix before the SQLite DSN is built (the DSN splits on '?').
	path, err := CanonicalDatabasePath(dataDir)
	if err != nil {
		return nil, err
	}
	if strings.ContainsRune(path, '?') {
		return nil, errors.New("attack-path plugin data directory cannot contain '?'")
	}
	// _txlock=immediate makes every transaction start with BEGIN IMMEDIATE, the same write lock the Rust store took.
	dsn := fmt.Sprintf("%s?_pragma=busy_timeout(%d)&_pragma=foreign_keys(1)&_txlock=immediate", path, busyTimeoutMS)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open attack-path plugin database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	store := &Store{db: db}
	if err := store.initialize(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) initialize(ctx context.Context) error {
	var journalMode string
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&journalMode); err != nil {
		return fmt.Errorf("configure attack-path plugin WAL: %w", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		return fmt.Errorf("attack-path plugin WAL was not enabled: %s", journalMode)
	}
	if _, err := s.db.ExecContext(ctx, sqliteSchema); err != nil {
		return fmt.Errorf("initialize attack-path plugin database: %w", err)
	}
	if err := treetype.Migrate(ctx, s.db); err != nil {
		return fmt.Errorf("migrate attack-path plugin tree nodes: %w", err)
	}
	return ensureSubagentRootSession(ctx, s.db)
}

// Close releases the database handle.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Close()
}

func ensureSubagentRootSession(ctx context.Context, db querier) error {
	var hasColumn bool
	if err := db.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM pragma_table_info('subagent_sessions') WHERE name='root_session_id')",
	).Scan(&hasColumn); err != nil {
		return fmt.Errorf("inspect attack-path plugin subagent schema: %w", err)
	}
	if !hasColumn {
		if _, err := db.ExecContext(ctx, "ALTER TABLE subagent_sessions ADD COLUMN root_session_id TEXT"); err != nil {
			return fmt.Errorf("add root session to attack-path plugin subagents: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx,
		"CREATE INDEX IF NOT EXISTS idx_subagent_sessions_root_session ON subagent_sessions(assignment_id, root_session_id, created_at)",
	); err != nil {
		return fmt.Errorf("index attack-path plugin subagents by root session: %w", err)
	}
	return nil
}

// Scope is the boundary of one call: assignment, lease generation and role. A subagent scope also names the
// single node it may touch.
type Scope struct {
	assignmentID    string
	leaseGeneration int64
	role            string
	nodeID          *string
}

// NewScope validates an assignment-level scope.
func NewScope(assignmentID string, leaseGeneration int64, role string) (Scope, error) {
	if strings.TrimSpace(assignmentID) == "" || leaseGeneration < 0 || strings.TrimSpace(role) == "" {
		return Scope{}, errors.New("attack-path scope is invalid")
	}
	return Scope{assignmentID: assignmentID, leaseGeneration: leaseGeneration, role: role}, nil
}

// ForSubagent validates a scope narrowed to one subagent and its node.
func ForSubagent(assignmentID string, leaseGeneration int64, subagentID, nodeID string) (Scope, error) {
	if strings.TrimSpace(subagentID) == "" || strings.TrimSpace(nodeID) == "" {
		return Scope{}, errors.New("attack-path subagent scope is invalid")
	}
	scope, err := NewScope(assignmentID, leaseGeneration, "sub")
	if err != nil {
		return Scope{}, err
	}
	node := nodeID
	scope.role = "sub:" + subagentID
	scope.nodeID = &node
	return scope, nil
}

func (s Scope) requireNode(nodeID string) error {
	if s.nodeID != nil && *s.nodeID != nodeID {
		return errors.New("attack-path node is outside the subagent scope")
	}
	return nil
}

// Mutation is a write result: the value and the scope revision after the write.
type Mutation[T any] struct {
	Value    T
	Revision int64
}

// Read is a read result: the value and the scope revision it was read at.
type Read[T any] struct {
	Value    T
	Revision int64
}

func now() int64 { return time.Now().UnixMilli() }

func newID(prefix string) string {
	return prefix + "_" + strings.ReplaceAll(uuid.NewString(), "-", "")
}

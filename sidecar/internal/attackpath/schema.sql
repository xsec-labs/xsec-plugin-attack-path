PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS tree_nodes (
  id TEXT PRIMARY KEY,
  assignment_id TEXT NOT NULL,
  lease_generation INTEGER NOT NULL DEFAULT 0,
  parent_id TEXT,
  title TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'trigger',
  target TEXT,
  test_value TEXT NOT NULL DEFAULT 'unknown',
  status TEXT NOT NULL DEFAULT 'pending',
  brief TEXT,
  conclusion TEXT,
  subagent_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  node_type TEXT CHECK (node_type IS NULL OR node_type IN ('root', 'goal', 'intent', 'fact', 'vuln', 'hint', 'summary')),
  priority INTEGER CHECK (priority IS NULL OR priority BETWEEN 0 AND 9),
  seq INTEGER NOT NULL DEFAULT 0,
  origin TEXT NOT NULL DEFAULT 'sidecar' CHECK (origin IN ('host', 'sidecar'))
);
CREATE INDEX IF NOT EXISTS idx_attack_path_nodes_scope
  ON tree_nodes(assignment_id, lease_generation, created_at);
CREATE INDEX IF NOT EXISTS idx_tree_nodes_parent ON tree_nodes(parent_id);
CREATE TABLE IF NOT EXISTS shared_findings (
  id TEXT PRIMARY KEY,
  assignment_id TEXT NOT NULL,
  lease_generation INTEGER NOT NULL DEFAULT 0,
  node_id TEXT REFERENCES tree_nodes(id) ON DELETE SET NULL,
  fingerprint TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  title TEXT NOT NULL,
  data_json TEXT NOT NULL DEFAULT '{}',
  found_by TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT 0,
  origin TEXT NOT NULL DEFAULT 'sidecar' CHECK (origin IN ('host', 'sidecar')),
  UNIQUE(assignment_id, lease_generation, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_shared_findings_assignment ON shared_findings(assignment_id, created_at);
CREATE TABLE IF NOT EXISTS edges (
  from_id TEXT NOT NULL REFERENCES tree_nodes(id) ON DELETE CASCADE,
  to_id TEXT NOT NULL REFERENCES tree_nodes(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('derive', 'produce', 'intent_chain', 'prove')),
  label TEXT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (from_id, to_id, type)
);
CREATE INDEX IF NOT EXISTS idx_edges_to ON edges(to_id, type);
CREATE TABLE IF NOT EXISTS scope_revisions (
  assignment_id TEXT NOT NULL,
  lease_generation INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  PRIMARY KEY(assignment_id, lease_generation)
);
CREATE TABLE IF NOT EXISTS scope_write_fences (
  assignment_id TEXT NOT NULL,
  lease_generation INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  reason TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(assignment_id, lease_generation)
);
CREATE TABLE IF NOT EXISTS host_operations (
  operation_id TEXT PRIMARY KEY,
  assignment_id TEXT NOT NULL,
  lease_generation INTEGER NOT NULL,
  expected_revision INTEGER NOT NULL,
  request_json TEXT NOT NULL,
  status TEXT NOT NULL,
  result_json TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attack_path_operations_scope
  ON host_operations(assignment_id, lease_generation, status, updated_at);
CREATE TABLE IF NOT EXISTS subagent_sessions (
  id TEXT PRIMARY KEY,
  assignment_id TEXT NOT NULL,
  root_session_id TEXT,
  lease_generation INTEGER NOT NULL DEFAULT 0,
  node_id TEXT,
  role TEXT NOT NULL DEFAULT 'sub',
  session_id TEXT,
  page_group_id TEXT,
  status TEXT NOT NULL DEFAULT 'dispatched',
  parent_process_id TEXT,
  runner_process_id TEXT,
  execution_run_id TEXT,
  acp_session_id TEXT,
  attempt INTEGER NOT NULL DEFAULT 0,
  status_reason TEXT,
  started_at INTEGER,
  heartbeat_at INTEGER,
  cancel_requested_at INTEGER,
  completed_at INTEGER,
  exit_code INTEGER,
  version INTEGER NOT NULL DEFAULT 0,
  token_hash TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_subagent_sessions_token_hash
  ON subagent_sessions(token_hash) WHERE token_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_subagent_sessions_assignment
  ON subagent_sessions(assignment_id, lease_generation, created_at);
CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

package attackpath

import (
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// treeTool is one MCP tool and the Host method it forwards to. The Host checks the arguments; the schema tells the
// Agent what they are.
type treeTool struct {
	name        string
	hostMethod  string
	description string
	schema      string
}

func (t treeTool) descriptor() *mcp.Tool {
	return &mcp.Tool{Name: t.name, Description: t.description, InputSchema: json.RawMessage(t.schema)}
}

var treeTools = []treeTool{
	{
		name: "attack_path_node_create", hostMethod: "host.tasktree.nodes.create",
		description: "Create an attack-path node.",
		schema:      nodeCreateSchema,
	},
	{
		name: "attack_path_node_update", hostMethod: "host.tasktree.nodes.update",
		description: "Update an attack-path node. Parents may also change title, brief, target, priority, or parentId (reparenting syncs the derive edge); node type is immutable.",
		schema:      nodeUpdateSchema,
	},
	{
		name: "attack_path_node_get", hostMethod: "host.tasktree.nodes.get",
		description: "Read one attack-path node.",
		schema:      nodeIDSchema,
	},
	{
		name: "attack_path_node_delete", hostMethod: "host.tasktree.nodes.delete",
		description: "Delete an attack-path node that has no child nodes and no linked findings; edges touching the node are deleted with it.",
		schema:      nodeDeleteSchema,
	},
	{
		name: "attack_path_list", hostMethod: "host.tasktree.nodes.list",
		description: "List attack-path nodes for the active assignment, with optional type, status, parentId, minPriority filters and created/priority sorting.",
		schema:      nodeListSchema,
	},
	{
		name: "attack_path_finding_add", hostMethod: "host.tasktree.findings.add",
		description: "Add or partially update a shared finding by fingerprint (omitted optional fields keep their existing values on update).",
		schema:      findingAddSchema,
	},
	{
		name: "attack_path_finding_delete", hostMethod: "host.tasktree.findings.delete",
		description: "Delete a shared finding by fingerprint.",
		schema:      findingDeleteSchema,
	},
	{
		name: "attack_path_findings_list", hostMethod: "host.tasktree.findings.list",
		description: "List shared findings for the active assignment, optionally filtered by nodeId.",
		schema:      findingsListSchema,
	},
	{
		name: "attack_path_edge_create", hostMethod: "host.tasktree.edges.create",
		description: "Create an intent_chain or prove edge between two attack-path nodes.",
		schema:      edgeCreateSchema,
	},
	{
		name: "attack_path_edge_delete", hostMethod: "host.tasktree.edges.delete",
		description: "Delete an intent_chain or prove edge between two attack-path nodes (derive edges are managed via parentId).",
		schema:      edgeDeleteSchema,
	},
	{
		name: "attack_path_edge_list", hostMethod: "host.tasktree.edges.list",
		description: "List attack-path edges between nodes of the active assignment.",
		schema:      emptySchema,
	},
}

const emptySchema = `{
  "type": "object", "additionalProperties": false
}`

const nodeIDSchema = `{
  "type": "object", "additionalProperties": false,
  "required": ["nodeId"], "properties": { "nodeId": { "type": "string" } }
}`

const nodeCreateSchema = `{
  "type": "object", "additionalProperties": false, "required": ["title"],
  "properties": {
    "title": { "type": "string" },
    "parentId": { "type": "string" },
    "kind": { "type": "string" },
    "type": {
      "type": "string",
      "enum": ["root", "goal", "intent", "fact", "vuln", "hint", "summary"]
    },
    "target": { "type": "string" },
    "brief": { "type": "string" },
    "testValue": { "type": "string", "enum": ["unknown", "low", "medium", "high"] },
    "priority": { "type": "integer", "minimum": 0, "maximum": 9 }
  }
}`

const nodeUpdateSchema = `{
  "type": "object", "additionalProperties": false, "required": ["nodeId"],
  "properties": {
    "nodeId": { "type": "string" },
    "title": { "type": "string" },
    "parentId": { "type": "string" },
    "target": { "type": "string" },
    "brief": { "type": "string" },
    "priority": { "type": "integer", "minimum": 0, "maximum": 9 },
    "conclusion": { "type": "string" },
    "status": {
      "type": "string",
      "enum": [
        "pending", "idle", "waiting", "running", "blocked", "done", "vuln", "not-found",
        "skipped", "failed", "cancelled", "completed", "closed", "stopped"
      ]
    },
    "testValue": { "type": "string", "enum": ["unknown", "low", "medium", "high"] },
    "expectedRevision": {
      "type": "integer", "minimum": 0,
      "description": "Optional graph-level top-level revision returned by node get/list (not per-node). Omit for independent updates."
    }
  }
}`

const nodeDeleteSchema = `{
  "type": "object", "additionalProperties": false, "required": ["nodeId"],
  "properties": {
    "nodeId": { "type": "string" },
    "expectedRevision": {
      "type": "integer", "minimum": 0,
      "description": "Optional graph-level top-level revision returned by node get/list (not per-node)."
    }
  }
}`

const nodeListSchema = `{
  "type": "object", "additionalProperties": false,
  "properties": {
    "type": {
      "type": "string",
      "enum": ["root", "goal", "intent", "fact", "vuln", "hint", "summary"]
    },
    "status": {
      "type": "string",
      "enum": [
        "pending", "idle", "waiting", "running", "blocked", "done", "vuln", "not-found",
        "skipped", "failed", "cancelled", "completed", "closed", "stopped"
      ]
    },
    "parentId": { "type": "string" },
    "minPriority": { "type": "integer", "minimum": 0, "maximum": 9 },
    "sortBy": { "type": "string", "enum": ["created", "priority"] }
  }
}`

const findingAddSchema = `{
  "type": "object", "additionalProperties": false, "required": ["fingerprint", "title"],
  "properties": {
    "fingerprint": { "type": "string" },
    "title": { "type": "string" },
    "nodeId": { "type": "string" },
    "kind": { "type": "string" },
    "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
    "data": { "type": "object" }
  }
}`

const findingDeleteSchema = `{
  "type": "object", "additionalProperties": false, "required": ["fingerprint"],
  "properties": { "fingerprint": { "type": "string" } }
}`

const findingsListSchema = `{
  "type": "object", "additionalProperties": false,
  "properties": { "nodeId": { "type": "string" } }
}`

const edgeCreateSchema = `{
  "type": "object", "additionalProperties": false, "required": ["fromId", "toId", "type"],
  "properties": {
    "fromId": { "type": "string" },
    "toId": { "type": "string" },
    "type": { "type": "string", "enum": ["intent_chain", "prove"] },
    "label": { "type": "string" }
  }
}`

const edgeDeleteSchema = `{
  "type": "object", "additionalProperties": false, "required": ["fromId", "toId", "type"],
  "properties": {
    "fromId": { "type": "string" },
    "toId": { "type": "string" },
    "type": { "type": "string", "enum": ["intent_chain", "prove"] }
  }
}`

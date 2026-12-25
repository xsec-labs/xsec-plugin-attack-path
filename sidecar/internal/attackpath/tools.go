package attackpath

import (
	"encoding/json"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/mcpsdk"
)

// toolDescriptors lists the attack-path tools. The node, finding and list tools keep the names, descriptions and
// schemas the Rust sidecar published; the attack_path_edge_* tools are new.
func toolDescriptors() []*mcpsdk.Tool {
	return []*mcpsdk.Tool{
		tool("attack_path_node_create", "Create an attack-path node.", nodeCreateSchema),
		tool("attack_path_node_update", "Update an attack-path node.", nodeUpdateSchema),
		tool("attack_path_node_get", "Read one attack-path node.", nodeIDSchema),
		tool("attack_path_node_delete", "Delete an empty attack-path node.", nodeDeleteSchema),
		tool("attack_path_list", "List attack-path nodes for the active assignment.", emptySchema),
		tool("attack_path_finding_add", "Add or update a shared finding.", findingAddSchema),
		tool("attack_path_finding_delete", "Delete a shared finding by fingerprint.", findingDeleteSchema),
		tool("attack_path_findings_list", "List shared findings for the active assignment.", emptySchema),
		tool("attack_path_edge_create", "Create an intent_chain or prove edge between two attack-path nodes.", edgeCreateSchema),
		tool("attack_path_edge_list", "List attack-path edges between nodes of the active assignment.", emptySchema),
	}
}

func tool(name, description, schema string) *mcpsdk.Tool {
	return &mcpsdk.Tool{Name: name, Description: description, InputSchema: json.RawMessage(schema)}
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
      "description": "Current top-level revision returned by node get/list."
    }
  }
}`

const nodeDeleteSchema = `{
  "type": "object", "additionalProperties": false, "required": ["nodeId"],
  "properties": {
    "nodeId": { "type": "string" },
    "expectedRevision": {
      "type": "integer", "minimum": 0,
      "description": "Current top-level revision returned by node get/list."
    }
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

const edgeCreateSchema = `{
  "type": "object", "additionalProperties": false, "required": ["fromId", "toId", "type"],
  "properties": {
    "fromId": { "type": "string" },
    "toId": { "type": "string" },
    "type": { "type": "string", "enum": ["intent_chain", "prove"] },
    "label": { "type": "string" }
  }
}`

---
name: attack-path
description: Build the evidence-backed attack path of the active task as typed, prioritized nodes, edges between them, and findings.
---

# Attack Path

Use the attack-path MCP server to record the evidence-backed steps of the active task as a graph. Tool descriptions and input schemas come from `tools/list`; this file says how to use them well.

## Read and filter the graph first

Call `attack_path_list` and `attack_path_edge_list` before you add anything. Reuse an existing node instead of creating a duplicate, and call `attack_path_findings_list` before you add a finding.

`attack_path_list` accepts optional filters (`type`, `status`, `parentId`, `minPriority`) and `sortBy` (`"created"` or `"priority"`). For example, `{"type":"intent","status":"pending","sortBy":"priority"}` returns pending test steps highest priority first. `attack_path_findings_list` accepts an optional `nodeId` filter.

## Node types

Pass `type` and `priority` on every `attack_path_node_create`. `type` is immutable after creation, so choose it up front; parent Agents can update `title`, `brief`, `target`, `priority`, and `parentId` later with `attack_path_node_update` (reparenting rejects cycles and `root`, and keeps the `derive` edge in sync). `kind` stays an open label; the structural role is `type`.

- `root`: the task's entry point. Create one only when `attack_path_list` shows none, and attach goals to it with `parentId`. Leave `priority` unset.
- `goal`: an objective the task is judged on, for example "获取后台管理员权限". Priority 9 for the main goal, 7 or 8 for a secondary one.
- `intent`: one concrete, testable action that moves toward a goal, for example "对 /api/login 的 username 做布尔盲注探测". Set `parentId` to the goal or the lead it tests. If it depends on an earlier intent, also add an `intent_chain` edge from that intent (see Edges).
- `fact`: something you observed directly. Put the evidence in `brief`. A guess is a `hint`, not a fact.
- `vuln`: a weakness you reproduced. Create it only after reproduction; until then it is a `hint`.
- `hint`: an unverified lead, for example "/admin 可能缺少鉴权". Keep it until a test confirms or rejects it.
- `summary`: the conclusion of a finished branch, for example "8080 端口的 Tomcat 管理路径已穷尽". Priority 0.

## Edges

Edges are directed and connect two nodes of the same task.

- `derive` (parent to child) is created by `parentId`. `attack_path_edge_create` rejects `derive`.
- `intent_chain` (intent to a later intent): the later intent can only be tried after the earlier one succeeds. Create it with `attack_path_edge_create` and `type: "intent_chain"`.
- `prove` (fact to goal or vuln): the observed fact is the evidence that establishes the goal or the weakness. Create it with `type: "prove"`. A hint is not evidence, so never prove from one.
- `produce` is not an edge. A finding is linked to the node whose test produced it through `nodeId` on `attack_path_finding_add`. `attack_path_edge_create` rejects `produce`.

The server enforces these edge rules: both nodes must exist in this task; a node cannot link to itself; the same from, to and type cannot repeat; writes are refused while the task's report is being finalized. Remove a mistaken `intent_chain` or `prove` edge with `attack_path_edge_delete` (`derive` edges are managed via `parentId` and cannot be deleted directly).

## Priority

Give every node except the root an integer priority from 0 to 9. It decides what to test next.

- 7 to 9, high: a reproduced access or data exposure; the main goal (9); an intent the goal cannot be reached without.
- 4 to 6, medium: a plausible lead, or an intent that is not tested yet.
- 0 to 3, low: background, banners and version strings with no path to a goal, and summaries of finished branches (0).

Do not put most nodes at 9: a ranking where everything is 9 tells the next Agent nothing. If a node's priority or wording needs adjustment, update it in place with `attack_path_node_update`. Delete an obsolete node with `attack_path_node_delete` once it has no child nodes and no linked findings; edges touching that node are deleted automatically.

## Revisions and concurrency

`revision` is a graph-level version for the active task (returned at the top level of reads and writes; each item echoes that same graph revision). `expectedRevision` on `attack_path_node_update` and `attack_path_node_delete` is optional and checks the graph-level revision. When multiple sub-agents update their own isolated nodes in parallel, omit `expectedRevision` to avoid unrelated graph writes causing conflicts.

## Examples

Good. IDs come from earlier tool results.

1. Goal under the root: `attack_path_node_create {"title":"获取后台管理员权限","type":"goal","priority":9,"parentId":"<root-id>"}`
2. Lead: `attack_path_node_create {"title":"/admin 可能缺少鉴权","type":"hint","priority":5,"parentId":"<goal-id>"}`
3. Test step: `attack_path_node_create {"title":"对 /api/login 的 username 做布尔盲注探测","type":"intent","priority":6,"parentId":"<hint-id>"}`
4. Observation from that test: `attack_path_node_create {"title":"真条件返回 1 条记录，假条件返回 0 条","type":"fact","priority":7,"parentId":"<intent-id>"}`
5. Reproduced weakness, with its finding: `attack_path_node_create {"title":"/api/login 的 username 存在 SQL 注入","type":"vuln","priority":8,"parentId":"<intent-id>"}`, then `attack_path_finding_add {"fingerprint":"sqli:/api/login:username","title":"登录接口 SQL 注入","nodeId":"<intent-id>","severity":"high","data":{"endpoint":"/api/login","parameter":"username"}}`. The `nodeId` is the intent whose test produced the finding.
6. Proof edge: `attack_path_edge_create {"fromId":"<fact-id>","toId":"<vuln-id>","type":"prove","label":"真假条件结果不同，证明注入被执行"}`
7. Dependency edge: `attack_path_edge_create {"fromId":"<login-intent-id>","toId":"<admin-export-intent-id>","type":"intent_chain","label":"需要登录后得到的会话 Cookie"}`
8. Finished dead end: `attack_path_node_create {"title":"8080 端口的 Tomcat 管理路径已穷尽，无可用入口","type":"summary","priority":0,"parentId":"<intent-id>"}`

Not good, and what to do instead:

- `{"title":"继续测试","type":"intent"}`: not testable. Name the request and the result you expect, as in example 3.
- `{"title":"可能存在 SQL 注入","type":"vuln"}`: not reproduced. Record a `hint`, then an `intent` that tests it.
- `{"title":"Server: nginx 1.18","type":"fact","priority":9}`: a banner has no path to a goal. Use priority 0 to 3, and raise it only when it leads to a goal.
- Every node at priority 9: the ranking carries no information.
- `attack_path_edge_create` with `"type":"derive"` or `"type":"produce"`: rejected. Use `parentId` for a child, or `nodeId` on the finding.
- `prove` from a hint: a hint is unverified. Prove from a fact you observed.
- A second `root` while one exists.
- A second node for a fact that `attack_path_list` already shows: update that node's `conclusion` with `attack_path_node_update` instead.

## Workflow

1. Read the graph with `attack_path_list` and `attack_path_edge_list`.
2. Make sure a goal exists for the objective you are working toward.
3. Add each next step as an `intent`, with a priority from the bands above.
4. Record observations as `fact` nodes, and untested leads as `hint` nodes.
5. When a test confirms a weakness: create the `vuln`, add a `prove` edge from the fact that shows it, and add the finding with `nodeId` set to the intent that produced it.
6. Add `intent_chain` edges where a later intent depends on an earlier result.
7. Close a finished branch with a `summary` (priority 0), and set the intent's `status` and `conclusion` with `attack_path_node_update`.

## Sub-agents

A sub-agent works on one node. It can read the graph, update its own node's `status`, `conclusion`, and `testValue` (not `title`, `brief`, `target`, `priority`, or `parentId`), add findings whose `nodeId` is its own node, and list findings and edges. It cannot create nodes or edges, and it cannot delete nodes, edges, or findings. Report new intents and facts in its conclusion; the parent Agent turns them into nodes and edges.

## Compatibility

Nodes created before types and priorities existed have neither field; the server fills them in when it reads those nodes, so leave them as they are. On new nodes, always pass `type` and `priority`. When you omit them, the server derives `type` from `kind` (`trigger` becomes `intent`, an unknown kind becomes `fact`) and `priority` from `testValue` (`high`, `medium` and `low` map to 8, 5 and 2). Treat that as a fallback, not a plan.

`kind` is an open classification string. State-like fields such as `status`, `testValue`, and `severity` use the finite values advertised by `tools/list`.

Use `attack_path_finding_add` only for a supported security finding. Provide a stable fingerprint, concise title, and structured supporting data. Calling `attack_path_finding_add` with an existing `fingerprint` performs a partial update: omitted optional fields (`nodeId`, `kind`, `severity`, `data`) preserve their existing values. Inspect the current finding set with `attack_path_findings_list` before adding a duplicate. Delete an obsolete finding with `attack_path_finding_delete`; only the parent Agent may delete findings.

In xSec, task identity and permissions are supplied by the MCP Fabric. Do not add assignment, project, session, role, authorization, or context fields to a Tool call. The server rejects calls outside the active task scope.

Keep domain data in the plugin runtime store. Use xSec Host Tools for browser, proxy, evidence, report, terminal, audit, and sub-agent operations; those are not attack-path plugin Tools.

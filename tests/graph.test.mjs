// 攻击路径视图的纯数据逻辑：MCP 适配、状态与优先级、编号、图模型与分层布局。
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  buildGraph,
  createNumbering,
  layoutGraph,
  nodeStatusView,
  priorityView,
  readAttackPathNodes,
  readEdges,
  readFindings,
  readOperations,
  readSubagents,
  subagentStatusView,
} from "../com.xsec.desktop/frontend/index.js";

const mcpJson = (payload) => ({ content: [{ type: "text", text: JSON.stringify(payload) }] });

// 与 readAttackPathNodes 的输出同形，供 buildGraph 直接使用。
const node = (fields) => ({
  nodeType: null,
  seq: 0,
  priority: null,
  status: "done",
  target: null,
  brief: null,
  conclusion: null,
  parentId: null,
  subagentId: null,
  ...fields,
});

const SUBAGENTS = [{ id: "s-kerb", nodeId: "kerb", role: "攻击者", status: "running", statusReason: "rate_limited" }];

const FINDINGS = [
  { id: "f-1", title: "弱口令", severity: "low", nodeId: "kerb" },
  { id: "f-2", title: "域管理员泄露", severity: "critical", nodeId: "kerb" },
  { id: "f-3", title: "未知等级", severity: "urgent", nodeId: "evidence" },
  { id: "f-4", title: "孤立发现", severity: "high", nodeId: "ghost" },
];

const NODES = [
  node({ id: "root", title: "外网入口", nodeType: "root", priority: 9, status: "done" }),
  node({ id: "kerb", title: "Kerberoast", nodeType: "goal", priority: 8, status: "running", parentId: "root", subagentId: "s-kerb" }),
  node({ id: "enum", title: "域内枚举", priority: 5, status: "waiting", parentId: "kerb" }),
  node({ id: "evidence", title: "凭据证据", nodeType: "fact", priority: 2, status: "failed", parentId: "enum" }),
];

// 重复的 prove 与自环、未知类型、未知端点都应被丢弃；同一对节点的不同类型边要保留。
const EDGES = [
  { type: "intent_chain", from: "evidence", to: "kerb" },
  { type: "prove", from: "evidence", to: "root" },
  { type: "produce", from: "evidence", to: "root" },
  { type: "prove", from: "evidence", to: "root" },
  { type: "prove", from: "kerb", to: "kerb" },
  { type: "bogus", from: "root", to: "kerb" },
  { type: "prove", from: "kerb", to: "ghost" },
];

test("MCP 节点适配：兼容 snake_case 与 camelCase，丢弃非法优先级与类型", () => {
  const [root, goal] = readAttackPathNodes(
    mcpJson({
      items: [
        { id: "root", title: "外网入口", node_type: "root", priority: 9, status: "done", parent_id: null, subagent_id: "s-1" },
        { id: "goal", title: "域管理员", nodeType: "unknown-type", priority: 12, status: "running", parentId: "root" },
      ],
    }),
  );
  assert.equal(root.nodeType, "root");
  assert.equal(root.priority, 9);
  assert.equal(root.parentId, null);
  assert.equal(root.subagentId, "s-1");
  assert.equal(goal.nodeType, null);
  assert.equal(goal.priority, null);
  assert.equal(goal.parentId, "root");
});

test("MCP 节点适配：seq 只接受正整数，0、负数、小数、缺失或没有 nodeType 都视为未编号", () => {
  const [a, b, c, d, e, f] = readAttackPathNodes(
    mcpJson({
      items: [
        { id: "a", title: "A", nodeType: "goal", seq: 3 },
        { id: "b", title: "B", nodeType: "goal", seq: 0 },
        { id: "c", title: "C", nodeType: "goal" },
        { id: "d", title: "D", nodeType: "goal", seq: 1.5 },
        { id: "e", title: "E", nodeType: "goal", seq: -2 },
        { id: "f", title: "F", seq: 4 },
      ],
    }),
  );
  assert.deepEqual([a.seq, b.seq, c.seq, d.seq, e.seq, f.seq], [3, 0, 0, 0, 0, 0]);
});

test("MCP 返回无效结构时抛出可读错误", () => {
  assert.throws(() => readAttackPathNodes(mcpJson({ items: "not-a-list" })), /攻击路径节点列表无效/);
  assert.throws(() => readAttackPathNodes(mcpJson({ items: [{ title: "没有 ID" }] })), /节点 ID无效/);
  assert.throws(() => readAttackPathNodes({ content: [{ type: "text", text: "[]" }] }), /JSON 内容无效/);
  assert.throws(() => readAttackPathNodes({ isError: true, content: [{ type: "text", text: "内部错误" }] }));
});

test("子 Agent 行只保留有 id 的记录，字段兼容 snake_case", () => {
  assert.deepEqual(
    readSubagents({
      subagents: [
        { id: "s-1", node_id: "kerb", role: "攻击者", status: "running", status_reason: "rate_limited" },
        { role: "没有 id" },
      ],
    }),
    [{ id: "s-1", nodeId: "kerb", role: "攻击者", status: "running", statusReason: "rate_limited" }],
  );
  assert.deepEqual(readSubagents({}), []);
});

test("优先级 0–9 映射为 P<n> 与三档配色，越界或非整数为空", () => {
  assert.deepEqual(priorityView(9), { label: "P9", level: "high", tone: "danger", bars: 3 });
  assert.deepEqual(priorityView(7), { label: "P7", level: "high", tone: "danger", bars: 3 });
  assert.deepEqual(priorityView(6), { label: "P6", level: "medium", tone: "warning", bars: 2 });
  assert.deepEqual(priorityView(3), { label: "P3", level: "low", tone: "neutral", bars: 1 });
  for (const value of [null, -1, 10, 2.5, "5"]) assert.equal(priorityView(value), null);
});

test("节点状态：未知值原样显示并归入跳过分组", () => {
  assert.equal(nodeStatusView("running").group, "running");
  assert.equal(nodeStatusView("NOT-FOUND").group, "failed");
  assert.deepEqual(nodeStatusView("mystery"), { group: "skipped", label: "mystery", icon: "ring", raw: "mystery" });
});

test("节点状态：stopped 有中文标签「已停止」，落在取消分组（与已取消同组）", () => {
  assert.deepEqual(nodeStatusView("stopped"), { group: "cancelled", label: "已停止", icon: "slash", raw: "stopped" });
  assert.equal(nodeStatusView("stopped").group, nodeStatusView("cancelled").group);
});

test("节点状态：宿主 nodeStatuses 的 14 个值都有中文徽章文字，不落到未知兜底", () => {
  // 宿主 go/internal/mcpsidecar/attackpath/common.go 的 nodeStatuses 共 14 个合法值。
  const hostStatuses = ["pending", "idle", "waiting", "running", "blocked", "done", "vuln", "not-found", "skipped", "failed", "cancelled", "completed", "closed", "stopped"];
  for (const status of hostStatuses) {
    assert.notEqual(nodeStatusView(status).label, status, `${status} 应归到分组`);
  }
  assert.deepEqual(nodeStatusView("pending"), { group: "running", label: "待开始", icon: "ring", raw: "pending" });
  assert.deepEqual(nodeStatusView("vuln"), { group: "done", label: "有漏洞", icon: "check", raw: "vuln" });
});

test("子 Agent 状态表：已知值给出中文与色调，未知值中性显示原值", () => {
  assert.deepEqual(subagentStatusView("waiting"), { label: "等待运行", tone: "warning", form: "soft" });
  assert.deepEqual(subagentStatusView("mystery"), { label: "mystery", tone: "neutral", form: "soft" });
});

test("编号按类型前缀计数，同一节点保持原编号", () => {
  const numbering = createNumbering();
  assert.equal(numbering.labelFor("a", "goal"), "T-001");
  assert.equal(numbering.labelFor("b", "intent"), "I-001");
  assert.equal(numbering.labelFor("c", "goal"), "T-002");
  assert.equal(numbering.labelFor("a", "goal"), "T-001");
});

test("编号优先采用宿主 seq：未编号节点接在同类型最大号之后，与宿主编号不重复", () => {
  const graph = buildGraph({
    nodes: [
      node({ id: "u", title: "未编号", nodeType: "goal" }),
      node({ id: "g2", title: "二号", nodeType: "goal", seq: 2 }),
      node({ id: "g0", title: "零号", nodeType: "goal", seq: 0 }),
      node({ id: "i1", title: "意图一", nodeType: "intent", seq: 1 }),
      node({ id: "i12", title: "意图十二", nodeType: "intent", seq: 12 }),
      node({ id: "i0", title: "未编号意图", nodeType: "intent" }),
    ],
    numbering: createNumbering(),
  });
  assert.deepEqual(Object.fromEntries(graph.nodes.map((view) => [view.id, view.label])), {
    u: "T-003",
    g2: "T-002",
    g0: "T-004",
    i1: "I-001",
    i12: "I-012",
    i0: "I-013",
  });
  // 宿主编号不依赖列表顺序，也不受其它节点影响。
  const single = buildGraph({ nodes: [node({ id: "only", nodeType: "goal", seq: 2 })], numbering: createNumbering() });
  assert.equal(single.nodes[0].label, "T-002");
});

test("刷新时宿主新分配的编号若与已缓存的兜底编号相同，兜底节点让出并重新取号", () => {
  // 实时刷新沿用同一个 numbering 实例：第一次渲染时 g0 还没有宿主编号，取得 T-001。
  const numbering = createNumbering();
  const first = buildGraph({ nodes: [node({ id: "g0", nodeType: "goal" })], numbering });
  assert.equal(first.nodes[0].label, "T-001");
  const second = buildGraph({
    nodes: [node({ id: "g0", nodeType: "goal" }), node({ id: "g1", nodeType: "goal", seq: 1 })],
    numbering,
  });
  assert.deepEqual(Object.fromEntries(second.nodes.map((view) => [view.id, view.label])), { g0: "T-002", g1: "T-001" });
});

test("图模型：派生边来自 parentId，其它边只接受合法且两端已知的记录", () => {
  const graph = buildGraph({ nodes: NODES, subagents: SUBAGENTS, edges: EDGES, findings: FINDINGS, numbering: createNumbering() });
  const byId = new Map(graph.nodes.map((view) => [view.id, view]));

  assert.deepEqual(graph.counts.edges, { derive: 3, intent_chain: 1, produce: 1, prove: 1 });
  assert.equal(graph.edges.length, 6);
  assert.deepEqual(
    graph.edges.map((edge) => edge.key).sort(),
    [
      "derive:enum->evidence",
      "derive:kerb->enum",
      "derive:root->kerb",
      "intent_chain:evidence->kerb",
      "produce:evidence->root",
      "prove:evidence->root",
    ],
  );
  assert.deepEqual(
    graph.layout.routes.map((route) => route.key).sort(),
    graph.edges.map((edge) => edge.key).sort(),
  );
  assert.equal(graph.layout.cycles >= 1, true);
  assert.equal(byId.get("kerb").parentId, "root");
  assert.equal(byId.get("ghost"), undefined);
});

test("图模型：编号、类型与状态分组，计数与节点数一致", () => {
  const graph = buildGraph({ nodes: NODES, subagents: SUBAGENTS, edges: EDGES, findings: FINDINGS, numbering: createNumbering() });
  const byId = new Map(graph.nodes.map((view) => [view.id, view]));

  assert.deepEqual(
    graph.nodes.map((view) => [view.label, view.type]),
    [
      ["O-001", "root"],
      ["T-001", "goal"],
      ["I-001", "intent"],
      ["F-001", "fact"],
    ],
  );
  assert.equal(byId.get("kerb").status.group, "running");
  assert.equal(byId.get("kerb").status.label, "运行中");
  assert.equal(byId.get("enum").status.label, "等待中");
  assert.deepEqual(byId.get("enum").priority, { label: "P5", level: "medium", tone: "warning", bars: 2 });
  assert.equal(byId.get("root").priority.tone, "danger");
  assert.deepEqual(graph.counts.groups, { running: 1, done: 1, failed: 1, blocked: 1, skipped: 0, cancelled: 0 });
  assert.equal(Object.values(graph.counts.types).reduce((sum, count) => sum + count, 0), graph.nodes.length);
});

test("读取接口：边、发现与操作按宿主形状读取，发现按节点键归属，缺失时为空", () => {
  assert.deepEqual(readEdges(undefined), []);
  assert.deepEqual(readOperations(undefined), []);
  assert.deepEqual(readOperations({ operations: [{ operationId: "op-1" }] }), [{ operationId: "op-1" }]);
  assert.deepEqual(readFindings({}), []);
  assert.deepEqual(readFindings({ findingsByNode: { a: [{ id: "f-1", title: "x", severity: "high" }] } }), [
    { id: "f-1", title: "x", severity: "high", nodeId: "a" },
  ]);
  const base = { parentId: null, seq: 0, priority: null, target: null, brief: null, conclusion: null, subagentId: null };
  const graph = buildGraph({
    nodes: [
      { ...base, id: "a", title: "A", nodeType: "fact", status: "done" },
      { ...base, id: "b", title: "B", nodeType: "intent", status: "running" },
    ],
    edges: readEdges({ edges: [{ fromId: "a", toId: "b", type: "prove", label: null, createdAt: 1 }] }),
    findings: readFindings({ findingsByNode: { b: [{ id: "f-9", title: "高危", severity: "high" }] } }),
    numbering: createNumbering(),
  });
  assert.equal(graph.counts.edges.prove, 1);
  assert.equal(graph.nodes.find((node) => node.id === "b").findings.length, 1);
  assert.equal(graph.nodes.find((node) => node.id === "a").findings.length, 0);

  // MCP 侧车返回：{content: [{type: "text", text: JSON.stringify({revision, items})}]}
  const mcpEdges = readEdges(mcpJson({ revision: 3, items: [{ fromId: "a", toId: "b", type: "prove", label: null, createdAt: 2 }] }));
  const mcpFindings = readFindings(mcpJson({ revision: 3, items: [{ id: "f-10", nodeId: "b", title: "SQL 注入", severity: "critical" }] }));
  assert.equal(mcpEdges.length, 1);
  assert.equal(mcpEdges[0].fromId, "a");
  assert.deepEqual(mcpFindings, [{ id: "f-10", nodeId: "b", title: "SQL 注入", severity: "critical" }]);
  const mcpGraph = buildGraph({
    nodes: [
      { ...base, id: "a", title: "A", nodeType: "fact", status: "done" },
      { ...base, id: "b", title: "B", nodeType: "intent", status: "running" },
    ],
    edges: mcpEdges,
    findings: mcpFindings,
    numbering: createNumbering(),
  });
  assert.equal(mcpGraph.counts.edges.prove, 1);
  assert.equal(mcpGraph.nodes.find((node) => node.id === "b").findings.length, 1);
});

test("严重度：卡片显示关联发现中最高的一级，未知等级按原值中性显示", () => {
  const graph = buildGraph({ nodes: NODES, subagents: SUBAGENTS, edges: EDGES, findings: FINDINGS, numbering: createNumbering() });
  const byId = new Map(graph.nodes.map((view) => [view.id, view]));

  assert.deepEqual(byId.get("kerb").severity, { label: "严重", tone: "danger", form: "solid" });
  assert.equal(byId.get("kerb").findings.length, 2);
  assert.deepEqual(byId.get("evidence").severity, { label: "urgent", tone: "neutral", form: "soft" });
  assert.equal(byId.get("root").severity, null);
});

test("缺少 node_type 时按父链深度兜底，成环的父链落到意图", () => {
  const graph = buildGraph({
    nodes: [
      node({ id: "a" }),
      node({ id: "b", parentId: "a" }),
      node({ id: "c", parentId: "b" }),
      node({ id: "x", parentId: "y" }),
      node({ id: "y", parentId: "x" }),
    ],
    numbering: createNumbering(),
  });
  const types = Object.fromEntries(graph.nodes.map((view) => [view.id, view.type]));
  assert.deepEqual(types, { a: "root", b: "goal", c: "intent", x: "intent", y: "intent" });
  assert.equal(graph.layout.cycles >= 1, true);
});

test("分层布局：从左到右排列，成环时仍给出全部节点的位置", () => {
  const graph = buildGraph({ nodes: NODES, subagents: SUBAGENTS, edges: EDGES, findings: FINDINGS, numbering: createNumbering() });
  const { positions } = graph.layout;
  assert.equal(positions.size, NODES.length);
  assert.ok(positions.get("root").x < positions.get("kerb").x);
  assert.ok(positions.get("kerb").x < positions.get("enum").x);
  assert.ok(positions.get("enum").x < positions.get("evidence").x);
});

test("分层布局：空输入给出空结果，简单链不成环", () => {
  assert.deepEqual(layoutGraph([], []), { positions: new Map(), routes: [], width: 0, height: 0 });
  const layout = layoutGraph(["a", "b", "c"], [
    { key: "derive:a->b", type: "derive", from: "a", to: "b", label: null },
    { key: "derive:b->c", type: "derive", from: "b", to: "c", label: null },
  ]);
  assert.ok(layout.positions.get("a").x < layout.positions.get("b").x);
  assert.ok(layout.positions.get("b").x < layout.positions.get("c").x);
  assert.equal(layout.routes.length, 2);
  assert.equal(layout.cycles, 0);
});

test("分层布局：回边从源卡片左侧出、从目标卡片右侧入，连线不穿过卡片", () => {
  const layout = layoutGraph(["a", "b"], [
    { key: "derive:a->b", type: "derive", from: "a", to: "b", label: null },
    { key: "derive:b->a", type: "derive", from: "b", to: "a", label: null },
  ]);
  assert.ok(layout.cycles >= 1);
  for (const route of layout.routes) {
    const from = layout.positions.get(route.from);
    const to = layout.positions.get(route.to);
    const numbers = route.d.match(/-?\d+(?:\.\d+)?/g).map(Number);
    const start = numbers[0];
    const end = numbers.at(-2);
    if (from.x < to.x) {
      assert.ok(start > from.x, `${route.key} 应从源卡片右侧出`);
      assert.equal(end, to.x, `${route.key} 应从目标卡片左侧入`);
    } else {
      assert.equal(start, from.x, `${route.key} 回边应从源卡片左侧出`);
      assert.ok(end > to.x && end < from.x, `${route.key} 回边应从目标卡片右侧入`);
    }
  }
});

test("空输入得到零计数的空图", () => {
  const graph = buildGraph({ nodes: [], numbering: createNumbering() });
  assert.deepEqual(graph.nodes, []);
  assert.deepEqual(graph.edges, []);
  assert.equal(graph.layout.width, 0);
  assert.equal(graph.counts.edges.derive, 0);
});

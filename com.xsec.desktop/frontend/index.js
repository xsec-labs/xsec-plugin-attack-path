const TREE_METHOD = "xsec.attack-path.tree.list";
const SUBAGENTS_METHOD = "host.subagents.list";
const OPERATIONS_METHOD = "host.batch.status";
const EDGES_METHOD = "xsec.attack-path.edges.list";
const FINDINGS_METHOD = "xsec.attack-path.findings.by-node";
const RESUME_OPERATION_METHOD = "host.batch.advance";
const OPEN_TOOL_METHOD = "host.workspace.tool.open";
const SUBAGENT_PLUGIN_ID = "com.xsec.workspace.sub-agent";
const SUBAGENT_DETAIL_TOOL_ID = "subagent-detail";
const MAX_REFRESH_RETRIES = 3;
const REFRESH_RETRY_BASE_MS = 750;
const RESOURCE_UPDATE_STREAM = "xsec.attack-path.resource.updated";
const SVG_NS = "http://www.w3.org/2000/svg";

// 卡片与布局：单位是画布坐标（缩放为 100% 时等于 CSS 像素）。
const CARD_W = 252;
const CARD_H = 132;
const LAYER_GAP = 104;
const ROW_GAP = 26;
const LANE_CARD_GAP = 16;
const LANE_GAP = 10;
const LANE_H = 14;
const MARGIN = 80;
const PORT_STEP = 14;
const PORT_SPAN = CARD_H - 36;
const SWEEPS = 12;
const RELAX_ROUNDS = 24;

// 视图：缩放范围、补间时长、惯性与拖拽阈值。
const MIN_SCALE = 0.2;
const MAX_SCALE = 2.5;
const FAR_SCALE = 0.45;
const BUTTON_ZOOM = 1.25;
const WHEEL_LINE_PX = 50;
const WHEEL_STEP = 1.18;
const WHEEL_EXP = 0.01;
const LINE_PX = 16;
const DRAG_SLOP = 4;
const KEY_PAN_PX = 80;
const FIT_MARGIN = 40;
const CENTER_MIN_SCALE = 0.7;
const REVEAL_MARGIN = 24;
const DRAWER_WIDTH = 392;
const LEGEND_AUTO_COLLAPSE_WIDTH = 760;
const LEGEND_DRAWER_MIN_CANVAS = 440;
const LEGEND_FULL_WIDTH = 212;
const LEGEND_COMPACT_WIDTH = 184;
const MINIMAP_HIDE_WIDTH = 480;
const MINIMAP_MIN_HEIGHT = 260;
const MINIMAP_FULL_WIDTH = 216;
const MINIMAP_COMPACT_WIDTH = 160;
const OVERLAY_GAP = 12;
const INERTIA_WINDOW_MS = 100;
const INERTIA_TAU_MS = 320;
const INERTIA_START = 0.08;
const INERTIA_STOP = 0.012;
const TWEEN_ZOOM_MS = 160;
const TWEEN_FRAME_MS = 260;
const TWEEN_REVEAL_MS = 220;
const TWEEN_KEY_MS = 120;

// 节点类型：node_type（root/goal/…）→ 显示名、编号前缀、图标。
const NODE_TYPES = {
  root: { prefix: "O", label: "起点", icon: "flag" },
  goal: { prefix: "T", label: "目标", icon: "target" },
  intent: { prefix: "I", label: "意图", icon: "arrow" },
  fact: { prefix: "F", label: "事实", icon: "record" },
  vuln: { prefix: "V", label: "漏洞", icon: "shield" },
  hint: { prefix: "H", label: "提示", icon: "bulb" },
  summary: { prefix: "S", label: "摘要", icon: "lines" },
};
const EDGE_TYPES = {
  derive: { label: "派生" },
  intent_chain: { label: "意图链" },
  produce: { label: "产出" },
  prove: { label: "证明" },
};
// 状态分组；form：soft 浅底、outline 描边、solid 实底。
const STATUS_GROUPS = {
  running: { label: "运行中", tone: "info", form: "soft" },
  done: { label: "完成", tone: "success", form: "soft" },
  failed: { label: "失败", tone: "danger", form: "soft" },
  blocked: { label: "阻塞", tone: "warning", form: "soft" },
  skipped: { label: "跳过", tone: "neutral", form: "outline" },
  cancelled: { label: "取消", tone: "neutral", form: "outline" },
};
// 节点状态原值 → [分组, 徽章文字, 图形]；比较时忽略大小写。取值与宿主 attackpath 的 nodeStatuses（common.go）一致；不在表内的值原样显示，归入跳过分组：
// pending 是创建后尚未开始的节点，与 idle 同为静止圆环；vuln 是带发现的已完成节点，归完成组。
const NODE_STATUSES = {
  running: ["running", "运行中", "spinner"],
  idle: ["running", "空闲", "ring"],
  pending: ["running", "待开始", "ring"],
  done: ["done", "已完成", "check"],
  completed: ["done", "已完成", "check"],
  closed: ["done", "已关闭", "check"],
  vuln: ["done", "有漏洞", "check"],
  failed: ["failed", "失败", "cross"],
  "not-found": ["failed", "未发现", "cross"],
  blocked: ["blocked", "阻塞", "block"],
  waiting: ["blocked", "等待中", "clock"],
  skipped: ["skipped", "已跳过", "skip"],
  cancelled: ["cancelled", "已取消", "slash"],
  stopped: ["cancelled", "已停止", "slash"],
};
const SEVERITIES = {
  critical: { label: "严重", tone: "danger", form: "solid" },
  high: { label: "高危", tone: "danger", form: "soft" },
  medium: { label: "中危", tone: "warning", form: "soft" },
  low: { label: "低危", tone: "info", form: "soft" },
  info: { label: "信息", tone: "neutral", form: "soft" },
};
const SEVERITY_ORDER = Object.keys(SEVERITIES);
// 子 Agent 状态的中文名与语气，与 Desktop 的状态表一致；表里没有的值原样显示。
const SUBAGENT_STATUSES = {
  running: ["运行中", "info"], active: ["进行中", "info"], starting: ["启动中", "info"],
  queued: ["等待运行", "warning"], waiting: ["等待运行", "warning"], pending: ["待处理", "warning"],
  waiting_user: ["等待用户", "warning"], waiting_permission: ["等待权限", "warning"], waiting_elicitation: ["等待输入", "warning"],
  recovery_required: ["需要恢复", "warning"], interrupted: ["已中断", "warning"], stopping: ["停止中", "warning"],
  completed: ["已完成", "success"], done: ["已完成", "success"],
  failed: ["失败", "danger"], error: ["出错", "danger"],
  idle: ["空闲", "neutral"], cancelled: ["已取消", "neutral"], canceled: ["已取消", "neutral"], stopped: ["已停止", "neutral"], terminated: ["已终止", "neutral"],
};
const ICONS = {
  flag: ["M5 21V4", "M5 4h11l-2 4 2 4H5"],
  target: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z", "M12 11a1 1 0 1 0 0 2 1 1 0 0 0 0-2z"],
  arrow: ["M4 12h14", "M13 6l6 6-6 6"],
  record: ["M8 4h8v3H8z", "M7 6H5v15h14V6h-2", "M9 13l2 2 4-4"],
  shield: ["M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6z", "M12 8v5", "M12 15.5v.5"],
  bulb: ["M9 18h6", "M10 21h4", "M12 3a6 6 0 0 0-3.6 10.8c.6.5 1 1.2 1 2V16h5.2v-.2c0-.8.4-1.5 1-2A6 6 0 0 0 12 3z"],
  lines: ["M4 6h16", "M4 12h16", "M4 18h10"],
  check: ["M5 12.5l4.5 4.5L19 7.5"],
  cross: ["M6 6l12 12", "M18 6L6 18"],
  clock: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M12 7v5l3 2"],
  block: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M8 12h8"],
  skip: ["M5 12h10", "M11 7l6 5-6 5", "M19 6v12"],
  slash: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M6 6l12 12"],
  ring: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z"],
  spinner: ["M21 12a9 9 0 1 1-6.2-8.6"],
  plus: ["M5 12h14", "M12 5v14"],
  minus: ["M5 12h14"],
  refresh: ["M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8", "M21 3v5h-5", "M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16", "M8 16H3v5"],
  help: ["M9.1 9a3 3 0 0 1 5.8 1c0 2-3 2.5-3 4.5", "M12 17.5v.5"],
  close: ["M6 6l12 12", "M18 6L6 18"],
  chevron: ["M6 9l6 6 6-6"],
  fit: ["M4 9V4h5", "M20 9V4h-5", "M4 15v5h5", "M20 15v5h-5"],
  warn: ["M12 9v4", "M12 17h.01", "M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"],
};

const hasOwn = (table, key) => typeof key === "string" && Object.hasOwn(table, key);
const clamp = (value, min, max) => Math.min(max, Math.max(min, value));
const textOrNull = (value) => (typeof value === "string" && value.trim() ? value : null);
const requiredText = (value, label) => {
  if (typeof value !== "string" || !value.trim()) throw new Error(`${label}无效`);
  return value;
};
const tally = (keys, values) => {
  const counts = Object.fromEntries(keys.map((key) => [key, 0]));
  for (const value of values) counts[value] += 1;
  return counts;
};


/**
 * Pure refresh-retry timer policy: a newer schedule always replaces any pending
 * timer so exponential backoff is honored after an interrupting refresh/load.
 * @param {{ disposed: boolean, mode: "schedule" | "immediate-load" }} input
 * @returns {{ clearPending: boolean, armTimer: boolean }}
 */
export function resolveRefreshRetryTimerPolicy({ disposed, mode }) {
  if (disposed) {
    return { clearPending: false, armTimer: false };
  }
  if (mode === "immediate-load") {
    // Immediate refresh supersedes any delayed retry.
    return { clearPending: true, armTimer: false };
  }
  // mode === "schedule": clear then arm with the newly calculated delay.
  return { clearPending: true, armTimer: true };
}

/** Start a replacement load only after cancelling its pending retry timer. */
export function startImmediateRefresh({ disposed, clearPending, startLoad }) {
  const policy = resolveRefreshRetryTimerPolicy({ disposed, mode: "immediate-load" });
  if (policy.clearPending) clearPending();
  if (!disposed) startLoad();
}

export function shouldRefreshForContext({ visible, assignmentChanged, becameVisible }) {
  return visible && (assignmentChanged || becameVisible);
}

/** Pure refresh-after-load policy (durable dirty intent vs in-flight queue). */
export function resolveRefreshAfterLoad({
  succeeded,
  refreshQueued,
  refreshDirty,
  refreshRetryAttempt,
  maxRetries = MAX_REFRESH_RETRIES,
  retryBaseMs = REFRESH_RETRY_BASE_MS,
}) {
  if (succeeded) {
    const hadQueued = Boolean(refreshQueued);
    return {
      refreshQueued: false,
      refreshDirty: hadQueued,
      refreshRetryAttempt: 0,
      action: hadQueued ? "reload" : "idle",
      delay: 0,
    };
  }
  const dirty = Boolean(refreshQueued || refreshDirty);
  if (!dirty) {
    return {
      refreshQueued: false,
      refreshDirty: false,
      refreshRetryAttempt,
      action: "idle",
      delay: 0,
    };
  }
  if (refreshRetryAttempt >= maxRetries) {
    return {
      refreshQueued: false,
      refreshDirty: false,
      refreshRetryAttempt: 0,
      action: "give-up",
      delay: 0,
    };
  }
  return {
    refreshQueued: false,
    refreshDirty: true,
    refreshRetryAttempt: refreshRetryAttempt + 1,
    action: "schedule-retry",
    delay: retryBaseMs * (2 ** refreshRetryAttempt),
  };
}


// ---- 数据适配：宿主 JSON → 视图模型。节点 id/标题缺失即报错；其余字段缺失时降级显示，不影响渲染。

function normalizeAttackPathNode(item) {
  const id = requiredText(item?.id, "节点 ID");
  const title = requiredText(item?.title, "节点标题");
  const rawType = item.nodeType ?? item.node_type;
  const nodeType = hasOwn(NODE_TYPES, rawType) ? rawType : null;
  return {
    id,
    title,
    nodeType,
    // seq 是宿主按 nodeType 计的编号（从 1 起）；0、负数、小数或缺失都表示未编号。没有 nodeType 时无法归属到某个计数，同样视为未编号。
    seq: nodeType !== null && Number.isInteger(item.seq) && item.seq > 0 ? item.seq : 0,
    priority: Number.isInteger(item.priority) && item.priority >= 0 && item.priority <= 9 ? item.priority : null,
    status: textOrNull(item.status) ?? "",
    target: textOrNull(item.target),
    brief: textOrNull(item.brief),
    conclusion: textOrNull(item.conclusion),
    parentId: textOrNull(item.parentId ?? item.parent_id),
    subagentId: textOrNull(item.subagentId ?? item.subagent_id),
  };
}

export function readAttackPathNodes(result) {
  const payload = mcpJson(result);
  if (!Array.isArray(payload.items)) throw new Error("攻击路径节点列表无效");
  return payload.items.map(normalizeAttackPathNode);
}

// 边与发现来自 xsec.attack-path.edges.list / findings.by-node（PR #1555 契约）；只取这里列出的字段，其余丢弃。
function normalizeEdge(raw) {
  const type = raw?.type;
  const from = textOrNull(raw?.from ?? raw?.fromId ?? raw?.from_id);
  const to = textOrNull(raw?.to ?? raw?.toId ?? raw?.to_id);
  if (!hasOwn(EDGE_TYPES, type) || !from || !to || from === to) return null;
  return { key: `${type}:${from}->${to}`, type, from, to, label: textOrNull(raw.label) };
}

function normalizeFinding(raw) {
  const id = textOrNull(raw?.id);
  if (!id) return null;
  return {
    id,
    title: textOrNull(raw.title) ?? id,
    severity: textOrNull(raw.severity) ?? "info",
    nodeId: textOrNull(raw.nodeId ?? raw.node_id),
  };
}

function normalizeSubagent(raw) {
  const id = textOrNull(raw?.id);
  if (!id) return null;
  return {
    id,
    nodeId: textOrNull(raw.node_id ?? raw.nodeId),
    role: textOrNull(raw.role) ?? "",
    status: textOrNull(raw.status) ?? "",
    statusReason: textOrNull(raw.status_reason ?? raw.statusReason),
  };
}

export function readSubagents(payload) {
  return Array.isArray(payload?.subagents) ? payload.subagents.map(normalizeSubagent).filter(Boolean) : [];
}

function unwrapMcpOrObject(payload) {
  if (!payload || typeof payload !== "object") return null;
  if (Array.isArray(payload.content) || payload.isError) return mcpJson(payload);
  return payload;
}

// 边：MCP 返回 {revision, items: [edge...]}，同时兼容旧宿主形状 {edges: [...]}。
export function readEdges(result) {
  const payload = unwrapMcpOrObject(result);
  if (Array.isArray(payload?.items)) return payload.items;
  return Array.isArray(payload?.edges) ? payload.edges : [];
}

// 发现：MCP 返回 {revision, items: [finding...]}，同时兼容旧宿主形状 {findingsByNode: {<节点 ID>: [finding...]}}。
export function readFindings(result) {
  const payload = unwrapMcpOrObject(result);
  if (Array.isArray(payload?.items)) {
    return payload.items.map((row) => ({ ...row, nodeId: textOrNull(row?.nodeId ?? row?.node_id) }));
  }
  const byNode = payload?.findingsByNode;
  if (!byNode || typeof byNode !== "object") return [];
  return Object.entries(byNode).flatMap(([nodeId, rows]) =>
    Array.isArray(rows) ? rows.map((row) => ({ ...row, nodeId })) : [],
  );
}

// 操作：{operations: [operation...]}；读取失败时由 readOptional 退回空集，图照常显示，只缺操作条。
export function readOperations(payload) {
  return Array.isArray(payload?.operations) ? payload.operations : [];
}

// ---- 视图状态：优先级、严重度、节点状态。

export function priorityView(priority) {
  if (!Number.isInteger(priority) || priority < 0 || priority > 9) return null;
  const level = priority >= 7 ? "high" : priority >= 4 ? "medium" : "low";
  return {
    label: `P${priority}`,
    level,
    tone: { high: "danger", medium: "warning", low: "neutral" }[level],
    bars: { high: 3, medium: 2, low: 1 }[level],
  };
}

function severityView(severity) {
  return hasOwn(SEVERITIES, severity) ? { ...SEVERITIES[severity] } : { label: severity, tone: "neutral", form: "soft" };
}

const severityRank = (severity) => (hasOwn(SEVERITIES, severity) ? SEVERITY_ORDER.indexOf(severity) : SEVERITY_ORDER.length);

export function nodeStatusView(status) {
  const key = status.toLowerCase();
  if (hasOwn(NODE_STATUSES, key)) {
    const [group, label, icon] = NODE_STATUSES[key];
    return { group, label, icon, raw: status };
  }
  return { group: "skipped", label: status || "未知状态", icon: "ring", raw: status };
}

export function subagentStatusView(status) {
  return hasOwn(SUBAGENT_STATUSES, status)
    ? { label: SUBAGENT_STATUSES[status][0], tone: SUBAGENT_STATUSES[status][1], form: "soft" }
    : { label: status || "未知状态", tone: "neutral", form: "soft" };
}

// ---- 编号：宿主 seq（>0）即编号；未编号的节点按类型前缀兜底计数，接在已登记的最大号之后，同一 assignment 内保持原编号。

export function createNumbering() {
  const labels = new Map(); // 兜底节点 id -> 兜底编号
  const owners = new Map(); // 兜底编号 -> 兜底节点 id
  const counters = new Map();
  const format = (prefix, number) => `${prefix}-${String(number).padStart(3, "0")}`;
  return {
    // 先登记宿主编号：登记只抬高计数，不会降低；若已有兜底节点占用同一编号（上一次刷新时取的号），它让出编号，下次取号时重新分配。
    reserve(type, seq) {
      const prefix = NODE_TYPES[type].prefix;
      counters.set(prefix, Math.max(counters.get(prefix) ?? 0, seq));
      const label = format(prefix, seq);
      if (owners.has(label)) {
        labels.delete(owners.get(label));
        owners.delete(label);
      }
    },
    labelFor(id, type, seq = 0) {
      const prefix = NODE_TYPES[type].prefix;
      if (seq > 0) return format(prefix, seq);
      if (!labels.has(id)) {
        const next = (counters.get(prefix) ?? 0) + 1;
        counters.set(prefix, next);
        const label = format(prefix, next);
        labels.set(id, label);
        owners.set(label, id);
      }
      return labels.get(id);
    },
  };
}

// ---- 节点类型：缺失 node_type 时按父链深度兜底（0 起点、1 目标、其余意图）；父链成环则为意图。

function parentDepth(node, byId) {
  const seen = new Set([node.id]);
  let depth = 0;
  let parentId = node.parentId;
  while (parentId && byId.has(parentId)) {
    if (seen.has(parentId)) return null;
    seen.add(parentId);
    depth += 1;
    parentId = byId.get(parentId).parentId;
  }
  return depth;
}

function resolveNodeType(node, byId) {
  if (node.nodeType) return node.nodeType;
  const depth = parentDepth(node, byId);
  if (depth === null) return "intent";
  return depth === 0 ? "root" : depth === 1 ? "goal" : "intent";
}

// 派生边由 parentId 推出；其它类型只接受读取接口返回的边；两端都须是已知节点。
export function buildGraph({ nodes, subagents = [], edges = [], findings = [], numbering }) {
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const subById = new Map(subagents.map((row) => [row.id, row]));
  const subByNode = new Map();
  for (const row of subagents) if (row.nodeId && !subByNode.has(row.nodeId)) subByNode.set(row.nodeId, row);
  for (const node of nodes) if (node.seq > 0) numbering.reserve(resolveNodeType(node, byId), node.seq);

  const findingsByNode = new Map();
  for (const raw of findings) {
    const finding = normalizeFinding(raw);
    if (!finding?.nodeId || !byId.has(finding.nodeId)) continue;
    if (!findingsByNode.has(finding.nodeId)) findingsByNode.set(finding.nodeId, []);
    findingsByNode.get(finding.nodeId).push(finding);
  }

  const views = nodes.map((node) => {
    const type = resolveNodeType(node, byId);
    const subagent = subById.get(node.subagentId) ?? subByNode.get(node.id) ?? null;
    const linked = (findingsByNode.get(node.id) ?? []).sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
    const parentId = node.parentId && node.parentId !== node.id && byId.has(node.parentId) ? node.parentId : null;
    return {
      id: node.id,
      label: numbering.labelFor(node.id, type, node.seq),
      type,
      title: node.title,
      brief: node.brief,
      target: node.target,
      conclusion: node.conclusion,
      parentId,
      priority: priorityView(node.priority),
      status: nodeStatusView(node.status),
      subagent,
      findings: linked,
      severity: linked[0] ? severityView(linked[0].severity) : null,
    };
  });

  const edgeByKey = new Map();
  const addEdge = (edge) => {
    if (edge && byId.has(edge.from) && byId.has(edge.to) && !edgeByKey.has(edge.key)) edgeByKey.set(edge.key, edge);
  };
  for (const view of views) {
    if (view.parentId) addEdge({ key: `derive:${view.parentId}->${view.id}`, type: "derive", from: view.parentId, to: view.id, label: null });
  }
  for (const raw of edges) addEdge(normalizeEdge(raw));
  const graphEdges = [...edgeByKey.values()];

  return {
    nodes: views,
    edges: graphEdges,
    layout: layoutGraph(views.map((view) => view.id), graphEdges),
    counts: {
      types: tally(Object.keys(NODE_TYPES), views.map((view) => view.type)),
      edges: tally(Object.keys(EDGE_TYPES), graphEdges.map((edge) => edge.type)),
      groups: tally(Object.keys(STATUS_GROUPS), views.map((view) => view.status.group)),
    },
  };
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function icon(name, size = 16) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.75");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  for (const d of ICONS[name]) {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    svg.append(path);
  }
  return svg;
}


// ---- 分层布局：左→右分层；回边先反转（只影响分层，绘制仍用原方向）；跨层边按层插入虚拟节点。

function breakCycles(ids, edges) {
  const out = new Map(ids.map((id) => [id, []]));
  for (const edge of edges) out.get(edge.from).push(edge);
  const state = new Map();
  const reversed = new Set();
  const visit = (id) => {
    state.set(id, "open");
    for (const edge of out.get(id)) {
      const next = state.get(edge.to);
      if (next === "open") reversed.add(edge.key);
      else if (!next) visit(edge.to);
    }
    state.set(id, "done");
  };
  for (const id of ids) if (!state.get(id)) visit(id);
  return reversed;
}

function longestPathRanks(ids, flow) {
  const indegree = new Map(ids.map((id) => [id, 0]));
  const next = new Map(ids.map((id) => [id, []]));
  for (const edge of flow) {
    indegree.set(edge.to, indegree.get(edge.to) + 1);
    next.get(edge.from).push(edge.to);
  }
  const rank = new Map(ids.map((id) => [id, 0]));
  const pending = new Map(indegree);
  const queue = ids.filter((id) => indegree.get(id) === 0);
  for (let i = 0; i < queue.length; i += 1) {
    const id = queue[i];
    for (const to of next.get(id)) {
      rank.set(to, Math.max(rank.get(to), rank.get(id) + 1));
      pending.set(to, pending.get(to) - 1);
      if (pending.get(to) === 0) queue.push(to);
    }
  }
  // 只有出边、没有入边的起点（如提示）放在其最早后继的前一层。
  for (const id of ids) {
    if (indegree.get(id) === 0 && next.get(id).length > 0) {
      rank.set(id, Math.min(...next.get(id).map((to) => rank.get(to))) - 1);
    }
  }
  return rank;
}

// 保序回归（PAVA）：返回与输入等长的非递减序列，使其与输入的平方误差最小。
function isotonicFit(values) {
  const blocks = [];
  for (const value of values) {
    blocks.push({ sum: value, count: 1 });
    while (blocks.length > 1) {
      const last = blocks[blocks.length - 1];
      const prev = blocks[blocks.length - 2];
      if (prev.sum / prev.count <= last.sum / last.count) break;
      prev.sum += last.sum;
      prev.count += last.count;
      blocks.pop();
    }
  }
  return blocks.flatMap((block) => Array(block.count).fill(block.sum / block.count));
}

/**
 * 计算布局：节点左上角坐标，以及每条边的折线路径（画布坐标）。
 * @param {string[]} ids
 * @param {{ key: string, type: string, from: string, to: string, label: string | null }[]} edges
 */
export function layoutGraph(ids, edges) {
  if (ids.length === 0) return { positions: new Map(), routes: [], width: 0, height: 0 };
  const known = new Set(ids);
  const valid = edges.filter((edge) => known.has(edge.from) && known.has(edge.to));
  const reversed = breakCycles(ids, valid);
  const flow = valid.map((edge) => (reversed.has(edge.key) ? { ...edge, from: edge.to, to: edge.from } : edge));
  const rank = longestPathRanks(ids, flow);

  const layers = Array.from({ length: Math.max(...rank.values()) + 1 }, () => []);
  for (const id of ids) layers[rank.get(id)].push(id);
  const layerOf = new Map(ids.map((id) => [id, rank.get(id)]));
  const isDummy = (id) => layerOf.has(id) && !known.has(id);

  const adjacent = new Map(ids.map((id) => [id, { up: [], down: [] }]));
  const slot = (id) => {
    if (!adjacent.has(id)) adjacent.set(id, { up: [], down: [] });
    return adjacent.get(id);
  };
  const dummyChain = new Map();
  for (const edge of flow) {
    const chain = [];
    let previous = edge.from;
    for (let layer = rank.get(edge.from) + 1; layer < rank.get(edge.to); layer += 1) {
      const id = `~${edge.key}#${layer}`;
      layers[layer].push(id);
      layerOf.set(id, layer);
      slot(previous).down.push(id);
      slot(id).up.push(previous);
      chain.push(id);
      previous = id;
    }
    slot(previous).down.push(edge.to);
    slot(edge.to).up.push(previous);
    dummyChain.set(edge.key, chain);
  }

  const position = new Map();
  const indexLayer = (layer) => layer.forEach((id, i) => position.set(id, i));
  layers.forEach(indexLayer);
  const sortLayer = (layer, side) => {
    const keys = new Map(layer.map((id, i) => {
      const neighbours = slot(id)[side];
      const key = neighbours.length
        ? neighbours.reduce((sum, n) => sum + position.get(n), 0) / neighbours.length
        : i;
      return [id, key];
    }));
    layer.sort((a, b) => keys.get(a) - keys.get(b));
    indexLayer(layer);
  };
  for (let sweep = 0; sweep < SWEEPS; sweep += 1) {
    if (sweep % 2 === 0) for (let r = 1; r < layers.length; r += 1) sortLayer(layers[r], "up");
    else for (let r = layers.length - 2; r >= 0; r -= 1) sortLayer(layers[r], "down");
  }

  const heightOf = (id) => (isDummy(id) ? LANE_H : CARD_H);
  const gapBetween = (a, b) => {
    if (isDummy(a) && isDummy(b)) return LANE_GAP;
    return isDummy(a) || isDummy(b) ? LANE_CARD_GAP : ROW_GAP;
  };
  const top = new Map();
  const offset = new Map();
  for (const layer of layers) {
    let y = 0;
    layer.forEach((id, i) => {
      offset.set(id, y);
      top.set(id, y);
      if (i < layer.length - 1) y += heightOf(id) + gapBetween(id, layer[i + 1]);
    });
  }
  const centreOf = (id) => top.get(id) + heightOf(id) / 2;
  const relaxLayer = (layer) => {
    const targets = layer.map((id) => {
      const neighbours = [...slot(id).up, ...slot(id).down];
      const want = neighbours.length
        ? neighbours.reduce((sum, n) => sum + centreOf(n), 0) / neighbours.length - heightOf(id) / 2
        : top.get(id);
      return want - offset.get(id);
    });
    const fitted = isotonicFit(targets);
    layer.forEach((id, i) => top.set(id, fitted[i] + offset.get(id)));
  };
  for (let round = 0; round < RELAX_ROUNDS; round += 1) {
    if (round % 2 === 0) layers.forEach(relaxLayer);
    else [...layers].reverse().forEach(relaxLayer);
  }
  const shift = MARGIN - Math.min(...top.values());
  for (const id of top.keys()) top.set(id, top.get(id) + shift);

  const columnX = (id) => MARGIN + layerOf.get(id) * (CARD_W + LAYER_GAP);
  const ports = new Map();
  const portList = (key) => {
    if (!ports.has(key)) ports.set(key, []);
    return ports.get(key);
  };
  for (const edge of valid) {
    const chain = dummyChain.get(edge.key);
    const back = reversed.has(edge.key);
    const drawn = back ? [...chain].reverse() : chain;
    // 回边从源卡片左侧出、从目标卡片右侧入：箭头从卡外指向目标，不穿过卡片。
    portList(`${edge.from}|${back ? "left" : "right"}`).push({ key: `${edge.key}|out`, sort: centreOf(drawn[0] ?? edge.to) });
    portList(`${edge.to}|${back ? "right" : "left"}`).push({ key: `${edge.key}|in`, sort: centreOf(drawn.at(-1) ?? edge.from) });
  }
  const portY = new Map();
  for (const [key, list] of ports) {
    const id = key.slice(0, key.lastIndexOf("|"));
    list.sort((a, b) => a.sort - b.sort);
    const step = list.length > 1 ? Math.min(PORT_STEP, PORT_SPAN / (list.length - 1)) : 0;
    list.forEach((entry, i) => {
      portY.set(entry.key, top.get(id) + CARD_H / 2 + step * (i - (list.length - 1) / 2));
    });
  }

  const routes = valid.map((edge) => {
    const chain = dummyChain.get(edge.key);
    const back = reversed.has(edge.key);
    const drawn = back ? [...chain].reverse() : chain;
    const points = [
      { x: back ? columnX(edge.from) : columnX(edge.from) + CARD_W, y: portY.get(`${edge.key}|out`) },
      ...drawn.map((id) => ({ x: columnX(id) + CARD_W / 2, y: top.get(id) + LANE_H / 2 })),
      { x: back ? columnX(edge.to) + CARD_W : columnX(edge.to), y: portY.get(`${edge.key}|in`) },
    ];
    let d = `M${points[0].x} ${points[0].y}`;
    for (let i = 1; i < points.length; i += 1) {
      const prev = points[i - 1];
      const point = points[i];
      const dx = (point.x - prev.x) / 2;
      d += ` C${prev.x + dx} ${prev.y} ${point.x - dx} ${point.y} ${point.x} ${point.y}`;
    }
    const last = points[points.length - 2];
    const end = points[points.length - 1];
    return {
      key: edge.key,
      type: edge.type,
      from: edge.from,
      to: edge.to,
      label: edge.label,
      d,
      labelPos: { x: (last.x + end.x) / 2, y: (last.y + end.y) / 2 },
    };
  });

  const positions = new Map(ids.map((id) => [id, { x: columnX(id), y: top.get(id) }]));
  const width = Math.max(...ids.map((id) => columnX(id) + CARD_W)) + MARGIN;
  const height = Math.max(...[...top].map(([id, y]) => y + heightOf(id))) + MARGIN;
  return { positions, routes, width, height, cycles: reversed.size };
}

function contextAssignmentId(context) {
  return context?.workspace?.binding?.assignmentId ?? null;
}

function contextVisible(context) {
  return context?.visible !== false;
}

function mcpJson(result) {
  if (result?.isError) throw new Error(mcpErrorMessage(result));
  const content = result?.content;
  if (!Array.isArray(content) || content.length !== 1) throw new Error("攻击路径 MCP 返回格式无效");
  const text = content[0]?.text;
  if (typeof text !== "string") throw new Error("攻击路径 MCP 未返回 JSON 内容");
  const payload = JSON.parse(text);
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("攻击路径 MCP JSON 内容无效");
  }
  return payload;
}

function mcpErrorMessage(result) {
  const text = result?.content?.[0]?.text;
  if (typeof text !== "string") return "攻击路径 MCP 调用失败";
  try {
    const payload = JSON.parse(text);
    if (typeof payload?.error === "string" && payload.error.trim()) return payload.error;
  } catch {}
  return text;
}

function resourceRevision(payload) {
  try {
    const value = JSON.parse(new TextDecoder().decode(payload));
    return typeof value?.revision === "string" && /^(0|[1-9][0-9]*)$/.test(value.revision)
      ? value.revision
      : null;
  } catch {
    return null;
  }
}


// ---- 样式：颜色只来自宿主推送的 --xsec-* token；宿主没有推送时用 Desktop 默认值。tint 用 color-mix，并有纯色回退。

function installStyles() {
  if (document.getElementById("xsec-attack-path-styles")) return;
  const style = document.createElement("style");
  style.id = "xsec-attack-path-styles";
  style.textContent = `
    .ap-root{color-scheme:light dark;
      --ap-d-canvas:#f7f7f8;--ap-d-surface:#ffffff;--ap-d-text:#18181b;--ap-d-muted:#62626b;--ap-d-accent:#0169cc;
      --ap-d-border:#d9d9de;--ap-d-hover:#ececf0;--ap-d-danger:#b42318;--ap-d-success:#187344;--ap-d-warning:#8a5700;
      --ap-d-violet:#6a4fd0;--ap-d-teal:#0b7d70;--ap-d-pink:#b0306f}
    @media (prefers-color-scheme:dark){.ap-root{
      --ap-d-canvas:#111113;--ap-d-surface:#19191c;--ap-d-text:#f4f4f5;--ap-d-muted:#a1a1aa;--ap-d-accent:#5aa9ff;
      --ap-d-border:#34343a;--ap-d-hover:#26262b;--ap-d-danger:#ff938a;--ap-d-success:#7ad6a0;--ap-d-warning:#e9bd70;
      --ap-d-violet:#a995f5;--ap-d-teal:#4fc7b4;--ap-d-pink:#e58fb6}}
    .ap-root{
      --ap-canvas:var(--xsec-window-background,var(--ap-d-canvas));--ap-surface:var(--xsec-content-surface,var(--ap-d-surface));
      --ap-text:var(--xsec-text-primary,var(--ap-d-text));--ap-muted:var(--xsec-text-secondary,var(--ap-d-muted));
      --ap-accent:var(--xsec-accent,var(--ap-d-accent));--ap-on-accent:var(--xsec-on-accent,var(--ap-surface));
      --ap-border:var(--xsec-border-default,var(--ap-d-border));--ap-border-subtle:var(--xsec-border-subtle,var(--ap-d-border));
      --ap-hover:var(--xsec-bg-hover,var(--ap-d-hover));--ap-focus:var(--xsec-focus,var(--ap-accent));
      --ap-danger:var(--xsec-status-error,var(--ap-d-danger));--ap-success:var(--xsec-status-success,var(--ap-d-success));
      --ap-warning:var(--xsec-status-warning,var(--ap-d-warning));
      --ap-violet:var(--xsec-category-violet,var(--ap-d-violet));--ap-teal:var(--xsec-category-teal,var(--ap-d-teal));
      --ap-pink:var(--xsec-category-pink,var(--ap-d-pink));
      --ap-shadow:rgba(0,0,0,.14);--ap-radius-card:var(--xsec-radius-panel,12px);--ap-radius-control:var(--xsec-radius-control,8px);
      --ap-drawer-w:${DRAWER_WIDTH}px;--ap-gap:8px;--ap-motion:200ms}
    @supports (color: color-mix(in srgb, red 50%, blue)){.ap-root{--ap-shadow:color-mix(in srgb, var(--ap-text) 14%, transparent)}}
    .ap-root [hidden]{display:none !important}
    .ap-root [data-tone=info]{--tone:var(--ap-accent)} .ap-root [data-tone=accent]{--tone:var(--ap-accent)}
    .ap-root [data-tone=success]{--tone:var(--ap-success)} .ap-root [data-tone=warning]{--tone:var(--ap-warning)}
    .ap-root [data-tone=danger]{--tone:var(--ap-danger)} .ap-root [data-tone=neutral]{--tone:var(--ap-muted)}
    .ap-root [data-tone=violet]{--tone:var(--ap-violet)} .ap-root [data-tone=teal]{--tone:var(--ap-teal)} .ap-root [data-tone=pink]{--tone:var(--ap-pink)}

    .ap-root{position:relative;display:flex;flex-direction:column;box-sizing:border-box;height:100%;min-height:0;overflow:hidden;
      background:var(--ap-canvas);color:var(--ap-text);font-family:system-ui,-apple-system,"Segoe UI","PingFang SC","Noto Sans CJK SC","Microsoft YaHei",sans-serif;
      font-size:calc(var(--xsec-font-size-base,13px) * var(--xsec-font-scale,1));line-height:1.5}
    .ap-root *{box-sizing:border-box}
    .ap-bar{display:flex;align-items:center;gap:var(--ap-gap);height:44px;padding:0 12px;border-bottom:1px solid var(--ap-border-subtle);flex:none}
    .ap-bar h1{margin:0;flex:none;font-size:14px;font-weight:620;line-height:1.2;white-space:nowrap}
    .ap-scope{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;color:var(--ap-muted)}
    .ap-group{margin-left:auto;display:inline-flex;align-items:center;border:1px solid var(--ap-border);border-radius:var(--ap-radius-control);overflow:hidden;background:var(--ap-surface)}
    .ap-group .ap-btn{border:0;border-radius:0}
    .ap-btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;flex:none;min-width:32px;height:32px;padding:0 10px;
      border:1px solid var(--ap-border);border-radius:var(--ap-radius-control);background:var(--ap-surface);color:var(--ap-text);font:inherit;font-size:12px;cursor:pointer}
    .ap-btn:hover{background:var(--ap-hover)}    .ap-btn[aria-expanded=true],.ap-btn[aria-pressed=true]{background:var(--ap-hover)}
    .ap-btn svg{width:16px;height:16px}
    .ap-zoom-label{min-width:60px;font-variant-numeric:tabular-nums}
    .ap-root :focus-visible{outline:2px solid var(--ap-focus);outline-offset:2px}
    .ap-status{display:flex;align-items:center;gap:6px;padding:4px 12px;font-size:12px;color:var(--ap-muted);flex:none}
    .ap-status:empty{display:none}
    .ap-status[data-tone=danger]{color:var(--ap-danger)}
    .ap-ops{display:flex;align-items:center;gap:var(--ap-gap);padding:6px 12px;border-bottom:1px solid var(--ap-border-subtle);background:var(--ap-surface);color:var(--ap-danger);font-size:12px;flex:none}
    .ap-ops span{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
    .ap-ops-btn{flex:none;height:24px;padding:0 10px;border:1px solid currentColor;border-radius:6px;background:none;color:inherit;font:inherit;cursor:pointer}
    .ap-ops-btn:hover{background:var(--ap-hover)}
    .ap-stage{position:relative;flex:1;min-height:0;overflow:hidden}
    .ap-viewport{position:absolute;inset:0;overflow:hidden;touch-action:none;cursor:grab;user-select:none;-webkit-user-select:none}
    .ap-viewport.dragging{cursor:grabbing}
    .ap-canvas{position:absolute;left:0;top:0;transform-origin:0 0;will-change:transform}
    .ap-edges{position:absolute;left:0;top:0;overflow:visible;pointer-events:none}
    .ap-edge{fill:none;stroke-width:1.5;transition:opacity var(--ap-motion)}
    .ap-edge[data-type=derive]{stroke:var(--ap-muted);opacity:.75}
    .ap-edge[data-type=intent_chain]{stroke:var(--ap-violet);stroke-width:2;stroke-dasharray:9 6}
    .ap-edge[data-type=produce]{stroke:var(--ap-teal)}
    .ap-edge[data-type=prove]{stroke:var(--ap-danger);stroke-width:2;stroke-dasharray:1 6;stroke-linecap:round}
    .ap-edge.hl{stroke-width:2.5;opacity:1}
    .ap-edge.dim,.ap-card.dim,.ap-edge-label.dim{opacity:.14}
    .ap-edge-label{font-size:11px;font-weight:560;paint-order:stroke;stroke:var(--ap-canvas);stroke-width:4px;stroke-linejoin:round}
    .ap-edge-label[data-type=derive]{fill:var(--ap-muted)} .ap-edge-label[data-type=intent_chain]{fill:var(--ap-violet)}
    .ap-edge-label[data-type=produce]{fill:var(--ap-teal)} .ap-edge-label[data-type=prove]{fill:var(--ap-danger)}
    .ap-mk[data-type=derive]{fill:var(--ap-muted)} .ap-mk[data-type=produce]{fill:var(--ap-teal)} .ap-mk[data-type=prove]{fill:var(--ap-danger)}
    .ap-mk[data-type=intent_chain]{fill:none;stroke:var(--ap-violet);stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}
    .ap-mk-ring{fill:var(--ap-surface);stroke:var(--ap-teal);stroke-width:1.5}
    .ap-viewport.far .ap-edge-label,.ap-viewport.far .ap-brief{display:none}

    .ap-card{position:absolute;left:0;top:0;width:${CARD_W}px;height:${CARD_H}px;display:flex;flex-direction:column;gap:4px;
      padding:10px 12px 10px 16px;overflow:hidden;cursor:pointer;text-align:left;font:inherit;color:inherit;
      background:var(--ap-surface);border:1px solid var(--ap-border);border-radius:var(--ap-radius-card);box-shadow:0 1px 2px var(--ap-shadow)}
    .ap-card:hover{border-color:var(--ap-muted)}
    .ap-card[aria-pressed=true]{border-color:var(--ap-accent);box-shadow:0 0 0 2px var(--ap-accent)}
    .ap-card[data-status=skipped],.ap-card[data-status=cancelled]{border-style:dashed;box-shadow:none}
    .ap-card[data-status=cancelled] .ap-title{text-decoration:line-through}
    .ap-card-bar{position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--tone,var(--ap-muted))}
    .ap-card-head{display:flex;align-items:center;gap:6px;height:22px}
    .ap-tile{display:inline-flex;align-items:center;justify-content:center;width:22px;height:22px;border-radius:6px;flex:none;color:var(--tone,var(--ap-muted));background:var(--ap-hover)}
    .ap-tile svg{width:14px;height:14px}
    .ap-num{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;color:var(--ap-muted)}
    .ap-type{font-size:11px;color:var(--tone,var(--ap-muted))}
    .ap-prio{margin-left:auto;display:inline-flex;align-items:center;gap:4px;font-size:11px;font-weight:560;color:var(--tone,var(--ap-muted))}
    .ap-bars{display:inline-flex;align-items:flex-end;gap:1px;height:10px}
    .ap-bars i{display:block;width:2px;background:currentColor;border-radius:1px}
    .ap-bars i:nth-child(1){height:4px}.ap-bars i:nth-child(2){height:7px}.ap-bars i:nth-child(3){height:10px}
    .ap-bars i[data-off]{opacity:.25}
    .ap-title{margin:0;font-size:13.5px;line-height:18px;font-weight:620;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    .ap-brief{margin:0;font-size:12px;line-height:17px;color:var(--ap-muted);display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
    .ap-foot{display:flex;align-items:center;gap:6px;height:20px;margin-top:auto}
    .ap-badge{display:inline-flex;align-items:center;gap:4px;max-width:100%;min-width:0;height:20px;padding:0 8px;border-radius:10px;border:1px solid transparent;overflow:hidden;
      font-size:11px;font-weight:560;white-space:nowrap;color:var(--tone,var(--ap-muted));background:var(--ap-surface)}
    .ap-badge svg{width:12px;height:12px;stroke-width:2.4;flex:none}
    .ap-badge-text{min-width:0;overflow:hidden;text-overflow:ellipsis}
    .ap-badge[data-form=soft]{background:var(--ap-hover)}
    .ap-badge[data-form=outline]{border-color:var(--tone,var(--ap-muted));background:transparent}
    .ap-badge[data-form=solid]{background:var(--tone,var(--ap-muted));color:var(--ap-surface)}
    .ap-sev{flex:none;margin-left:auto}
    .ap-spin{animation:ap-spin 1.2s linear infinite;transform-origin:center}
    @keyframes ap-spin{to{transform:rotate(360deg)}}
    @supports (color: color-mix(in srgb, red 50%, blue)){
      .ap-ops{background:color-mix(in srgb, var(--ap-danger) 10%, var(--ap-surface))}
      .ap-tile{background:color-mix(in srgb, var(--tone, var(--ap-muted)) 14%, var(--ap-surface))}
      .ap-badge[data-form=soft]{background:color-mix(in srgb, var(--tone, var(--ap-muted)) 13%, var(--ap-surface))}
      .ap-badge[data-form=outline]{border-color:color-mix(in srgb, var(--tone, var(--ap-muted)) 50%, transparent)}
      .ap-card[data-status=skipped],.ap-card[data-status=cancelled]{background:color-mix(in srgb, var(--ap-surface) 96%, var(--ap-canvas))}
      .ap-card[aria-pressed=true]{box-shadow:0 0 0 2px var(--ap-accent)}
      .ap-minimap .mm-view{fill:color-mix(in srgb, var(--ap-accent) 12%, transparent)}
    }

    .ap-legend{position:absolute;top:12px;left:12px;z-index:2;display:flex;flex-direction:column;max-height:calc(100% - 24px);width:${LEGEND_FULL_WIDTH}px;padding:6px;border:1px solid var(--ap-border);border-radius:var(--ap-radius-card);background:var(--ap-surface);box-shadow:0 2px 8px var(--ap-shadow);font-size:12px}
    .ap-legend[data-collapsed=true]{width:auto}
    .ap-legend-head{display:flex;flex:none;align-items:center;justify-content:space-between;gap:8px;width:100%;height:26px;padding:0 6px;border:0;border-radius:6px;background:none;color:var(--ap-text);font:inherit;font-weight:620;white-space:nowrap;cursor:pointer}
    .ap-legend-head:hover{background:var(--ap-hover)}
    .ap-legend-head svg{width:14px;height:14px;flex:none;transition:transform var(--ap-motion)}
    .ap-legend[data-collapsed=true] .ap-legend-head svg{transform:rotate(-90deg)}
    .ap-legend[data-collapsed=true] .ap-legend-body{display:none}
    .ap-legend-body{min-height:0;overflow:auto}
    .ap-legend-sec{margin:6px 6px 2px;font-size:11px;color:var(--ap-muted)}
    .lg{display:flex;align-items:center;gap:8px;width:100%;height:26px;padding:0 6px;border:0;border-radius:6px;background:none;color:var(--ap-text);font:inherit;text-align:left;cursor:pointer}
    .lg:hover{background:var(--ap-hover)}
    .lg[aria-pressed=true]{background:var(--ap-hover);box-shadow:inset 2px 0 0 var(--ap-accent)}
    .lg .count{margin-left:auto;color:var(--ap-muted);font-size:11px;font-variant-numeric:tabular-nums}
    .lg .sw{width:18px;flex:none;border-top:2px solid var(--tone,var(--ap-muted))}
    .lg .sw[data-shape=dashed]{border-top-style:dashed}
    .lg .sw[data-shape=dotted]{border-top-style:dotted}
    .lg .ap-tile{width:18px;height:18px;border-radius:5px}
    .lg .ap-tile svg{width:12px;height:12px}
    .ap-legend-note{margin:4px 6px 6px;font-size:11px;color:var(--ap-muted)}
    .ap-minimap{position:absolute;right:12px;bottom:12px;z-index:2;width:${MINIMAP_FULL_WIDTH}px;height:140px;padding:0;overflow:hidden;
      border:1px solid var(--ap-border);border-radius:var(--ap-radius-card);background:var(--ap-surface);box-shadow:0 2px 8px var(--ap-shadow)}
    .ap-minimap svg{display:block;width:100%;height:100%;cursor:crosshair}
    .ap-minimap .mm-node{fill:var(--tone,var(--ap-muted));opacity:.8}
    .ap-minimap .mm-view{fill:none;stroke:var(--ap-accent);stroke-width:1.5;vector-effect:non-scaling-stroke}
    .ap-drawer{position:absolute;top:0;right:0;bottom:0;z-index:3;width:var(--ap-drawer-w);max-width:100%;display:flex;flex-direction:column;
      background:var(--ap-surface);border-left:1px solid var(--ap-border);box-shadow:-4px 0 16px var(--ap-shadow);
      transform:translateX(102%);transition:transform var(--ap-motion) ease,visibility var(--ap-motion)}
    .ap-drawer[data-open=true]{transform:translateX(0)}
    .ap-drawer[data-open=false]{visibility:hidden}
    .ap-drawer-head{display:flex;align-items:flex-start;gap:8px;padding:14px 16px 10px;border-bottom:1px solid var(--ap-border-subtle)}
    .ap-drawer-titles{display:flex;flex:1;flex-direction:column;gap:2px;min-width:0}
    .ap-drawer-meta{display:flex;align-items:center;gap:6px;font-size:11px;color:var(--ap-muted)}
    .ap-drawer-head h2{margin:0;font-size:16px;line-height:22px;font-weight:650;overflow-wrap:anywhere}
    .ap-drawer-body{flex:1;min-height:0;overflow:auto;padding:12px 16px 20px}
    .ap-drawer-sec{margin:0 0 14px}
    .ap-drawer-sec h3{margin:0 0 6px;font-size:11px;font-weight:600;color:var(--ap-muted)}
    .ap-drawer-sec p{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}
    .ap-drawer-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-height:28px;min-width:0}
    .ap-mono{min-width:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;color:var(--ap-muted);overflow-wrap:anywhere}
    .ap-drawer-badges{margin-bottom:14px}
    .ap-target{flex:1;min-width:0;overflow-wrap:anywhere;color:var(--ap-text);font-size:12px}
    .ap-conclusion{padding:8px 10px;border-left:3px solid var(--tone,var(--ap-border));border-radius:0 6px 6px 0;background:var(--ap-hover);white-space:pre-wrap;overflow-wrap:anywhere}
    .ap-subcard{display:flex;flex-direction:column;gap:6px;padding:10px 12px;border:1px solid var(--ap-border-subtle);border-radius:var(--ap-radius-control)}
    .ap-btn.ap-btn-primary,.ap-btn.ap-btn-primary:hover{background:var(--xsec-text-accent,var(--ap-accent));border-color:var(--xsec-text-accent,var(--ap-accent));color:var(--ap-on-accent)}
    .ap-btn.ap-btn-primary:hover{opacity:.9}
    .ap-finding-list{display:flex;flex-direction:column;gap:8px}
    .ap-finding{display:flex;flex-direction:column;gap:4px;padding:8px 10px;border:1px solid var(--ap-border-subtle);border-radius:var(--ap-radius-control);background:var(--ap-surface)}
    .ap-finding-head{display:flex;align-items:center;gap:8px;min-width:0}
    .ap-finding-head .ap-badge{flex:none}
    .ap-finding-id{flex:1;min-width:0;text-align:right;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    .ap-finding-title{margin:0;font-size:13px;line-height:1.45;color:var(--ap-text);overflow-wrap:anywhere}
    .ap-link-list{display:flex;flex-direction:column;gap:4px}
    .ap-item{display:flex;align-items:flex-start;gap:8px;flex-wrap:nowrap;width:100%;min-height:28px;margin:0;padding:6px;border:0;border-radius:6px;background:none;color:inherit;font:inherit;text-align:left}
    .ap-item .ap-badge,.ap-item .ap-tile{flex:none}
    .ap-item .ap-mono{flex:none;white-space:nowrap;line-height:20px}
    .ap-link{cursor:pointer}
    .ap-link:hover{background:var(--ap-hover)}
    .ap-link-title{flex:1;min-width:0;line-height:20px;overflow-wrap:anywhere}
    .ap-muted{color:var(--ap-muted)}
    .ap-empty-state{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;padding:24px;text-align:center;color:var(--ap-muted)}
    .ap-empty-state[data-tone=danger]{color:var(--ap-danger)}
    .ap-empty-state strong{color:var(--ap-text);font-weight:620}
    .ap-help{position:absolute;top:12px;right:12px;z-index:4;width:286px;padding:12px 14px;border:1px solid var(--ap-border);border-radius:var(--ap-radius-card);background:var(--ap-surface);box-shadow:0 4px 16px var(--ap-shadow);font-size:12px}
    .ap-help dl{display:grid;grid-template-columns:auto 1fr;gap:6px 10px;margin:0}
    .ap-help dt{font-weight:620}
    .ap-help dd{margin:0;color:var(--ap-muted)}
    .ap-stage[data-drawer=open] .ap-minimap{right:calc(var(--ap-drawer-w) + 12px)}
    .ap-stage[data-minimap=hide] .ap-minimap{display:none}
    @media (max-width:${LEGEND_AUTO_COLLAPSE_WIDTH}px){.ap-minimap{width:${MINIMAP_COMPACT_WIDTH}px;height:104px}.ap-legend:not([data-collapsed=true]){width:${LEGEND_COMPACT_WIDTH}px}}
    @media (max-width:${MINIMAP_HIDE_WIDTH}px){.ap-scope,.ap-fit-label{display:none}.ap-zoom-label{min-width:0;padding:0 6px}}
    @media (prefers-contrast:more){.ap-root{--ap-border:var(--ap-text);--ap-muted:var(--ap-text)}.ap-card{border-width:2px}.ap-edge{stroke-width:2}}
    @media (prefers-reduced-motion:reduce){.ap-spin{animation:none}.ap-drawer,.ap-edge,.ap-legend-head svg{transition:none}}
  `;
  document.head.append(style);
}


// ---- 渲染：外壳只建一次（静态模板，不含宿主数据）；卡片、边、小地图节点按 id/key 增量更新，不整体替换。

const TYPE_TONE = { root: "accent", goal: "pink", intent: "violet", fact: "teal", vuln: "danger", hint: "warning", summary: "neutral" };
const EDGE_TONE = { derive: "neutral", intent_chain: "violet", produce: "teal", prove: "danger" };
const EDGE_SHAPE = { derive: "solid", intent_chain: "dashed", produce: "solid", prove: "dotted" };
const GROUP_ICON = { running: "spinner", done: "check", failed: "cross", blocked: "block", skipped: "skip", cancelled: "slash" };
const PRIORITY_LEVEL_LABEL = { high: "高", medium: "中", low: "低" };

const SHELL_HTML = `
<section class="ap-root" aria-label="攻击路径">
  <div class="ap-bar">
    <h1>攻击路径</h1>
    <span class="ap-scope"></span>
    <div class="ap-group" role="group" aria-label="缩放">
      <button class="ap-btn" type="button" data-act="zoom-out" aria-label="缩小攻击路径" title="缩小（−）"><span data-icon="minus"></span></button>
      <button class="ap-btn ap-zoom-label" type="button" data-act="zoom-reset" aria-label="恢复 100% 缩放" title="100%（1）">100%</button>
      <button class="ap-btn" type="button" data-act="zoom-in" aria-label="放大攻击路径" title="放大（+）"><span data-icon="plus"></span></button>
      <button class="ap-btn" type="button" data-act="fit" aria-label="适应窗口" title="适应窗口（0）"><span data-icon="fit"></span><span class="ap-fit-label">适应窗口</span></button>
    </div>
    <button class="ap-btn" type="button" data-act="refresh" aria-label="刷新攻击路径" title="刷新"><span data-icon="refresh"></span></button>
    <button class="ap-btn" type="button" data-act="help" aria-label="操作方式" title="操作方式" aria-expanded="false" aria-controls="ap-help"><span data-icon="help"></span></button>
  </div>
  <div class="ap-status" role="status"></div>
  <div class="ap-ops" role="alert" hidden></div>
  <div class="ap-stage" data-drawer="closed">
    <div class="ap-viewport" tabindex="0" aria-label="攻击路径画布：滚轮平移，Ctrl 加滚轮缩放">
      <div class="ap-canvas">
        <svg class="ap-edges" aria-hidden="true">
          <defs>
            <marker id="ap-mk-derive" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path class="ap-mk" data-type="derive" d="M0 0L10 5L0 10z"/></marker>
            <marker id="ap-mk-intent_chain" viewBox="0 0 12 12" refX="10" refY="6" markerWidth="9" markerHeight="9" orient="auto-start-reverse"><path class="ap-mk" data-type="intent_chain" d="M3 1.5l7 4.5-7 4.5"/></marker>
            <marker id="ap-mk-produce" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path class="ap-mk" data-type="produce" d="M0 1l9 4-9 4z"/></marker>
            <marker id="ap-mk-prove" viewBox="0 0 14 10" refX="13" refY="5" markerWidth="9" markerHeight="7" orient="auto-start-reverse"><path class="ap-mk" data-type="prove" d="M0 5l6.5-4L13 5 6.5 9z"/></marker>
            <marker id="ap-mk-produce-start" viewBox="0 0 6 6" refX="3" refY="3" markerWidth="6" markerHeight="6"><circle class="ap-mk-ring" cx="3" cy="3" r="2.2"/></marker>
          </defs>
          <g class="ap-edge-layer"></g>
          <g class="ap-label-layer"></g>
        </svg>
      </div>
    </div>
    <div class="ap-legend" data-collapsed="false">
      <button class="ap-legend-head" type="button" data-act="legend" aria-expanded="true"><span>图例</span><span data-icon="chevron" data-size="14"></span></button>
      <div class="ap-legend-body"></div>
    </div>
    <div class="ap-minimap">
      <svg viewBox="0 0 10 10" preserveAspectRatio="xMidYMid meet" role="img" aria-label="小地图：点击或拖动以定位视口">
        <g class="mm-nodes"></g>
        <rect class="mm-view" x="0" y="0" width="0" height="0"></rect>
      </svg>
    </div>
    <aside class="ap-drawer" role="region" aria-label="节点详情" data-open="false">
      <div class="ap-drawer-head">
        <div class="ap-drawer-titles"><div class="ap-drawer-meta"></div><h2 class="ap-drawer-title"></h2></div>
        <button class="ap-btn" type="button" data-act="close" aria-label="关闭详情"><span data-icon="close"></span></button>
      </div>
      <div class="ap-drawer-body"></div>
    </aside>
    <div class="ap-empty-state" hidden><strong></strong><span></span></div>
    <section class="ap-help" id="ap-help" aria-label="操作方式" hidden>
      <dl>
        <dt>滚轮 / 双指</dt><dd>平移（Shift 为横向）</dd>
        <dt>Ctrl / ⌘ + 滚轮，捏合</dt><dd>以指针为焦点缩放</dd>
        <dt>拖拽</dt><dd>平移，松手后惯性滑动</dd>
        <dt>点击卡片</dt><dd>查看详情；点空白处关闭</dd>
        <dt>+ / − / 0 / 1</dt><dd>放大、缩小、适应窗口、100%</dd>
        <dt>方向键 / Tab</dt><dd>平移视图 / 切换节点</dd>
        <dt>Esc</dt><dd>关闭说明或详情</dd>
      </dl>
    </section>
  </div>
</section>`;

function buildShell(root) {
  installStyles();
  root.innerHTML = SHELL_HTML;
  for (const slot of root.querySelectorAll("[data-icon]")) {
    slot.replaceWith(icon(slot.dataset.icon, Number(slot.dataset.size ?? 16)));
  }
  const q = (selector) => root.querySelector(selector);
  const ui = {
    root,
    status: q(".ap-status"),
    ops: q(".ap-ops"),
    scope: q(".ap-scope"),
    stage: q(".ap-stage"),
    viewport: q(".ap-viewport"),
    canvas: q(".ap-canvas"),
    edgeSvg: q(".ap-edges"),
    edgeLayer: q(".ap-edge-layer"),
    labelLayer: q(".ap-label-layer"),
    zoomLabel: q("[data-act=zoom-reset]"),
    legend: q(".ap-legend"),
    legendHead: q(".ap-legend-head"),
    legendBody: q(".ap-legend-body"),
    legendNote: null,
    minimapSvg: q(".ap-minimap svg"),
    mmNodes: q(".mm-nodes"),
    mmView: q(".mm-view"),
    drawer: q(".ap-drawer"),
    drawerMeta: q(".ap-drawer-meta"),
    drawerTitle: q(".ap-drawer-title"),
    drawerBody: q(".ap-drawer-body"),
    empty: q(".ap-empty-state"),
    emptyTitle: q(".ap-empty-state strong"),
    emptyText: q(".ap-empty-state span"),
    help: q(".ap-help"),
    helpButton: q("[data-act=help]"),
    cards: new Map(),
    edges: new Map(),
    mmRects: new Map(),
    legendRows: new Map(),
  };
  buildLegend(ui);
  return ui;
}

/** Icon tile used by legend rows and drawer links: tone drives the tint, name the glyph. */
function tile(tone, name) {
  const node = element("span", "ap-tile");
  node.dataset.tone = tone;
  node.append(icon(name, 12));
  return node;
}

function typeTile(type) {
  return tile(TYPE_TONE[type], NODE_TYPES[type].icon);
}

/** Header overview line (spec §4.4): target, then node, edge and vulnerability counts. */
function scopeText(model) {
  const root = model.nodes.find((node) => node.type === "root" && node.target) ?? model.nodes.find((node) => node.target);
  return [root?.target, `${model.nodes.length} 个节点`, `${model.edges.length} 条连线`, `${model.counts.types.vuln} 个漏洞`]
    .filter(Boolean)
    .join(" · ");
}

function buildLegend(ui) {
  const addRow = (axis, key, label, swatch) => {
    const count = element("span", "count", "0");
    const button = element("button", "lg");
    button.type = "button";
    button.dataset.axis = axis;
    button.dataset.key = key;
    button.setAttribute("aria-pressed", "false");
    button.append(swatch, element("span", "", label), count);
    ui.legendBody.append(button);
    ui.legendRows.set(`${axis}:${key}`, { button, count });
  };
  ui.legendBody.append(element("div", "ap-legend-sec", "节点"));
  for (const [key, spec] of Object.entries(NODE_TYPES)) addRow("node", key, spec.label, typeTile(key));
  ui.legendBody.append(element("div", "ap-legend-sec", "连线"));
  for (const [key, spec] of Object.entries(EDGE_TYPES)) {
    const swatch = element("span", "sw");
    swatch.dataset.shape = EDGE_SHAPE[key];
    swatch.dataset.tone = EDGE_TONE[key];
    addRow("edge", key, spec.label, swatch);
  }
  ui.legendBody.append(element("div", "ap-legend-sec", "状态"));
  for (const [key, spec] of Object.entries(STATUS_GROUPS)) addRow("group", key, spec.label, tile(spec.tone, GROUP_ICON[key]));
  ui.legendNote = element("p", "ap-legend-note");
  ui.legendBody.append(ui.legendNote);
}

function createCard(id) {
  const card = element("button", "ap-card");
  card.type = "button";
  card.dataset.id = id;
  const parts = {
    id,
    card,
    sig: "",
    tile: element("span", "ap-tile"),
    num: element("span", "ap-num"),
    type: element("span", "ap-type"),
    prio: element("span", "ap-prio"),
    prioText: element("span"),
    prioBars: element("span", "ap-bars"),
    title: element("p", "ap-title"),
    brief: element("p", "ap-brief"),
    badge: element("span", "ap-badge"),
    sev: element("span", "ap-badge ap-sev"),
  };
  parts.prio.append(parts.prioText, parts.prioBars);
  const head = element("div", "ap-card-head");
  head.append(parts.tile, parts.num, parts.type, parts.prio);
  const foot = element("div", "ap-foot");
  foot.append(parts.badge, parts.sev);
  card.append(element("span", "ap-card-bar"), head, parts.title, parts.brief, foot);
  return parts;
}

// 只有签名变化时才改 DOM，避免每次刷新重写整张卡片。
function updateCard(parts, view) {
  const sig = [
    view.label, view.type, view.title, view.brief ?? "", view.status.group, view.status.label, view.status.icon,
    view.status.raw, view.priority?.label ?? "", view.priority?.bars ?? 0, view.severity?.label ?? "",
    view.severity?.tone ?? "", view.severity?.form ?? "",
  ].join("\u0001");
  if (parts.sig === sig) return;
  parts.sig = sig;
  const { card } = parts;
  const type = NODE_TYPES[view.type];
  card.dataset.tone = TYPE_TONE[view.type];
  card.dataset.status = view.status.group;
  card.setAttribute("aria-label", `${view.label} ${type.label} ${view.title}，${view.status.label}${view.priority ? `，优先级 ${view.priority.label}` : ""}`);
  parts.tile.replaceChildren(icon(type.icon, 14));
  parts.num.textContent = view.label;
  parts.type.textContent = type.label;
  parts.title.textContent = view.title;
  parts.title.title = view.title;
  parts.brief.textContent = view.brief ?? "";
  parts.brief.hidden = !view.brief;
  parts.prio.hidden = !view.priority;
  if (view.priority) {
    parts.prio.dataset.tone = view.priority.tone;
    parts.prioText.textContent = view.priority.label;
    parts.prioBars.replaceChildren(...[1, 2, 3].map((n) => {
      const bar = element("i");
      if (n > view.priority.bars) bar.dataset.off = "";
      return bar;
    }));
  }
  const spec = STATUS_GROUPS[view.status.group];
  parts.badge.dataset.tone = spec.tone;
  parts.badge.dataset.form = spec.form;
  const glyph = icon(view.status.icon, 12);
  if (view.status.icon === "spinner") glyph.classList.add("ap-spin");
  parts.badge.replaceChildren(glyph, element("span", "ap-badge-text", view.status.label));
  parts.badge.title = view.status.label;
  parts.sev.hidden = !view.severity;
  if (view.severity) {
    parts.sev.dataset.tone = view.severity.tone;
    parts.sev.dataset.form = view.severity.form;
    parts.sev.textContent = view.severity.label;
  }
}

function createEdge(key) {
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("class", "ap-edge");
  const label = document.createElementNS(SVG_NS, "text");
  label.setAttribute("class", "ap-edge-label");
  label.setAttribute("text-anchor", "middle");
  label.setAttribute("dominant-baseline", "central");
  return { key, path, label, sig: "" };
}

function updateEdge(edge, route) {
  const sig = `${route.d}\u0001${route.type}\u0001${route.label ?? ""}`;
  if (edge.sig === sig) return;
  edge.sig = sig;
  edge.path.setAttribute("d", route.d);
  edge.path.dataset.type = route.type;
  edge.path.setAttribute("marker-end", `url(#ap-mk-${route.type})`);
  if (route.type === "produce") edge.path.setAttribute("marker-start", "url(#ap-mk-produce-start)");
  else edge.path.removeAttribute("marker-start");
  edge.label.setAttribute("x", String(route.labelPos.x));
  edge.label.setAttribute("y", String(route.labelPos.y));
  edge.label.dataset.type = route.type;
  // 画布只显示显式标签（规范 §2.7）：没有标签的边不画类型名，类型名只在图例与抽屉中出现。
  edge.label.textContent = route.label ?? "";
}

function dropStale(map, live, remove) {
  for (const [key, value] of map) {
    if (live.has(key)) continue;
    remove(value);
    map.delete(key);
  }
}

function renderGraph(ui, model) {
  const { layout } = model;
  const live = new Set();
  for (const view of model.nodes) {
    live.add(view.id);
    let parts = ui.cards.get(view.id);
    if (!parts) {
      parts = createCard(view.id);
      ui.cards.set(view.id, parts);
      ui.canvas.append(parts.card);
    }
    updateCard(parts, view);
    const { x, y } = layout.positions.get(view.id);
    parts.card.style.transform = `translate(${x}px, ${y}px)`;
  }
  dropStale(ui.cards, live, (parts) => parts.card.remove());

  const liveEdges = new Set();
  for (const route of layout.routes) {
    liveEdges.add(route.key);
    let edge = ui.edges.get(route.key);
    if (!edge) {
      edge = createEdge(route.key);
      ui.edges.set(route.key, edge);
      ui.edgeLayer.append(edge.path);
      ui.labelLayer.append(edge.label);
    }
    updateEdge(edge, route);
  }
  dropStale(ui.edges, liveEdges, (edge) => {
    edge.path.remove();
    edge.label.remove();
  });

  ui.edgeSvg.setAttribute("width", String(layout.width));
  ui.edgeSvg.setAttribute("height", String(layout.height));
  ui.canvas.style.width = `${layout.width}px`;
  ui.canvas.style.height = `${layout.height}px`;
  for (const [axis, table] of [["node", model.counts.types], ["edge", model.counts.edges], ["group", model.counts.groups]]) {
    for (const [key, value] of Object.entries(table)) ui.legendRows.get(`${axis}:${key}`).count.textContent = String(value);
  }
  ui.legendNote.textContent = layout.cycles ? `循环边 ${layout.cycles} 条：已反向布局，箭头方向保持原样` : "";
  renderMinimap(ui, model);
}

// 高亮：图例行切换（节点类型 / 连线 / 状态组）；选中节点时高亮相连的边，其余边淡出。
function applyFocus(ui, model, focus) {
  const { highlight, selected } = focus;
  const active = highlight && highlight.axis !== "edge"
    ? new Set(model.nodes.filter((node) => (highlight.axis === "node" ? node.type : node.status.group) === highlight.key).map((node) => node.id))
    : null;
  for (const [id, parts] of ui.cards) {
    parts.card.classList.toggle("dim", active !== null && !active.has(id));
    parts.card.setAttribute("aria-pressed", String(id === selected));
  }
  for (const route of model.layout.routes) {
    const edge = ui.edges.get(route.key);
    let on = null;
    if (highlight?.axis === "edge") on = route.type === highlight.key;
    else if (active) on = active.has(route.from) || active.has(route.to);
    else if (selected) on = route.from === selected || route.to === selected;
    edge.path.classList.toggle("hl", on === true);
    edge.path.classList.toggle("dim", on === false);
    edge.label.classList.toggle("dim", on === false);
  }
  for (const [key, row] of ui.legendRows) {
    row.button.setAttribute("aria-pressed", String(highlight !== null && `${highlight.axis}:${highlight.key}` === key));
  }
}

function renderMinimap(ui, model) {
  const { layout } = model;
  ui.minimapSvg.setAttribute("viewBox", `0 0 ${layout.width} ${layout.height}`);
  const live = new Set();
  for (const view of model.nodes) {
    live.add(view.id);
    let rect = ui.mmRects.get(view.id);
    if (!rect) {
      rect = document.createElementNS(SVG_NS, "rect");
      rect.setAttribute("class", "mm-node");
      rect.setAttribute("rx", "6");
      ui.mmNodes.append(rect);
      ui.mmRects.set(view.id, rect);
    }
    const { x, y } = layout.positions.get(view.id);
    rect.setAttribute("x", String(x));
    rect.setAttribute("y", String(y));
    rect.setAttribute("width", String(CARD_W));
    rect.setAttribute("height", String(CARD_H));
    rect.dataset.tone = TYPE_TONE[view.type];
  }
  dropStale(ui.mmRects, live, (rect) => rect.remove());
}

function showEmpty(ui, { tone = "neutral", title = null, text = "" } = {}) {
  ui.empty.hidden = title === null;
  ui.empty.dataset.tone = tone;
  ui.emptyTitle.textContent = title ?? "";
  ui.emptyText.textContent = text;
}

// 抽屉内容随选中节点重建（体量小）；关闭时只收起，不清空内容。
function renderDrawer(ui, model, id, actions) {
  const view = model.nodes.find((node) => node.id === id) ?? null;
  ui.drawer.dataset.open = String(view !== null);
  ui.stage.dataset.drawer = view ? "open" : "closed";
  if (!view) return;
  const byId = new Map(model.nodes.map((node) => [node.id, node]));
  const typeSpec = NODE_TYPES[view.type];
  ui.drawerMeta.replaceChildren(typeTile(view.type), element("span", "", typeSpec.label), element("span", "ap-mono", view.label));
  ui.drawerTitle.textContent = view.title;
  const section = (title, ...children) => {
    const node = element("section", "ap-drawer-sec");
    node.append(element("h3", "", title), ...children);
    return node;
  };
  const row = (...children) => {
    const node = element("div", "ap-drawer-row");
    node.append(...children);
    return node;
  };
  const badge = (tone, form, text) => {
    const node = element("span", "ap-badge");
    node.dataset.tone = tone;
    node.dataset.form = form;
    node.append(element("span", "ap-badge-text", text));
    node.title = text;
    return node;
  };
  const sections = [];

  const groupSpec = STATUS_GROUPS[view.status.group];
  const statusBadge = badge(groupSpec.tone, groupSpec.form, view.status.label);
  statusBadge.prepend(icon(view.status.icon, 12));
  const priorityBadge = view.priority
    ? badge(view.priority.tone, "soft", `${view.priority.label} · ${PRIORITY_LEVEL_LABEL[view.priority.level]}`)
    : element("span", "ap-muted", "未设置优先级");
  const badgeRow = row(statusBadge, priorityBadge, element("span", "ap-mono", view.status.raw || "—"));
  badgeRow.classList.add("ap-drawer-badges");
  sections.push(badgeRow);

  sections.push(section("目标", view.target
    ? row(element("span", "ap-mono ap-target", view.target))
    : element("p", "ap-muted", "未设置目标")));
  sections.push(section("简述", view.brief
    ? element("p", "", view.brief)
    : element("p", "ap-muted", "未填写简述")));
  const conclusion = view.conclusion
    ? element("div", "ap-conclusion", view.conclusion)
    : element("p", "ap-muted", "尚无结论");
  if (view.conclusion) conclusion.dataset.tone = TYPE_TONE[view.type];
  sections.push(section("结论", conclusion));

  const findingRows = view.findings.map((finding) => {
    const sev = severityView(finding.severity);
    const item = element("div", "ap-finding");
    const head = element("div", "ap-finding-head");
    const findingId = element("span", "ap-mono ap-finding-id", finding.id);
    findingId.title = finding.id;
    head.append(badge(sev.tone, sev.form, sev.label), findingId);
    item.append(head, element("p", "ap-finding-title", finding.title));
    return item;
  });
  const findingContent = findingRows.length
    ? (() => {
        const list = element("div", "ap-finding-list");
        list.append(...findingRows);
        return list;
      })()
    : element("p", "ap-muted", "没有关联的发现");
  sections.push(section(`关联发现 ${view.findings.length}`, findingContent));

  const sub = view.subagent;
  if (sub) {
    const st = subagentStatusView(sub.status);
    const card = element("div", "ap-subcard");
    const open = element("button", "ap-btn ap-btn-primary", "打开子 Agent 详情");
    open.type = "button";
    open.addEventListener("click", () => actions.openSubagent(sub, sub.role, open));
    card.append(row(element("strong", "", sub.role || "子 Agent"), badge(st.tone, st.form, st.label)), row(element("span", "ap-mono", sub.id)));
    if (sub.statusReason) card.append(row(element("span", "ap-mono", `状态原因：${sub.statusReason}`)));
    card.append(row(open));
    sections.push(section("关联子 Agent", card));
  } else {
    sections.push(section("关联子 Agent", element("p", "ap-muted", "尚未派发子 Agent")));
  }

  const linkRow = (edge, otherId) => {
    const other = byId.get(otherId);
    const item = element("button", "ap-item ap-link");
    item.type = "button";
    item.append(badge(EDGE_TONE[edge.type], "soft", EDGE_TYPES[edge.type].label), typeTile(other.type), element("span", "ap-link-title", other.title), element("span", "ap-mono", other.label));
    item.addEventListener("click", () => actions.select(otherId, { center: true }));
    return item;
  };
  const linkList = (items, emptyText) => {
    if (!items.length) return element("p", "ap-muted", emptyText);
    const list = element("div", "ap-link-list");
    list.append(...items);
    return list;
  };
  const incoming = model.edges.filter((edge) => edge.to === view.id);
  const outgoing = model.edges.filter((edge) => edge.from === view.id);
  sections.push(section(`来源 ${incoming.length}`, linkList(incoming.map((edge) => linkRow(edge, edge.from)), "没有来源节点")));
  sections.push(section(`去向 ${outgoing.length}`, linkList(outgoing.map((edge) => linkRow(edge, edge.to)), "没有去向节点")));
  ui.drawerBody.replaceChildren(...sections);
}


// ---- 视图：平移、缩放、惯性、补间、小地图 ----

// 图例距视口左缘 12px，再留 12px 间距。
const LEGEND_CLEARANCE = 24;
// 宿主把应用设置与系统偏好合并后写入 --xsec-reduced-motion（"true" / "false"）；令牌缺失时退回系统偏好。
const reducedMotion = () => {
  const token = getComputedStyle(document.documentElement).getPropertyValue("--xsec-reduced-motion").trim();
  if (token === "true" || token === "false") return token === "true";
  return globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches === true;
};
const easeOut = (t) => 1 - (1 - t) ** 3;

function createView(ui, { onSelect, onResize }) {
  const view = { x: 0, y: 0, scale: 1, model: null };
  const pointers = new Map();
  let drag = null;
  let pinch = null;
  let suppressClick = false;
  let minimapDrag = false;
  let motion = null;
  let frame = 0;

  const local = (event) => {
    const box = ui.viewport.getBoundingClientRect();
    return { x: event.clientX - box.left, y: event.clientY - box.top };
  };

  // 视口中未被抽屉与图例占用的矩形（视口坐标）。展开的图例总是让出自己的宽度，
  // 适应窗口后起点才不会被盖住；收起的图例只剩标题条，不占可见区。
  function visibleRect() {
    const width = ui.viewport.clientWidth;
    const height = ui.viewport.clientHeight;
    const drawer = ui.drawer.dataset.open === "true" ? Math.min(DRAWER_WIDTH, width) : 0;
    const legend = ui.legend.dataset.collapsed === "false" ? ui.legend.offsetWidth + LEGEND_CLEARANCE : 0;
    return { left: legend, top: 0, width: Math.max(0, width - drawer - legend), height };
  }

  function apply() {
    ui.canvas.style.transform = `translate(${view.x}px, ${view.y}px) scale(${view.scale})`;
    ui.zoomLabel.textContent = `${Math.round(view.scale * 100)}%`;
    ui.viewport.classList.toggle("far", view.scale < FAR_SCALE);
    if (view.model) {
      const s = view.scale;
      const box = visibleRect();
      const { width: lw, height: lh } = view.model.layout;
      const x0 = clamp((box.left - view.x) / s, 0, lw);
      const y0 = clamp((box.top - view.y) / s, 0, lh);
      const x1 = clamp((box.left + box.width - view.x) / s, 0, lw);
      const y1 = clamp((box.top + box.height - view.y) / s, 0, lh);
      ui.mmView.setAttribute("x", String(x0));
      ui.mmView.setAttribute("y", String(y0));
      ui.mmView.setAttribute("width", String(Math.max(0, x1 - x0)));
      ui.mmView.setAttribute("height", String(Math.max(0, y1 - y0)));
    }
  }

  function setView(x, y, scale) {
    view.x = x;
    view.y = y;
    view.scale = clamp(scale, MIN_SCALE, MAX_SCALE);
    apply();
  }

  function stopMotion() {
    cancelAnimationFrame(frame);
    motion = null;
  }

  // 按 update(eased t) 逐帧更新视图；减少动态效果时直接到终点。
  function animate(duration, update) {
    stopMotion();
    if (reducedMotion() || duration <= 0) {
      update(1);
      apply();
      return;
    }
    const token = {};
    const start = performance.now();
    motion = token;
    const tick = () => {
      if (motion !== token) return;
      const t = Math.min(1, (performance.now() - start) / duration);
      update(easeOut(t));
      apply();
      if (t < 1) frame = requestAnimationFrame(tick);
      else motion = null;
    };
    frame = requestAnimationFrame(tick);
  }

  function goTo(target, duration) {
    const x0 = view.x;
    const y0 = view.y;
    const s0 = view.scale;
    animate(duration, (t) => {
      view.x = x0 + (target.x - x0) * t;
      view.y = y0 + (target.y - y0) * t;
      view.scale = s0 * (target.scale / s0) ** t;
    });
  }

  // 让布局坐标 (lx, ly) 落在可见区域中心。
  function centreTarget(lx, ly, scale) {
    const box = visibleRect();
    return {
      x: box.left + box.width / 2 - lx * scale,
      y: box.top + box.height / 2 - ly * scale,
      scale,
    };
  }

  // 以可见区域中心为焦点缩放到 scale * factor。
  function zoomAboutCentre(factor, duration) {
    const box = visibleRect();
    const cx = box.left + box.width / 2;
    const cy = box.top + box.height / 2;
    const scale = clamp(view.scale * factor, MIN_SCALE, MAX_SCALE);
    const ratio = scale / view.scale;
    goTo({ x: cx - (cx - view.x) * ratio, y: cy - (cy - view.y) * ratio, scale }, duration);
  }

  function zoomAt(px, py, factor) {
    const scale = clamp(view.scale * factor, MIN_SCALE, MAX_SCALE);
    const ratio = scale / view.scale;
    setView(px - (px - view.x) * ratio, py - (py - view.y) * ratio, scale);
  }

  function pan(dx, dy) {
    setView(view.x + dx, view.y + dy, view.scale);
  }

  // 松手后的惯性滑动：速度每 τ 衰减到 1/e，低于 INERTIA_STOP 停止。
  function inertia(vx, vy) {
    stopMotion();
    const token = {};
    let last = performance.now();
    motion = token;
    const tick = () => {
      if (motion !== token) return;
      const t = performance.now();
      const dt = t - last;
      last = t;
      const travel = INERTIA_TAU_MS * (1 - Math.exp(-dt / INERTIA_TAU_MS));
      pan(vx * travel, vy * travel);
      const decay = Math.exp(-dt / INERTIA_TAU_MS);
      vx *= decay;
      vy *= decay;
      if (Math.hypot(vx, vy) < INERTIA_STOP) {
        motion = null;
        return;
      }
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
  }

  ui.viewport.addEventListener("wheel", (event) => {
    event.preventDefault();
    stopMotion();
    const unit = event.deltaMode === 1 ? LINE_PX : event.deltaMode === 2 ? ui.viewport.clientHeight : 1;
    const dx = event.deltaX * unit;
    const dy = event.deltaY * unit;
    if (event.ctrlKey || event.metaKey) {
      const notch = event.deltaMode !== 0 || Math.abs(event.deltaY) >= WHEEL_LINE_PX;
      const factor = notch ? WHEEL_STEP ** -Math.sign(event.deltaY) : Math.exp(-dy * WHEEL_EXP);
      const p = local(event);
      zoomAt(p.x, p.y, factor);
      return;
    }
    if (event.shiftKey && dx === 0) pan(-dy, 0);
    else pan(-dx, -dy);
  }, { passive: false });

  // Safari 捏合：gesture 事件的 scale 是相对手势开始时的累计值，按相邻两次的比值缩放，以最近的指针位置为焦点
  // （gesture 事件本身不一定带坐标）。双指指针捏合（pinch）与手势事件可能同时触发，指针捏合进行中只更新基准值。
  let gestureScale = 1;
  let cursor = null;
  ui.viewport.addEventListener("pointermove", (event) => {
    cursor = local(event);
  });
  ui.viewport.addEventListener("pointerleave", () => {
    cursor = null;
  });
  const onGesture = (event) => {
    event.preventDefault();
    if (event.type === "gesturestart") {
      stopMotion();
      gestureScale = 1;
      return;
    }
    if (event.type === "gestureend") {
      gestureScale = 1;
      return;
    }
    const factor = event.scale / gestureScale;
    // 无效的 scale（0、NaN、缺失）既不缩放也不写入基准值：否则基准值会变成 0 或 NaN，之后每个增量都失效，直到下一次 gesturestart。
    if (!Number.isFinite(factor) || factor <= 0) return;
    gestureScale = event.scale;
    if (pinch) return;
    const p = cursor ?? { x: ui.viewport.clientWidth / 2, y: ui.viewport.clientHeight / 2 };
    zoomAt(p.x, p.y, factor);
  };
  for (const type of ["gesturestart", "gesturechange", "gestureend"]) {
    ui.viewport.addEventListener(type, onGesture);
  }

  // 指针只在拖拽或双指手势开始后才捕获：单击不捕获，click 才会落在卡片上（捕获后 click 的目标是视口）。
  function capturePointer(id) {
    if (!ui.viewport.hasPointerCapture(id)) ui.viewport.setPointerCapture(id);
  }

  ui.viewport.addEventListener("pointerdown", (event) => {
    if (event.pointerType === "mouse" && event.button !== 0) return;
    stopMotion();
    suppressClick = false;
    const p = local(event);
    pointers.set(event.pointerId, p);
    if (pointers.size === 2) {
      const [a, b] = [...pointers.values()];
      pinch = { distance: Math.hypot(a.x - b.x, a.y - b.y), x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
      for (const id of pointers.keys()) capturePointer(id);
      drag = null;
      return;
    }
    drag = { id: event.pointerId, startX: p.x, startY: p.y, lastX: p.x, lastY: p.y, moved: false, samples: [] };
  });

  ui.viewport.addEventListener("pointermove", (event) => {
    if (!pointers.has(event.pointerId)) return;
    const p = local(event);
    pointers.set(event.pointerId, p);
    if (pinch && pointers.size === 2) {
      const [a, b] = [...pointers.values()];
      const distance = Math.hypot(a.x - b.x, a.y - b.y);
      const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
      if (pinch.distance > 0 && distance > 0) zoomAt(mid.x, mid.y, distance / pinch.distance);
      pan(mid.x - pinch.x, mid.y - pinch.y);
      pinch = { distance, x: mid.x, y: mid.y };
      return;
    }
    if (!drag || drag.id !== event.pointerId) return;
    if (!drag.moved) {
      if (Math.hypot(p.x - drag.startX, p.y - drag.startY) < DRAG_SLOP) return;
      drag.moved = true;
      capturePointer(event.pointerId);
      ui.viewport.classList.add("dragging");
    }
    const dx = p.x - drag.lastX;
    const dy = p.y - drag.lastY;
    drag.lastX = p.x;
    drag.lastY = p.y;
    drag.samples.push({ t: performance.now(), x: p.x, y: p.y });
    pan(dx, dy);
  });

  function release(event) {
    if (!pointers.has(event.pointerId)) return;
    pointers.delete(event.pointerId);
    if (pinch) {
      if (pointers.size < 2) pinch = null;
      return;
    }
    if (!drag || drag.id !== event.pointerId) return;
    const finished = drag;
    drag = null;
    ui.viewport.classList.remove("dragging");
    if (!finished.moved) return;
    suppressClick = true;
    const now = performance.now();
    const recent = finished.samples.filter((s) => now - s.t <= INERTIA_WINDOW_MS);
    if (recent.length < 2 || reducedMotion()) return;
    const first = recent[0];
    const last = recent[recent.length - 1];
    const dt = last.t - first.t;
    if (dt <= 0) return;
    const vx = (last.x - first.x) / dt;
    const vy = (last.y - first.y) / dt;
    if (Math.hypot(vx, vy) >= INERTIA_START) inertia(vx, vy);
  }
  ui.viewport.addEventListener("pointerup", release);
  ui.viewport.addEventListener("pointercancel", release);

  ui.viewport.addEventListener("click", (event) => {
    if (suppressClick) {
      suppressClick = false;
      return;
    }
    const card = event.target.closest(".ap-card");
    onSelect(card ? card.dataset.id : null);
  });

  // 小地图：指针位置换算成布局坐标（viewBox 为 meet，需扣除留白）。
  function minimapPoint(event) {
    const { layout } = view.model;
    const box = ui.minimapSvg.getBoundingClientRect();
    const k = Math.min(box.width / layout.width, box.height / layout.height);
    const ox = (box.width - layout.width * k) / 2;
    const oy = (box.height - layout.height * k) / 2;
    return { x: (event.clientX - box.left - ox) / k, y: (event.clientY - box.top - oy) / k };
  }

  function centreOnLayout(lx, ly) {
    const scale = view.scale;
    const box = visibleRect();
    setView(box.left + box.width / 2 - lx * scale, box.top + box.height / 2 - ly * scale, scale);
  }

  ui.minimapSvg.addEventListener("pointerdown", (event) => {
    if (!view.model) return;
    stopMotion();
    minimapDrag = true;
    ui.minimapSvg.setPointerCapture(event.pointerId);
    const p = minimapPoint(event);
    centreOnLayout(p.x, p.y);
  });
  ui.minimapSvg.addEventListener("pointermove", (event) => {
    if (!minimapDrag || !view.model) return;
    const p = minimapPoint(event);
    centreOnLayout(p.x, p.y);
  });
  const endMinimapDrag = () => {
    minimapDrag = false;
  };
  ui.minimapSvg.addEventListener("pointerup", endMinimapDrag);
  ui.minimapSvg.addEventListener("pointercancel", endMinimapDrag);

  const resize = new ResizeObserver(() => {
    onResize?.();
    apply();
  });
  resize.observe(ui.viewport);

  return {
    setModel(model) {
      view.model = model;
      apply();
    },
    sync() {
      apply();
    },
    fit(duration = TWEEN_FRAME_MS) {
      if (!view.model) return;
      const box = visibleRect();
      const { layout } = view.model;
      const scale = clamp(
        Math.min((box.width - 2 * FIT_MARGIN) / layout.width, (box.height - 2 * FIT_MARGIN) / layout.height, 1),
        MIN_SCALE,
        MAX_SCALE,
      );
      goTo(centreTarget(layout.width / 2, layout.height / 2, scale), duration);
    },
    zoomBy(factor, duration = TWEEN_ZOOM_MS) {
      zoomAboutCentre(factor, duration);
    },
    zoomReset(duration = TWEEN_ZOOM_MS) {
      zoomAboutCentre(1 / view.scale, duration);
    },
    nudge(dx, dy) {
      goTo({ x: view.x + dx, y: view.y + dy, scale: view.scale }, TWEEN_KEY_MS);
    },
    centerOn(id) {
      const pos = view.model?.layout.positions.get(id);
      if (!pos) return;
      const scale = Math.max(view.scale, CENTER_MIN_SCALE);
      goTo(centreTarget(pos.x + CARD_W / 2, pos.y + CARD_H / 2, scale), TWEEN_FRAME_MS);
    },
    reveal(id) {
      const pos = view.model?.layout.positions.get(id);
      if (!pos) return;
      const box = visibleRect();
      const s = view.scale;
      const left = view.x + pos.x * s;
      const top = view.y + pos.y * s;
      const right = left + CARD_W * s;
      const bottom = top + CARD_H * s;
      const minX = box.left + REVEAL_MARGIN;
      const maxX = box.left + box.width - REVEAL_MARGIN;
      const minY = box.top + REVEAL_MARGIN;
      const maxY = box.top + box.height - REVEAL_MARGIN;
      let dx = 0;
      let dy = 0;
      if (left < minX) dx = minX - left;
      else if (right > maxX) dx = maxX - right;
      if (top < minY) dy = minY - top;
      else if (bottom > maxY) dy = maxY - bottom;
      if (dx || dy) goTo({ x: view.x + dx, y: view.y + dy, scale: s }, TWEEN_REVEAL_MS);
    },
    dispose() {
      stopMotion();
      resize.disconnect();
    },
  };
}


// ---- 控制器：状态、操作恢复、子 Agent、加载 ----

function createController(host) {
  let ui = null;
  let canvasView = null;
  let root = null;
  let assignmentId = null;
  let visible = true;
  let disposed = false;
  let loading = false;
  let loaded = false;
  let loadError = null;
  let requestGeneration = 0;
  let resourceSubscription = null;
  let refreshQueued = false;
  let refreshDirty = false;
  let refreshRetryTimer = null;
  let refreshRetryAttempt = 0;
  let nodes = [];
  let subagents = [];
  let operations = [];
  let edges = [];
  let findings = [];
  let numbering = createNumbering();
  let model = null;
  let selectedId = null;
  let highlight = null;
  let fitted = false;
  let legendUserCollapsed = null;
  let legendDrawerOverride = null;

  const setLegendCollapsed = (collapsed) => {
    ui.legend.dataset.collapsed = String(collapsed);
    ui.legendHead.setAttribute("aria-expanded", String(!collapsed));
  };

  // 按当前视口与抽屉状态协调图例与小地图：窄屏默认收起图例，中等宽度打开抽屉时自动收起图例，
  // 空间不足时隐藏小地图，避免图例、小地图与抽屉重叠或越出画布区。
  const syncOverlayLayout = () => {
    if (!ui) return;
    const width = ui.viewport.clientWidth;
    const height = ui.viewport.clientHeight;
    if (width <= 0) return;
    const drawerOpen = ui.drawer.dataset.open === "true";
    const drawerW = drawerOpen ? Math.min(DRAWER_WIDTH, width) : 0;
    const compact = width <= LEGEND_AUTO_COLLAPSE_WIDTH;
    const legendFullW = compact ? LEGEND_COMPACT_WIDTH : LEGEND_FULL_WIDTH;
    const tightForDrawer = drawerOpen && width - drawerW - legendFullW - LEGEND_CLEARANCE < LEGEND_DRAWER_MIN_CANVAS;
    const baseCollapsed = legendUserCollapsed ?? width < LEGEND_AUTO_COLLAPSE_WIDTH;
    const collapsed = drawerOpen
      ? (legendDrawerOverride ?? (tightForDrawer ? true : baseCollapsed))
      : baseCollapsed;
    setLegendCollapsed(collapsed);
    const minimapW = compact ? MINIMAP_COMPACT_WIDTH : MINIMAP_FULL_WIDTH;
    const leftOccupied = collapsed ? 0 : legendFullW + LEGEND_CLEARANCE;
    const minimapFits =
      width >= MINIMAP_HIDE_WIDTH &&
      height >= MINIMAP_MIN_HEIGHT &&
      width - drawerW - leftOccupied >= minimapW + OVERLAY_GAP * 2;
    ui.stage.dataset.minimap = minimapFits ? "show" : "hide";
  };

  const showStatus = (message) => {
    if (!ui) return;
    ui.status.replaceChildren();
    if (message) ui.status.append(icon("warn", 14), element("span", "", message));
  };

  const setGraphChrome = (on) => {
    ui.viewport.hidden = !on;
    ui.legend.hidden = !on;
    ui.minimapSvg.parentElement.hidden = !on;
  };

  const clearGraph = () => {
    for (const parts of ui.cards.values()) parts.card.remove();
    for (const edge of ui.edges.values()) {
      edge.path.remove();
      edge.label.remove();
    }
    for (const rect of ui.mmRects.values()) rect.remove();
    ui.cards.clear();
    ui.edges.clear();
    ui.mmRects.clear();
  };

  const closeDrawer = () => {
    selectedId = null;
    legendDrawerOverride = null;
    ui.drawer.dataset.open = "false";
    ui.stage.dataset.drawer = "closed";
  };

  const showEmptyState = (title, text, tone = "neutral") => {
    clearGraph();
    model = null;
    canvasView.setModel(null);
    closeDrawer();
    setGraphChrome(false);
    ui.scope.textContent = "";
    showEmpty(ui, { tone, title, text });
  };

  const renderOperations = () => {
    if (!ui) return;
    ui.ops.hidden = operations.length === 0;
    ui.ops.replaceChildren();
    if (!operations.length) return;
    ui.ops.append(icon("warn", 14), element("span", "", `${operations.length} 个 Host 操作待恢复，报告终结已阻断`));
    for (const operation of operations) {
      const button = element("button", "ap-ops-btn", `恢复 ${operation.operation?.type ?? operation.operationId}`);
      button.type = "button";
      button.title = operation.result?.result?.diagnostic ?? operation.result?.diagnostic ?? operation.operationId;
      button.addEventListener("click", () => void resumeOperation(operation, button));
      ui.ops.append(button);
    }
  };

  const resumeOperation = async (operation, button) => {
    button.disabled = true;
    try {
      const result = await host.request(RESUME_OPERATION_METHOD, { operationId: operation.operationId });
      if (result?.status !== "completed") {
        throw new Error(result?.result?.diagnostic ?? `恢复结果：${result?.status ?? "unknown"}`);
      }
      showStatus(null);
      requestRefresh();
    } catch (error) {
      showStatus(`恢复失败：${error instanceof Error ? error.message : String(error)}`);
      button.disabled = false;
    }
  };

  const openSubagent = async (subagent, title, button) => {
    if (!subagent?.id) return;
    button.disabled = true;
    try {
      await host.request(OPEN_TOOL_METHOD, {
        pluginId: SUBAGENT_PLUGIN_ID,
        toolId: SUBAGENT_DETAIL_TOOL_ID,
        entityId: subagent.id,
        title: title || subagent.role || "子 Agent 详情",
      });
      showStatus(null);
    } catch (error) {
      showStatus(`无法打开子 Agent：${error instanceof Error ? error.message : String(error)}`);
    } finally {
      button.disabled = false;
    }
  };

  const clearRefreshRetry = () => {
    if (refreshRetryTimer != null) {
      clearTimeout(refreshRetryTimer);
      refreshRetryTimer = null;
    }
  };
  const scheduleRefreshRetry = (delay) => {
    const policy = resolveRefreshRetryTimerPolicy({ disposed, mode: "schedule" });
    if (!policy.armTimer) return;
    if (policy.clearPending) clearRefreshRetry();
    refreshRetryTimer = setTimeout(() => {
      refreshRetryTimer = null;
      if (!disposed) requestRefresh();
    }, delay);
  };
  const applyRefreshAfterLoad = (succeeded) => {
    const plan = resolveRefreshAfterLoad({
      succeeded,
      refreshQueued,
      refreshDirty,
      refreshRetryAttempt,
    });
    refreshQueued = plan.refreshQueued;
    refreshDirty = plan.refreshDirty;
    refreshRetryAttempt = plan.refreshRetryAttempt;
    if (plan.action === "reload") {
      clearRefreshRetry();
      void load();
      return;
    }
    if (plan.action === "schedule-retry") {
      scheduleRefreshRetry(plan.delay);
      return;
    }
    if (plan.action === "give-up" || plan.action === "idle") {
      if (succeeded || plan.action === "give-up") clearRefreshRetry();
    }
  };

  const requestRefresh = () => {
    refreshDirty = true;
    if (loading) {
      refreshQueued = true;
      return;
    }
    startImmediateRefresh({
      disposed,
      clearPending: clearRefreshRetry,
      startLoad: () => void load(),
    });
  };


  // 操作、边与发现是增强数据：读取失败（宿主尚未提供该方法等）时记录告警并退回空集，节点仍正常显示。
  // request 在调用处直接写出 host.request(常量, {})，使静态校验能解析每个 RPC 方法名。
  const readOptional = async (method, request, read) => {
    try {
      return read(await request());
    } catch (error) {
      console.warn("attack_path.optional.unavailable", { method, message: error instanceof Error ? error.message : String(error) });
      return [];
    }
  };

  const load = async () => {
    if (disposed || loading || !visible || !assignmentId) return;
    loading = true;
    const generation = ++requestGeneration;
    let succeeded = false;
    try {
      const [treeResult, subagentResult, operationRows, edgeRows, findingRows] = await Promise.all([
        host.request(TREE_METHOD, {}),
        host.request(SUBAGENTS_METHOD, {}),
        readOptional(OPERATIONS_METHOD, () => host.request(OPERATIONS_METHOD, {}), readOperations),
        readOptional(EDGES_METHOD, () => host.request(EDGES_METHOD, {}), readEdges),
        readOptional(FINDINGS_METHOD, () => host.request(FINDINGS_METHOD, {}), readFindings),
      ]);
      if (disposed || generation !== requestGeneration) return;
      nodes = readAttackPathNodes(treeResult);
      subagents = readSubagents(subagentResult);
      operations = operationRows;
      edges = edgeRows;
      findings = findingRows;
      loaded = true;
      loadError = null;
      succeeded = true;
      showStatus(null);
      renderOperations();
      render();
    } catch (error) {
      if (disposed || generation !== requestGeneration) return;
      const message = error instanceof Error ? error.message : String(error);
      console.error("attack_path.load.failed", { message });
      loadError = message;
      if (nodes.length) showStatus(message);
      else showEmptyState("攻击路径暂时不可用", message, "danger");
    } finally {
      if (generation === requestGeneration) {
        loading = false;
        applyRefreshAfterLoad(succeeded);
      }
    }
  };


  const paint = () => {
    applyFocus(ui, model, { highlight, selected: selectedId });
    renderDrawer(ui, model, selectedId, { openSubagent, select });
    syncOverlayLayout();
    canvasView.sync();
  };

  const render = () => {
    if (!ui) return;
    if (!assignmentId) {
      showEmptyState("攻击路径尚未绑定任务", "Agent 派发子任务后，这里会显示路径、节点和子 Agent 状态。");
      return;
    }
    if (!nodes.length) {
      if (loadError) showEmptyState("攻击路径暂时不可用", loadError, "danger");
      else if (loaded) showEmptyState("暂无攻击路径节点", "主 Agent 创建测试节点并派发子任务后会自动更新。");
      else showEmptyState("正在读取攻击路径", "正在同步节点与子 Agent 状态…");
      return;
    }
    model = buildGraph({ nodes, subagents, edges, findings, numbering });
    if (selectedId !== null && !model.nodes.some((node) => node.id === selectedId)) {
      selectedId = null;
      legendDrawerOverride = null;
    }
    showEmpty(ui, { title: null });
    setGraphChrome(true);
    syncOverlayLayout();
    ui.scope.textContent = scopeText(model);
    renderGraph(ui, model);
    canvasView.setModel(model);
    if (!fitted) {
      fitted = true;
      canvasView.fit(0);
    }
    paint();
  };

  const select = (id, { center = false } = {}) => {
    selectedId = id;
    if (id === null) legendDrawerOverride = null;
    if (!model) return;
    paint();
    if (id === null) return;
    if (center) canvasView.centerOn(id);
    else canvasView.reveal(id);
  };

  const toggleHighlight = (axis, key) => {
    highlight = highlight?.axis === axis && highlight.key === key ? null : { axis, key };
    if (model) paint();
  };

  const toggleLegend = () => {
    const collapsed = ui.legend.dataset.collapsed !== "true";
    if (ui.drawer.dataset.open === "true") legendDrawerOverride = collapsed;
    else legendUserCollapsed = collapsed;
    syncOverlayLayout();
    canvasView?.sync();
  };

  const toggleHelp = () => {
    ui.help.hidden = !ui.help.hidden;
    ui.helpButton.setAttribute("aria-expanded", String(!ui.help.hidden));
  };

  const commands = {
    "zoom-out": () => canvasView.zoomBy(1 / BUTTON_ZOOM),
    "zoom-reset": () => canvasView.zoomReset(),
    "zoom-in": () => canvasView.zoomBy(BUTTON_ZOOM),
    fit: () => canvasView.fit(),
    refresh: () => requestRefresh(),
    help: () => toggleHelp(),
    legend: () => toggleLegend(),
    close: () => select(null),
  };

  const onClick = (event) => {
    const command = event.target.closest?.("[data-act]");
    if (command) {
      commands[command.dataset.act]?.();
      return;
    }
    const row = event.target.closest?.(".lg");
    if (row && model) toggleHighlight(row.dataset.axis, row.dataset.key);
  };

  const onKey = (event) => {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    // 抽屉与图例可滚动：焦点在其中时方向键与缩放键交还给面板原生行为，只有 Esc 仍全局生效。
    if (event.target.closest?.(".ap-drawer, .ap-legend") && event.key !== "Escape") return;
    if (event.key === "ArrowLeft") canvasView.nudge(KEY_PAN_PX, 0);
    else if (event.key === "ArrowRight") canvasView.nudge(-KEY_PAN_PX, 0);
    else if (event.key === "ArrowUp") canvasView.nudge(0, KEY_PAN_PX);
    else if (event.key === "ArrowDown") canvasView.nudge(0, -KEY_PAN_PX);
    else if (event.key === "+" || event.key === "=") canvasView.zoomBy(BUTTON_ZOOM);
    else if (event.key === "-") canvasView.zoomBy(1 / BUTTON_ZOOM);
    else if (event.key === "0") canvasView.fit();
    else if (event.key === "1") canvasView.zoomReset();
    else if (event.key === "Escape") {
      if (!ui.help.hidden) toggleHelp();
      else select(null);
    } else return;
    event.preventDefault();
  };

  // Tab 按 DOM 顺序（即布局顺序）逐个落在卡片上；聚焦时把卡片移入视口。
  const onFocusIn = (event) => {
    const card = event.target.closest?.(".ap-card");
    if (card && canvasView) canvasView.reveal(card.dataset.id);
  };

  const updateContext = (context) => {
    const nextAssignmentId = contextAssignmentId(context);
    const assignmentChanged = nextAssignmentId !== assignmentId;
    const nextVisible = contextVisible(context);
    const becameVisible = nextVisible && !visible;
    visible = nextVisible;
    assignmentId = nextAssignmentId;
    if (assignmentChanged) {
      requestGeneration += 1;
      loading = false;
      loaded = false;
      loadError = null;
      nodes = [];
      subagents = [];
      operations = [];
      edges = [];
      findings = [];
      numbering = createNumbering();
      selectedId = null;
      highlight = null;
      fitted = false;
      refreshQueued = false;
      refreshDirty = false;
      clearRefreshRetry();
      refreshRetryAttempt = 0;
      renderOperations();
    }
    render();
    if (shouldRefreshForContext({ visible, assignmentChanged, becameVisible })) requestRefresh();
  };

  return {
    async mount(nextRoot, initialContext) {
      root = nextRoot;
      ui = buildShell(root);
      canvasView = createView(ui, {
        onSelect: (id) => select(id),
        onResize: () => syncOverlayLayout(),
      });
      ui.root.addEventListener("click", onClick);
      ui.root.addEventListener("keydown", onKey);
      ui.viewport.addEventListener("focusin", onFocusIn);
      resourceSubscription = host.onData(RESOURCE_UPDATE_STREAM, (payload) => {
        if (!resourceRevision(payload)) {
          console.warn("attack_path.resource_update_invalid");
          return;
        }
        requestRefresh();
      });
      updateContext(initialContext);
      console.debug("attack_path.mount");
    },
    async update(nextContext) {
      updateContext(nextContext);
    },
    async dispose() {
      disposed = true;
      requestGeneration += 1;
      clearRefreshRetry();
      canvasView?.dispose();
      resourceSubscription?.dispose();
      root?.replaceChildren();
      console.debug("attack_path.dispose");
    },
  };
}

export function activate(host) {
  return createController(host);
}

// 渲染测试页的宿主桩，只供 tests/frontend-ui/run.mjs 使用。
// 加载真实前端 com.xsec.desktop/frontend/index.js，按 Desktop 的方式推送 --xsec-* 主题 token，
// 按场景挂载（完整图、空图、读取失败、未绑定任务），并通过 window.__attackPath 把检查结果交给运行器。
import { activate } from "/frontend/index.js";

const TOLERANCE = 1;
const CONTEXT = { visible: true, workspace: { binding: { assignmentId: "assignment-ui-test" } } };
const UNBOUND_CONTEXT = { visible: true, workspace: { binding: null } };

// 颜色只用于渲染检查。分类色取值与宿主 theme.Derived.Category 的同量级取值一致。
const THEMES = {
  light: {
    accent: "#0169cc",
    "bg-hover": "#ececf0",
    "border-default": "#d9d9de",
    "border-subtle": "#ececf0",
    focus: "#0169cc",
    "on-accent": "#ffffff",
    "radius-control": "8px",
    "radius-panel": "12px",
    "window-background": "#f7f7f8",
    "content-surface": "#ffffff",
    "text-primary": "#18181b",
    "text-secondary": "#62626b",
    "text-accent": "#0169cc",
    "status-error": "#b42318",
    "status-success": "#187344",
    "status-warning": "#8a5700",
    "category-violet": "#6a4fd0",
    "category-teal": "#0b7d70",
    "category-pink": "#b0306f",
    "radius-md": "8px",
    "radius-lg": "12px",
    "font-size-base": "13px",
    "font-scale": "1.000",
    density: "comfortable",
    "color-mode": "light",
  },
  dark: {
    accent: "#5aa9ff",
    "bg-hover": "#26262b",
    "border-default": "#34343a",
    "border-subtle": "#26262b",
    focus: "#5aa9ff",
    "on-accent": "#111113",
    "radius-control": "8px",
    "radius-panel": "12px",
    "window-background": "#111113",
    "content-surface": "#19191c",
    "text-primary": "#f4f4f5",
    "text-secondary": "#a1a1aa",
    "text-accent": "#5aa9ff",
    "status-error": "#ff938a",
    "status-success": "#7ad6a0",
    "status-warning": "#e9bd70",
    "category-violet": "#a995f5",
    "category-teal": "#4fc7b4",
    "category-pink": "#e58fb6",
    "radius-md": "8px",
    "radius-lg": "12px",
    "font-size-base": "13px",
    "font-scale": "1.000",
    density: "comfortable",
    "color-mode": "dark",
  },
};

// 固定数据覆盖：根节点与四类以上节点类型、超长标题、各状态分组、预算耗尽与暂停（由子 Agent 状态原因给出）、
// 一条环（派生边 kerb→evidence 与意图链 evidence→kerb）、四类连线、带等级的发现、一个待恢复操作。
const FIXTURE = {
  nodes: [
    { id: "root", title: "内网横向移动路径验证", nodeType: "root", status: "running", priority: 9, target: "10.20.0.0/24" },
    { id: "goal", parentId: "root", title: "拿到域管理员凭据", nodeType: "goal", status: "idle", priority: 6, target: "DC01" },
    {
      id: "enum",
      parentId: "root",
      title: "枚举域内主机、服务与共享目录",
      nodeType: "intent",
      status: "completed",
      priority: 5,
      subagentId: "s-enum",
      conclusion: "发现 3 台域内服务器与 2 个可写共享",
    },
    {
      id: "kerb",
      parentId: "root",
      title: "Kerberoasting 候选账户验证（名称很长很长很长 ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789）",
      nodeType: "intent",
      status: "running",
      priority: 8,
      subagentId: "s-kerb",
      brief: "对带 SPN 的服务账户请求票据，离线校验弱口令，不触碰业务账户。",
    },
    { id: "smb", parentId: "kerb", title: "SMB 签名未启用", nodeType: "vuln", status: "completed", priority: 7 },
    { id: "evidence", parentId: "kerb", title: "导出证据并脱敏", nodeType: "fact", status: "blocked", priority: 2, subagentId: "s-evidence" },
    { id: "custom", parentId: "enum", title: "自定义状态的节点", nodeType: "hint", status: "custom_state_unbounded", subagentId: "s-custom" },
    { id: "gone", parentId: "enum", title: "未找到的共享", nodeType: "summary", status: "not-found", priority: 1 },
  ],
  subagents: [
    { id: "s-enum", role: "枚举", status: "completed", node_id: "enum" },
    { id: "s-kerb", role: "验证", status: "running", node_id: "kerb" },
    { id: "s-evidence", role: "证据", status: "waiting", node_id: "evidence", status_reason: "budget_exhausted" },
    { id: "s-custom", role: "自定义", status: "some_custom_status_that_is_very_long_and_unbounded", node_id: "custom", status_reason: "paused" },
  ],
  edges: [
    { type: "produce", fromId: "enum", toId: "kerb", label: null, createdAt: 0 },
    { type: "intent_chain", fromId: "enum", toId: "kerb", label: null, createdAt: 0 },
    { type: "prove", fromId: "smb", toId: "goal", label: null, createdAt: 0 },
    { type: "intent_chain", fromId: "evidence", toId: "kerb", label: null, createdAt: 0 },
  ],
  findingsByNode: {
    smb: [{ id: "f-1", nodeId: "smb", title: "SMB 签名未启用", severity: "high" }],
    kerb: [{ id: "f-2", nodeId: "kerb", title: "Kerberoast 可离线破解", severity: "critical" }],
    enum: [
      { id: "f-3", nodeId: "enum", title: "共享目录可写", severity: "medium" },
      { id: "f-4", nodeId: "enum", title: "服务清单", severity: "info" },
    ],
  },
  operations: [{ operationId: "op-1", operation: { type: "report_finalize" }, result: { diagnostic: "报告终结被阻断" } }],
};

const SCENARIOS = new Set(["full", "empty", "error", "unbound"]);
let current = null;

function applyTheme(name) {
  const tokens = THEMES[name];
  if (!tokens) throw new Error(`未知主题：${name}`);
  current = name;
  for (const [token, value] of Object.entries(tokens)) {
    document.documentElement.style.setProperty(`--xsec-${token}`, value);
  }
}

// 页面底色是宿主的窗口底色（--ap-canvas 取 window-background），卡片才是 content-surface。
function expectedBackground() {
  const hex = THEMES[current]["window-background"].slice(1);
  const [r, g, b] = [0, 2, 4].map((offset) => Number.parseInt(hex.slice(offset, offset + 2), 16));
  return `rgb(${r}, ${g}, ${b})`;
}

function createHost(scenario) {
  const full = scenario === "full";
  const answers = {
    "xsec.attack-path.tree.list": {
      content: [{ type: "text", text: JSON.stringify({ items: full ? FIXTURE.nodes : [] }) }],
    },
    "xsec.attack-path.subagents.list": { subagents: full ? FIXTURE.subagents : [] },
    "xsec.attack-path.operations.list": { operations: full ? FIXTURE.operations : [] },
    "xsec.attack-path.edges.list": { edges: full ? FIXTURE.edges : [] },
    "xsec.attack-path.findings.by-node": { findingsByNode: full ? FIXTURE.findingsByNode : {} },
  };
  return {
    async request(method) {
      if (!(method in answers)) throw new Error(`未预期的宿主方法：${method}`);
      if (scenario === "error" && method === "xsec.attack-path.tree.list") throw new Error("宿主连接已断开");
      return answers[method];
    },
    onData() {
      return { dispose() {} };
    },
  };
}

async function settle(root, scenario) {
  const deadline = Date.now() + 10_000;
  const ready = () =>
    scenario === "full"
      ? root.querySelector(".ap-card")
      : root.querySelector(".ap-empty-state:not([hidden])");
  while (!ready()) {
    if (Date.now() > deadline) throw new Error(`场景 ${scenario} 没有渲染完成`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  await new Promise((resolve) => requestAnimationFrame(() => resolve()));
  await new Promise((resolve) => requestAnimationFrame(() => resolve()));
}

// 只检查宿主外壳与卡片的几何关系：溢出、被挤压、纵向裁切。标题是单行省略，省略本身不算溢出。
function clippedPart(part, label) {
  const style = getComputedStyle(part);
  const lines = Number.parseInt(style.webkitLineClamp, 10);
  const maxHeight = Number.isFinite(lines) ? lines * Number.parseFloat(style.lineHeight) : Number.POSITIVE_INFINITY;
  if (part.clientHeight + TOLERANCE < Math.min(part.scrollHeight, maxHeight)) {
    return `卡片内容纵向挤压：${label}（${part.className}）`;
  }
  return null;
}

function inspect() {
  const issues = [];
  const root = document.querySelector(".ap-root");
  if (document.documentElement.scrollWidth > document.documentElement.clientWidth + TOLERANCE) {
    issues.push(`页面横向溢出：scrollWidth ${document.documentElement.scrollWidth} > ${document.documentElement.clientWidth}`);
  }
  const bar = root.querySelector(".ap-bar").getBoundingClientRect();
  for (const child of root.querySelector(".ap-bar").children) {
    const box = child.getBoundingClientRect();
    if (box.left < bar.left - TOLERANCE || box.right > bar.right + TOLERANCE) {
      issues.push(`标题栏元素超出栏宽：${child.className || child.tagName}`);
    }
  }
  const stage = root.querySelector(".ap-stage").getBoundingClientRect();
  for (const panel of root.querySelectorAll(".ap-legend, .ap-minimap, .ap-drawer[data-open=true]")) {
    if (panel.hidden || panel.closest("[hidden]")) continue;
    const box = panel.getBoundingClientRect();
    if (box.left < stage.left - TOLERANCE || box.right > stage.right + TOLERANCE || box.bottom > stage.bottom + TOLERANCE) {
      issues.push(`面板超出画布区：${panel.className}`);
    }
  }
  const cards = [...root.querySelectorAll(".ap-card")];
  for (const card of cards) {
    const label = card.getAttribute("aria-label");
    const box = card.getBoundingClientRect();
    for (const child of card.querySelectorAll(":scope > *")) {
      if (getComputedStyle(child).display === "none") continue;
      const childBox = child.getBoundingClientRect();
      if (childBox.left < box.left - TOLERANCE || childBox.right > box.right + TOLERANCE) {
        issues.push(`卡片同行元素超出卡片：${label}`);
      }
    }
    for (const part of card.querySelectorAll(":scope > .ap-card-head, :scope > .ap-title, :scope > .ap-brief, :scope > .ap-foot")) {
      if (getComputedStyle(part).display === "none") continue;
      // 标题是单行省略（text-overflow），省略时 scrollWidth 大于 clientWidth 是预期的，只检查纵向裁切。
      const ellipsized = part.classList.contains("ap-title");
      if (!ellipsized && part.scrollWidth > part.clientWidth + TOLERANCE) {
        issues.push(`卡片同行元素横向溢出：${label}（${part.className}）`);
      }
      const clipped = clippedPart(part, label);
      if (clipped) issues.push(clipped);
    }
  }
  return {
    issues,
    cardCount: cards.length,
    backgroundColor: getComputedStyle(root).backgroundColor,
    expectedBackground: expectedBackground(),
  };
}

window.__attackPathRun = new URLSearchParams(location.search).get("run");
window.__attackPath = {
  async start(name, scenario = "full") {
    if (!SCENARIOS.has(scenario)) throw new Error(`未知场景：${scenario}`);
    applyTheme(name);
    const root = document.getElementById("root");
    const controller = activate(createHost(scenario));
    await controller.mount(root, scenario === "unbound" ? UNBOUND_CONTEXT : CONTEXT);
    await settle(root, scenario);
  },
  inspect,
};

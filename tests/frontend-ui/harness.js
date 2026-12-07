// 渲染测试页的宿主桩，只供 tests/frontend-ui/run.mjs 使用。
// 加载真实前端 com.xsec.desktop/frontend/index.js，按 Desktop 的方式推送 --xsec-* 主题 token，
// 用固定数据挂载，并通过 window.__attackPath.inspect() 把布局检查结果交给运行器。
import { activate } from "/frontend/index.js";

const TOLERANCE = 1;
const CONTEXT = { visible: true, workspace: { binding: { assignmentId: "assignment-ui-test" } } };

// 颜色只用于渲染检查，取值与 Desktop 默认主题同量级，不代表真实的主题定义。
const THEMES = {
  light: {
    "window-background": "#f7f7f8",
    "content-surface": "#ffffff",
    "text-primary": "#18181b",
    "text-secondary": "#62626b",
    "text-accent": "#0169cc",
    "status-error": "#b42318",
    "status-success": "#187344",
    "status-warning": "#8a5700",
    "radius-md": "8px",
    "radius-lg": "12px",
    "font-size-base": "13px",
    "font-scale": "1.000",
    density: "comfortable",
    "color-mode": "light",
  },
  dark: {
    "window-background": "#111113",
    "content-surface": "#19191c",
    "text-primary": "#f4f4f5",
    "text-secondary": "#a1a1aa",
    "text-accent": "#5aa9ff",
    "status-error": "#ff938a",
    "status-success": "#7ad6a0",
    "status-warning": "#e9bd70",
    "radius-md": "8px",
    "radius-lg": "12px",
    "font-size-base": "13px",
    "font-scale": "1.000",
    density: "comfortable",
    "color-mode": "dark",
  },
};

// 固定数据覆盖：根节点、四种节点类型、超长标题、等待权限、未知子 Agent 状态、一个待恢复操作。
const FIXTURE = {
  nodes: [
    { id: "root", title: "内网横向移动路径验证", kind: "task", status: "running" },
    { id: "enum", parentId: "root", title: "枚举域内主机、服务与共享目录", kind: "action", status: "completed", subagentId: "s-enum" },
    {
      id: "kerb",
      parentId: "root",
      title: "Kerberoasting 候选账户验证（名称很长很长很长 ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789）",
      kind: "action",
      status: "running",
      subagentId: "s-kerb",
    },
    { id: "smb", parentId: "kerb", title: "SMB 签名未启用", kind: "finding", status: "vuln" },
    { id: "evidence", parentId: "kerb", title: "导出证据并脱敏", kind: "action", status: "waiting_permission", subagentId: "s-evidence" },
    { id: "custom", parentId: "enum", title: "自定义状态的节点", kind: "action", status: "pending", subagentId: "s-custom" },
  ],
  subagents: [
    { id: "s-enum", role: "枚举", status: "completed", node_id: "enum" },
    { id: "s-kerb", role: "验证", status: "running", node_id: "kerb" },
    {
      id: "s-evidence",
      role: "证据",
      status: "waiting_permission",
      node_id: "evidence",
      status_reason: "等待 Host 权限确认后才能读取凭据文件",
    },
    { id: "s-custom", role: "自定义", status: "some_custom_status_that_is_very_long_and_unbounded", node_id: "custom" },
  ],
  operations: [{ operationId: "op-1", operation: { type: "report_finalize" }, result: { diagnostic: "报告终结被阻断" } }],
};

let current = null;

function applyTheme(name) {
  const tokens = THEMES[name];
  if (!tokens) throw new Error(`未知主题：${name}`);
  current = name;
  for (const [token, value] of Object.entries(tokens)) {
    document.documentElement.style.setProperty(`--xsec-${token}`, value);
  }
}

function expectedBackground() {
  const hex = THEMES[current]["content-surface"].slice(1);
  const [r, g, b] = [0, 2, 4].map((offset) => Number.parseInt(hex.slice(offset, offset + 2), 16));
  return `rgb(${r}, ${g}, ${b})`;
}

function createHost() {
  const answers = {
    "xsec.attack-path.tree.list": { content: [{ type: "text", text: JSON.stringify({ items: FIXTURE.nodes }) }] },
    "xsec.attack-path.subagents.list": { subagents: FIXTURE.subagents },
    "xsec.attack-path.operations.list": { operations: FIXTURE.operations },
  };
  return {
    async request(method) {
      if (!(method in answers)) throw new Error(`未预期的宿主方法：${method}`);
      return answers[method];
    },
    onData() {
      return { dispose() {} };
    },
  };
}

async function waitForNodes(root) {
  const deadline = Date.now() + 10_000;
  while (!root.querySelector(".ap-node")) {
    if (Date.now() > deadline) throw new Error("攻击路径节点没有渲染");
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

function nextFrame() {
  return new Promise((resolve) => requestAnimationFrame(() => resolve()));
}

function inspect() {
  const issues = [];
  const root = document.querySelector(".ap-root");
  const viewport = document.documentElement.clientWidth;
  if (document.documentElement.scrollWidth > viewport + TOLERANCE) {
    issues.push(`页面横向溢出：scrollWidth ${document.documentElement.scrollWidth} > ${viewport}`);
  }
  const head = root.querySelector(".ap-head");
  const headBox = head.getBoundingClientRect();
  for (const child of head.children) {
    const box = child.getBoundingClientRect();
    if (box.left < headBox.left - TOLERANCE || box.right > headBox.right + TOLERANCE) {
      issues.push(`标题栏元素超出栏宽：${child.className}`);
    }
  }
  const title = root.querySelector(".ap-title");
  if (title.getBoundingClientRect().width + TOLERANCE < title.scrollWidth) issues.push("标题被挤压");
  // 顶栏「任务」计数应等于根节点的直接子节点数，根节点本身不计入。
  const rootId = FIXTURE.nodes.find((node) => !node.parentId).id;
  const expectedTasks = FIXTURE.nodes.filter((node) => node.parentId === rootId).length;
  const taskBadge = root.querySelector(".ap-legend .ap-badge.task")?.textContent;
  if (taskBadge !== `任务 ${expectedTasks}`) {
    issues.push(`顶栏任务计数应为 ${expectedTasks}（不含根节点），实际为 ${taskBadge ?? "缺失"}`);
  }
  for (const strip of root.querySelectorAll(".ap-strip.show")) {
    const box = strip.getBoundingClientRect();
    for (const child of strip.querySelectorAll(":scope > *")) {
      const childBox = child.getBoundingClientRect();
      if (childBox.left < box.left - TOLERANCE || childBox.right > box.right + TOLERANCE) {
        issues.push(`提示条元素超出栏宽：${child.className}`);
      }
    }
  }
  const nodes = [...root.querySelectorAll(".ap-node")];
  for (const node of nodes) {
    const label = node.getAttribute("aria-label");
    const box = node.getBoundingClientRect();
    const top = [...node.querySelectorAll(".ap-node-top > *")];
    for (const element of top) {
      const elementBox = element.getBoundingClientRect();
      if (elementBox.left < box.left - TOLERANCE || elementBox.right > box.right + TOLERANCE) {
        issues.push(`节点同行信息超出节点：${label}`);
      }
    }
    if (top.length === 2 && top[0].getBoundingClientRect().right > top[1].getBoundingClientRect().left + TOLERANCE) {
      issues.push(`节点同行信息重叠：${label}`);
    }
    const nodeTitle = node.querySelector(".ap-node-title");
    if (nodeTitle.scrollWidth > nodeTitle.clientWidth + TOLERANCE) issues.push(`节点标题横向溢出：${label}`);
    if (node.scrollWidth > node.clientWidth + TOLERANCE) issues.push(`节点横向溢出：${label}`);
    if (node.scrollHeight > node.clientHeight + TOLERANCE) issues.push(`节点纵向溢出：${label}`);
    // 子元素被 flex 压缩时不会溢出节点，而是被裁切；这里比较盒高与内容高（多行标题只比较可见行数）。
    for (const part of node.querySelectorAll(":scope > .ap-node-top, :scope > .ap-node-title, :scope > .ap-node-foot")) {
      const style = getComputedStyle(part);
      const clamp = Number.parseInt(style.webkitLineClamp, 10);
      const maxHeight = Number.isFinite(clamp) ? clamp * Number.parseFloat(style.lineHeight) : Number.POSITIVE_INFINITY;
      if (part.clientHeight + TOLERANCE < Math.min(part.scrollHeight, maxHeight)) {
        issues.push(`节点内容纵向挤压：${label}（${part.className}）`);
      }
    }
  }
  return {
    issues,
    nodeCount: nodes.length,
    backgroundColor: getComputedStyle(root).backgroundColor,
    expectedBackground: expectedBackground(),
  };
}

window.__attackPathRun = new URLSearchParams(location.search).get("run");
window.__attackPath = {
  async start(name) {
    applyTheme(name);
    const root = document.getElementById("root");
    const controller = activate(createHost());
    await controller.mount(root, CONTEXT);
    await waitForNodes(root);
    await nextFrame();
    await nextFrame();
  },
  inspect,
};

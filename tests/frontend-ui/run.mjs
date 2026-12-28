#!/usr/bin/env node
// 无头 Chrome 渲染与交互检查。
// 矩阵：亮色 / 暗色 × 1440 / 880 / 560 / 320 px（减少动态效果）；亮色 / 暗色的高对比（1440 px）；
// 空图、读取失败、未绑定任务三种空态；边与发现读取失败时退回派生边；切换任务后不残留旧内容；
// 减少动态效果以宿主令牌 --xsec-reduced-motion 为准；亮色 / 暗色的交互自测（滚轮平移、Ctrl+滚轮以指针缩放、
// Safari 捏合、拖拽惯性、点击选中与抽屉、Esc 关闭、小地图定位、缩放按钮、适应窗口）。
// 用法：node tests/frontend-ui/run.mjs [--screenshots <目录>]
// Chrome 从 CHROME_BIN 读取，否则依次查找 /usr/bin/google-chrome 等系统路径（ubuntu-24.04 镜像预装）。
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const frontendFile = resolve(here, "..", "..", "com.xsec.desktop", "frontend", "index.js");
const THEMES = ["light", "dark"];
const WIDTHS = [1440, 880, 560, 320];
const SCENARIO_TITLES = {
  unbound: "攻击路径尚未绑定任务",
  empty: "暂无攻击路径节点",
  error: "攻击路径暂时不可用",
};
const VIEW_HEIGHT = 720;
const CHROME_CANDIDATES = [
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
];
const CONTENT_TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8" };
const ROUTES = {
  "/page.html": join(here, "page.html"),
  "/harness.js": join(here, "harness.js"),
  "/frontend/index.js": frontendFile,
};

const delay = (ms) => new Promise((resolveDelay) => setTimeout(resolveDelay, ms));
const q = (value) => JSON.stringify(value);

function findChrome() {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN;
  return CHROME_CANDIDATES.find((candidate) => existsSync(candidate)) ?? null;
}

function startServer() {
  const server = createServer((request, response) => {
    const file = ROUTES[new URL(request.url, "http://127.0.0.1").pathname];
    if (!file) {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(200, {
      "content-type": CONTENT_TYPES[extname(file)] ?? "application/octet-stream",
      "cache-control": "no-store",
    });
    response.end(readFileSync(file));
  });
  return new Promise((resolveServer) => server.listen(0, "127.0.0.1", () => resolveServer(server)));
}

async function launchChrome(chromePath, profileDir) {
  let spawnError = null;
  const child = spawn(
    chromePath,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--no-first-run",
      "--no-default-browser-check",
      "--remote-debugging-port=0",
      "--remote-allow-origins=*",
      `--user-data-dir=${profileDir}`,
      "about:blank",
    ],
    { stdio: "ignore" },
  );
  child.on("error", (error) => {
    spawnError = error;
  });
  const portFile = join(profileDir, "DevToolsActivePort");
  const deadline = Date.now() + 20_000;
  while (!existsSync(portFile)) {
    if (spawnError) throw new Error(`无法启动 Chrome（${chromePath}）：${spawnError.message}`);
    if (Date.now() > deadline) {
      child.kill();
      throw new Error(`Chrome 没有在 20 秒内打开 DevTools 端口：${chromePath}`);
    }
    await delay(100);
  }
  return { child, port: readFileSync(portFile, "utf8").split("\n")[0].trim() };
}

async function pageSocketUrl(port) {
  const deadline = Date.now() + 10_000;
  for (;;) {
    try {
      const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      const page = targets.find((target) => target.type === "page");
      if (page) return page.webSocketDebuggerUrl;
    } catch {
      // Chrome 可能还没有开始监听，下面的循环会重试。
    }
    if (Date.now() > deadline) throw new Error("Chrome 没有可用的页面目标");
    await delay(100);
  }
}

function connectCdp(url) {
  const socket = new WebSocket(url);
  const pending = new Map();
  const listeners = [];
  let nextId = 1;
  socket.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (message.id !== undefined && pending.has(message.id)) {
      const { resolve, reject } = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) reject(new Error(message.error.message));
      else resolve(message.result);
      return;
    }
    for (const listener of listeners) listener(message);
  });
  return new Promise((resolveConnect, rejectConnect) => {
    socket.addEventListener("open", () =>
      resolveConnect({
        send(method, params = {}) {
          const id = nextId;
          nextId += 1;
          return new Promise((resolve, reject) => {
            pending.set(id, { resolve, reject });
            socket.send(JSON.stringify({ id, method, params }));
          });
        },
        onEvent(listener) {
          listeners.push(listener);
        },
        close() {
          socket.close();
        },
      }),
    );
    socket.addEventListener("error", () => rejectConnect(new Error("无法连接 Chrome DevTools")));
  });
}

async function evaluate(cdp, expression) {
  const { result, exceptionDetails } = await cdp.send("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
  return result.value;
}

async function waitUntil(cdp, expression, what) {
  const deadline = Date.now() + 10_000;
  while (!(await evaluate(cdp, expression))) {
    if (Date.now() > deadline) throw new Error(`等待超时：${what}`);
    await delay(100);
  }
}

// 画布状态：translate/scale 来自计算后的 transform；vx/vy 是视口左上角，用于把指针换算到布局坐标。
const CANVAS_STATE = `(() => {
  const m = new DOMMatrixReadOnly(getComputedStyle(document.querySelector(".ap-canvas")).transform);
  const v = document.querySelector(".ap-viewport").getBoundingClientRect();
  return {
    x: m.e,
    y: m.f,
    scale: m.a,
    vx: v.left,
    vy: v.top,
    zoom: Number.parseInt(document.querySelector(".ap-zoom-label").textContent, 10),
    drawer: document.querySelector(".ap-drawer").dataset.open,
    selected: document.querySelector(".ap-card[aria-pressed=true]")?.dataset.id ?? null,
  };
})()`;

const cardCenter = (id) => `(() => {
  const r = document.querySelector(${q(`.ap-card[data-id="${id}"]`)}).getBoundingClientRect();
  return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
})()`;

async function clickAt(cdp, x, y) {
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y, button: "none", buttons: 0 });
  await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: 1 });
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", buttons: 0, clickCount: 1 });
}

function wheel(cdp, x, y, deltaY, modifiers = 0) {
  return cdp.send("Input.dispatchMouseEvent", { type: "mouseWheel", x, y, deltaX: 0, deltaY, modifiers });
}

async function shoot(cdp, file) {
  const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
  writeFileSync(file, Buffer.from(shot.data, "base64"));
}

async function main() {
  const flag = process.argv.indexOf("--screenshots");
  if (flag !== -1 && !process.argv[flag + 1]) throw new Error("--screenshots 需要一个目录");
  const shotDir = flag === -1 ? null : resolve(process.argv[flag + 1]);
  const chromePath = findChrome();
  if (!chromePath) throw new Error("没有找到 Chrome：请设置 CHROME_BIN");
  if (shotDir) mkdirSync(shotDir, { recursive: true });

  const server = await startServer();
  const base = `http://127.0.0.1:${server.address().port}`;
  const profileDir = mkdtempSync(join(tmpdir(), "attack-path-ui-"));
  const failures = [];
  let chrome = null;
  let cdp = null;
  try {
    chrome = await launchChrome(chromePath, profileDir);
    cdp = await connectCdp(await pageSocketUrl(chrome.port));
    const consoleErrors = [];
    cdp.onEvent((message) => {
      if (message.method === "Runtime.exceptionThrown") {
        const details = message.params.exceptionDetails;
        consoleErrors.push(details.exception?.description ?? details.text);
      }
      if (message.method === "Runtime.consoleAPICalled" && message.params.type === "error") {
        consoleErrors.push(message.params.args.map((arg) => arg.value ?? arg.description).join(" "));
      }
    });
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");

    let run = 0;
    const open = async (theme, { width = 1440, motion = "reduce", contrast = null } = {}) => {
      run += 1;
      consoleErrors.length = 0;
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: VIEW_HEIGHT, deviceScaleFactor: 1, mobile: false });
      const features = [
        { name: "prefers-color-scheme", value: theme },
        { name: "prefers-reduced-motion", value: motion },
      ];
      if (contrast) features.push({ name: "prefers-contrast", value: contrast });
      await cdp.send("Emulation.setEmulatedMedia", { media: "screen", features });
      await cdp.send("Page.navigate", { url: `${base}/page.html?run=${run}` });
      await waitUntil(cdp, `window.__attackPathRun === ${q(String(run))}`, `${theme} 页面加载`);
    };
    const finish = (label, problems, detail = "") => {
      for (const problem of problems) failures.push(`${label}: ${problem}`);
      console.log(`${problems.length === 0 ? "ok  " : "FAIL"} ${label}${detail ? `（${detail}）` : ""}`);
    };
    // allowed：该场景预期会出现的控制台错误（例如读取失败场景必然记录 attack_path.load.failed）。
    const consoleProblems = (allowed = []) =>
      consoleErrors
        .filter((text) => !allowed.some((name) => text.includes(name)))
        .map((text) => `控制台错误：${text}`);

    // 完整图的几何与主题检查。
    const checkFull = async (theme, { width, contrast = null }) => {
      const label = contrast ? `${theme} ${width}px 高对比` : `${theme} ${width}px`;
      await open(theme, { width, contrast });
      const result = await evaluate(
        cdp,
        `window.__attackPath.start(${q(theme)}).then(() => window.__attackPath.inspect())`,
      );
      const problems = [...result.issues, ...consoleProblems()];
      if (result.backgroundColor !== result.expectedBackground) {
        problems.push(`背景没有跟随宿主主题：${result.backgroundColor}，应为 ${result.expectedBackground}`);
      }
      if (result.cardCount === 0) problems.push("没有渲染卡片");
      if (shotDir) await shoot(cdp, join(shotDir, contrast ? `${theme}-contrast-${width}.png` : `${theme}-${width}.png`));
      finish(label, problems, `卡片 ${result.cardCount}`);
    };

    for (const theme of THEMES) {
      for (const width of WIDTHS) await checkFull(theme, { width });
      await checkFull(theme, { width: 1440, contrast: "more" });
    }

    for (const [scenario, title] of Object.entries(SCENARIO_TITLES)) {
      for (const theme of THEMES) {
        const label = `${theme} 1440px ${scenario}`;
        await open(theme);
        const result = await evaluate(
          cdp,
          `window.__attackPath.start(${q(theme)}, ${q(scenario)}).then(() => ({
            ...window.__attackPath.inspect(),
            emptyTitle: document.querySelector(".ap-empty-state strong")?.textContent ?? null,
            emptyVisible: !document.querySelector(".ap-empty-state").hidden,
            legendHidden: document.querySelector(".ap-legend").hidden,
            minimapHidden: document.querySelector(".ap-minimap").hidden,
          }))`,
        );
        // 无图时点「适应窗口」不应抛错（fit 在 model 为空时直接解构）。
        await evaluate(cdp, `document.querySelector('[data-act="fit"]').click()`);
        await delay(50);
        const problems = [
          ...result.issues,
          ...consoleProblems(scenario === "error" ? ["attack_path.load.failed"] : []),
        ];
        if (result.cardCount !== 0) problems.push(`空态不应渲染卡片：${result.cardCount}`);
        if (result.emptyTitle !== title) problems.push(`空态标题应为「${title}」，实际为 ${result.emptyTitle}`);
        if (!result.emptyVisible) problems.push("空态没有显示");
        if (!result.legendHidden || !result.minimapHidden) problems.push("空态不应显示图例或小地图");
        finish(label, problems);
      }
    }

    // 图的状态快照：卡片 id、边类型、边标签、可见的严重度徽标数、整棵树的文字。
    const FIXTURE_IDS = ["custom", "enum", "evidence", "goal", "gone", "kerb", "root", "smb"];
    const GRAPH_STATE = `(() => {
      const root = document.querySelector(".ap-root");
      return {
        cards: [...root.querySelectorAll(".ap-card")].map((card) => card.dataset.id).sort(),
        edges: [...root.querySelectorAll("path.ap-edge")].map((edge) => edge.dataset.type).sort(),
        labels: [...root.querySelectorAll("text.ap-edge-label")].map((label) => label.textContent),
        severities: [...root.querySelectorAll(".ap-card .ap-sev")].filter((badge) => !badge.hidden).length,
        text: root.textContent,
      };
    })()`;

    // 边与发现读取失败（旧宿主没有这两个方法）：节点照常显示，结构边按 parentId 退回派生，不画默认类型名，没有严重度徽标。
    for (const theme of THEMES) {
      const label = `${theme} 1440px 边与发现读取失败`;
      await open(theme);
      const graph = await evaluate(
        cdp,
        `window.__attackPath.start(${q(theme)}, "edges-fail").then(() => ${GRAPH_STATE})`,
      );
      const problems = [...consoleProblems()];
      if (graph.cards.join() !== FIXTURE_IDS.join()) {
        problems.push(`卡片应为 ${FIXTURE_IDS.join("、")}，实际 ${graph.cards.join("、")}`);
      }
      if (graph.edges.length !== 7 || graph.edges.some((type) => type !== "derive")) {
        problems.push(`应只退回 7 条派生边，实际 ${graph.edges.length} 条：${graph.edges.join("、") || "无"}`);
      }
      if (graph.labels.some((text) => text !== "")) {
        problems.push(`派生边不应画默认类型名，实际标签：${graph.labels.join("、")}`);
      }
      if (graph.severities !== 0) problems.push(`没有发现时不应显示严重度徽标：${graph.severities}`);
      finish(label, problems, `派生边 ${graph.edges.length}`);
    }

    // 操作读取失败（旧宿主没有 operations.list）：节点、边与发现照常显示，只缺操作数据，操作条隐藏，不显示「攻击路径暂时不可用」。
    for (const theme of THEMES) {
      const label = `${theme} 1440px 操作读取失败`;
      await open(theme);
      const graph = await evaluate(
        cdp,
        `window.__attackPath.start(${q(theme)}, "ops-fail").then(() => ({
          ...${GRAPH_STATE},
          opsHidden: document.querySelector(".ap-ops").hidden,
          emptyVisible: !document.querySelector(".ap-empty-state").hidden,
        }))`,
      );
      const problems = [...consoleProblems()];
      if (graph.cards.join() !== FIXTURE_IDS.join()) {
        problems.push(`卡片应为 ${FIXTURE_IDS.join("、")}，实际 ${graph.cards.join("、")}`);
      }
      if (graph.edges.length !== 11) problems.push(`应画出全部 11 条边，实际 ${graph.edges.length} 条`);
      if (!graph.opsHidden) problems.push("没有操作数据时不应显示操作条");
      if (graph.emptyVisible) problems.push("只是操作读取失败，不应显示空态「攻击路径暂时不可用」");
      finish(label, problems, `卡片 ${graph.cards.length}，边 ${graph.edges.length}`);
    }

    // 切换任务：加载期间旧卡片、旧边与旧徽标必须已经移除；切换完成后只剩新任务的内容；切到未绑定任务后空态干净。
    for (const theme of THEMES) {
      const label = `${theme} 1440px 切换任务不残留`;
      await open(theme);
      const before = await evaluate(cdp, `window.__attackPath.start(${q(theme)}).then(() => ${GRAPH_STATE})`);
      const problems = [];
      if (
        before.cards.length !== FIXTURE_IDS.length ||
        before.edges.length !== 11 ||
        before.severities === 0 ||
        !before.labels.includes("凭据复用")
      ) {
        problems.push(`切换前应为完整图：卡片 ${before.cards.length}、边 ${before.edges.length}、徽标 ${before.severities}`);
      }
      await evaluate(cdp, "window.__attackPath.hold()");
      await evaluate(cdp, 'void window.__attackPath.switchTo("other")');
      const pending = await evaluate(cdp, GRAPH_STATE);
      if (pending.cards.length !== 0 || pending.edges.length !== 0 || pending.severities !== 0 || pending.text.includes("SMB 签名未启用")) {
        problems.push(`加载期间残留旧内容：卡片 ${pending.cards.length}、边 ${pending.edges.length}、徽标 ${pending.severities}`);
      }
      await evaluate(cdp, "window.__attackPath.release()");
      await waitUntil(cdp, `(${GRAPH_STATE}).cards.join() === "b-leaf,b-root"`, `${theme} 切换到另一任务`);
      const after = await evaluate(cdp, GRAPH_STATE);
      if (after.edges.join() !== "derive") problems.push(`另一任务应只有 1 条派生边，实际：${after.edges.join("、") || "无"}`);
      if (after.severities !== 1) problems.push(`另一任务应只有 b-leaf 的 1 个徽标，实际 ${after.severities}`);
      if (/SMB 签名未启用|拿到域管理员凭据|凭据复用/.test(after.text)) problems.push("切换后仍能看到旧任务的标题或标签");
      const unbound = await evaluate(
        cdp,
        `window.__attackPath.switchTo("unbound").then(() => {
          document.querySelector('[data-act="fit"]').click();
          return {
            ...(${GRAPH_STATE}),
            emptyTitle: document.querySelector(".ap-empty-state strong")?.textContent ?? null,
            legendHidden: document.querySelector(".ap-legend").hidden,
            minimapHidden: document.querySelector(".ap-minimap").hidden,
          };
        })`,
      );
      if (unbound.cards.length !== 0 || unbound.edges.length !== 0 || unbound.severities !== 0 || /另一个任务|凭据复用/.test(unbound.text)) {
        problems.push(`切到未绑定任务后仍残留内容：卡片 ${unbound.cards.length}、边 ${unbound.edges.length}、徽标 ${unbound.severities}`);
      }
      if (unbound.emptyTitle !== SCENARIO_TITLES.unbound) {
        problems.push(`空态标题应为「${SCENARIO_TITLES.unbound}」，实际为 ${unbound.emptyTitle}`);
      }
      if (!unbound.legendHidden || !unbound.minimapHidden) problems.push("空态不应显示图例或小地图");
      finish(label, [...problems, ...consoleProblems()]);
    }

    // 减少动态效果以宿主令牌为准：令牌为 false 时，即使系统要求减少动态效果，缩放仍做补间；
    // 令牌为 true 时，即使系统没有要求，缩放直接到终点。
    const ZOOM_IN_NOW = `(() => {
      const scaleOf = () => new DOMMatrixReadOnly(getComputedStyle(document.querySelector(".ap-canvas")).transform).a;
      const before = scaleOf();
      document.querySelector('[data-act="zoom-in"]').click();
      return { before, immediate: scaleOf() };
    })()`;
    for (const theme of THEMES) {
      const label = `${theme} 1440px 减少动态效果读取宿主令牌`;
      await open(theme, { motion: "reduce" });
      await evaluate(cdp, `window.__attackPath.start(${q(theme)})`);
      const problems = [];
      await evaluate(cdp, 'document.documentElement.style.setProperty("--xsec-reduced-motion", "false")');
      const animated = await evaluate(cdp, ZOOM_IN_NOW);
      await delay(400);
      const animatedEnd = (await evaluate(cdp, CANVAS_STATE)).scale;
      if (animated.immediate !== animated.before || animatedEnd <= animated.before) {
        problems.push(`令牌为 false 时应补间：${animated.before} → 即时 ${animated.immediate} → 终点 ${animatedEnd}`);
      }
      await cdp.send("Emulation.setEmulatedMedia", {
        media: "screen",
        features: [
          { name: "prefers-color-scheme", value: theme },
          { name: "prefers-reduced-motion", value: "no-preference" },
        ],
      });
      await evaluate(cdp, 'document.documentElement.style.setProperty("--xsec-reduced-motion", "true")');
      const reduced = await evaluate(cdp, ZOOM_IN_NOW);
      if (reduced.immediate <= reduced.before) {
        problems.push(`令牌为 true 时应直接到终点：${reduced.before} → 即时 ${reduced.immediate}`);
      }
      finish(label, [...problems, ...consoleProblems()]);
    }

    for (const theme of THEMES) {
      const label = `${theme} 1440px 交互`;
      await open(theme, { motion: "no-preference" });
      await evaluate(cdp, `window.__attackPath.start(${q(theme)})`);
      const problems = [];
      const check = (ok, message) => {
        if (!ok) problems.push(message);
        console.log(`    ${ok ? "ok  " : "FAIL"} ${message}`);
      };

      const plainStart = await evaluate(cdp, CANVAS_STATE);
      await wheel(cdp, 400, 300, 120);
      await delay(60);
      const plainEnd = await evaluate(cdp, CANVAS_STATE);
      check(
        Math.abs(plainEnd.y - (plainStart.y - 120)) < 2 && Math.abs(plainEnd.scale - plainStart.scale) < 1e-6,
        `滚轮纵向平移（${plainStart.y.toFixed(1)} → ${plainEnd.y.toFixed(1)}）`,
      );

      const px = 500;
      const py = 320;
      const zoomStart = await evaluate(cdp, CANVAS_STATE);
      await wheel(cdp, px, py, -100, 2);
      await delay(60);
      const zoomEnd = await evaluate(cdp, CANVAS_STATE);
      const anchor = (s) => [(px - s.vx - s.x) / s.scale, (py - s.vy - s.y) / s.scale];
      const [a0, a1] = anchor(zoomStart);
      const [b0, b1] = anchor(zoomEnd);
      check(
        zoomEnd.scale > zoomStart.scale && Math.hypot(b0 - a0, b1 - a1) < 1.5,
        `Ctrl+滚轮以指针为焦点缩放（${zoomStart.scale.toFixed(3)} → ${zoomEnd.scale.toFixed(3)}）`,
      );

      await evaluate(cdp, `document.querySelector('[data-act="fit"]').click()`);
      await delay(400);
      await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: 300, y: 300, button: "left", buttons: 1, clickCount: 1 });
      for (let step = 1; step <= 6; step += 1) {
        await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 300 + step * 30, y: 300, button: "left", buttons: 1 });
        await delay(16);
      }
      await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: 480, y: 300, button: "left", buttons: 0, clickCount: 1 });
      const released = await evaluate(cdp, CANVAS_STATE);
      await delay(250);
      const coasted = await evaluate(cdp, CANVAS_STATE);
      check(coasted.x - released.x > 5, `拖拽松开后惯性继续滑行（${released.x.toFixed(1)} → ${coasted.x.toFixed(1)}）`);

      await evaluate(cdp, `document.querySelector('[data-act="fit"]').click()`);
      await delay(400);
      const fitted = await evaluate(
        cdp,
        `(() => {
          const v = document.querySelector(".ap-viewport").getBoundingClientRect();
          return [...document.querySelectorAll(".ap-card")].every((card) => {
            const r = card.getBoundingClientRect();
            return r.left >= v.left - 2 && r.right <= v.right + 2 && r.top >= v.top - 2 && r.bottom <= v.bottom + 2;
          });
        })()`,
      );
      check(fitted, "适应窗口后所有卡片都在视口内");

      // Safari 捏合：gesture 事件的 scale 是累计值，按增量缩放并以指针为焦点，且阻止页面自身的缩放（dispatchEvent 返回 false）。
      // Chrome 不派发 gesture 事件，这里用带 scale 的合成事件驱动。
      await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: px, y: py, button: "none", buttons: 0 });
      const pinchStart = await evaluate(cdp, CANVAS_STATE);
      const gesture = (type, scale) =>
        evaluate(
          cdp,
          `(() => {
            const event = new Event(${q(type)}, { bubbles: true, cancelable: true });
            Object.defineProperty(event, "scale", { value: ${scale} });
            return document.querySelector(".ap-viewport").dispatchEvent(event);
          })()`,
        );
      const cancelled = [
        !(await gesture("gesturestart", 1)),
        !(await gesture("gesturechange", 1.5)),
        !(await gesture("gesturechange", 1.2)),
        !(await gesture("gestureend", 1.2)),
      ];
      await delay(60);
      const pinchEnd = await evaluate(cdp, CANVAS_STATE);
      const [g0, g1] = anchor(pinchStart);
      const [h0, h1] = anchor(pinchEnd);
      check(
        cancelled.every(Boolean) &&
          Math.abs(pinchEnd.scale / pinchStart.scale - 1.2) < 1e-3 &&
          Math.hypot(h0 - g0, h1 - g1) < 1.5,
        `Safari 捏合以累计 scale 的增量缩放并以指针为焦点（${pinchStart.scale.toFixed(3)} → ${pinchEnd.scale.toFixed(3)}），阻止页面缩放`,
      );

      // 无效的 scale（0、NaN）既不缩放，也不写入基准值：随后的 0.9 仍相对手势开始时的 1 缩放。
      const invalidStart = await evaluate(cdp, CANVAS_STATE);
      const invalidCancelled = [
        !(await gesture("gesturestart", 1)),
        !(await gesture("gesturechange", 0)),
        !(await gesture("gesturechange", Number.NaN)),
        !(await gesture("gesturechange", 0.9)),
        !(await gesture("gestureend", 0.9)),
      ];
      await delay(60);
      const invalidEnd = await evaluate(cdp, CANVAS_STATE);
      check(
        invalidCancelled.every(Boolean) && Math.abs(invalidEnd.scale / invalidStart.scale - 0.9) < 1e-3,
        `无效 scale（0、NaN）不缩放也不污染基准值，之后的 0.9 按 1 → 0.9 缩放（${invalidStart.scale.toFixed(3)} → ${invalidEnd.scale.toFixed(3)}）`,
      );

      const center = await evaluate(cdp, cardCenter("root"));
      await clickAt(cdp, center.x, center.y);
      await delay(350);
      const selected = await evaluate(cdp, CANVAS_STATE);
      check(selected.drawer === "true" && selected.selected === "root", "单击卡片选中并打开抽屉");
      if (shotDir) await shoot(cdp, join(shotDir, `${theme}-drawer.png`));

      // 焦点在抽屉控件上时方向键交还给抽屉滚动，不平移画布。
      const focusedInDrawer = await evaluate(
        cdp,
        `(() => { document.querySelector('.ap-drawer button')?.focus(); return document.activeElement?.closest('.ap-drawer') != null; })()`,
      );
      const beforeArrow = await evaluate(cdp, CANVAS_STATE);
      await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowDown", code: "ArrowDown", windowsVirtualKeyCode: 40 });
      await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "ArrowDown", code: "ArrowDown", windowsVirtualKeyCode: 40 });
      await delay(60);
      const afterArrow = await evaluate(cdp, CANVAS_STATE);
      check(focusedInDrawer && afterArrow.y === beforeArrow.y, "抽屉内方向键不平移画布（焦点在抽屉控件上）");

      await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await delay(300);
      const closed = await evaluate(cdp, CANVAS_STATE);
      check(closed.drawer === "false" && closed.selected === null, "Esc 关闭抽屉并取消选中");
      const hidden = await evaluate(cdp, "getComputedStyle(document.querySelector('.ap-drawer')).visibility");
      check(hidden === "hidden", `关闭后抽屉不可见（visibility: ${hidden}），键盘与读屏不再进入其中的控件`);

      const far = await evaluate(
        cdp,
        `[...document.querySelectorAll(".ap-card")].reduce((a, b) => (b.getBoundingClientRect().right > a.getBoundingClientRect().right ? b : a)).dataset.id`,
      );
      const farCenter = await evaluate(cdp, cardCenter(far));
      await clickAt(cdp, farCenter.x, farCenter.y);
      await delay(400);
      const revealed = await evaluate(
        cdp,
        `(() => {
          const card = document.querySelector(${q(`.ap-card[data-id="${far}"]`)}).getBoundingClientRect();
          const viewport = document.querySelector(".ap-viewport").getBoundingClientRect();
          const drawer = document.querySelector(".ap-drawer");
          return { open: drawer.dataset.open, drawerLeft: drawer.getBoundingClientRect().left, left: card.left, right: card.right, viewLeft: viewport.left };
        })()`,
      );
      check(
        revealed.open === "true" && revealed.right <= revealed.drawerLeft && revealed.left >= revealed.viewLeft,
        "选中被抽屉遮住的卡片后画布平移到可见区",
      );
      await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await delay(300);

      const minimap = await evaluate(
        cdp,
        `(() => {
          const r = document.querySelector(".ap-minimap svg").getBoundingClientRect();
          return { x: r.left + r.width * 0.15, y: r.top + r.height * 0.2 };
        })()`,
      );
      const beforeMap = await evaluate(cdp, CANVAS_STATE);
      await clickAt(cdp, minimap.x, minimap.y);
      await delay(350);
      const afterMap = await evaluate(cdp, CANVAS_STATE);
      check(Math.hypot(afterMap.x - beforeMap.x, afterMap.y - beforeMap.y) > 10, "小地图点击定位视口");

      const zoomBefore = (await evaluate(cdp, CANVAS_STATE)).zoom;
      await evaluate(cdp, `document.querySelector('[data-act="zoom-in"]').click()`);
      await delay(300);
      const zoomIn = (await evaluate(cdp, CANVAS_STATE)).zoom;
      await evaluate(cdp, `document.querySelector('[data-act="zoom-reset"]').click()`);
      await delay(300);
      const zoomReset = (await evaluate(cdp, CANVAS_STATE)).zoom;
      check(zoomIn > zoomBefore && zoomReset === 100, `缩放按钮（放大 ${zoomBefore}% → ${zoomIn}%，恢复 ${zoomReset}%）`);

      // 小地图视口框使用非缩放描边，且保持在视口盒内可见。
      const mmViewCheck = await evaluate(
        cdp,
        `(() => {
          const svg = document.querySelector(".ap-minimap svg");
          const rect = document.querySelector(".ap-minimap .mm-view");
          const vb = svg.viewBox.baseVal;
          const x = Number(rect.getAttribute("x"));
          const y = Number(rect.getAttribute("y"));
          const w = Number(rect.getAttribute("width"));
          const h = Number(rect.getAttribute("height"));
          return {
            vectorEffect: getComputedStyle(rect).vectorEffect,
            inside: x >= 0 && y >= 0 && x + w <= vb.width + 1 && y + h <= vb.height + 1 && w > 0 && h > 0,
          };
        })()`,
      );
      check(mmViewCheck.vectorEffect === "non-scaling-stroke" && mmViewCheck.inside, "小地图视口框清晰可见且不越出边界");

      finish(label, [...problems, ...consoleProblems()]);
    }

    // 抽屉排版与响应宽度检查：含 40 字符长发现 ID（kerb）与超长自定义状态（custom），覆盖 1440 / 960 / 560 / 320 px。
    const DRAWER_WIDTHS = [1440, 960, 560, 320];
    for (const width of DRAWER_WIDTHS) {
      const label = `light ${width}px 抽屉长发现与浮层避让`;
      await open("light", { width });
      await evaluate(cdp, `window.__attackPath.start("light")`);
      const problems = [];
      for (const nodeId of ["kerb", "custom"]) {
        await evaluate(cdp, `document.querySelector(${q(`.ap-card[data-id="${nodeId}"]`)}).click()`);
        await delay(80);
        const inspected = await evaluate(cdp, `window.__attackPath.inspect()`);
        for (const issue of inspected.issues) problems.push(`[${nodeId}] ${issue}`);
      }
      if (width === 960) {
        const legendWhenOpen = await evaluate(
          cdp,
          `(() => {
            const el = document.querySelector(".ap-legend");
            return { collapsed: el.dataset.collapsed, width: el.getBoundingClientRect().width };
          })()`,
        );
        if (legendWhenOpen.collapsed !== "true" || legendWhenOpen.width >= 120) {
          problems.push(`960px 打开抽屉时图例应自动收起并保持紧凑，实际 collapsed=${legendWhenOpen.collapsed} width=${Math.round(legendWhenOpen.width)}px`);
        }
        if (shotDir) await shoot(cdp, join(shotDir, `light-960-drawer-kerb.png`));
        await evaluate(cdp, `document.querySelector('[data-act="close"]').click()`);
        await delay(80);
        const legendAfterClose = await evaluate(cdp, `document.querySelector(".ap-legend").dataset.collapsed`);
        if (legendAfterClose !== "false") {
          problems.push(`960px 关闭抽屉后自动收起的图例应恢复展开，实际 collapsed=${legendAfterClose}`);
        }
      }
      finish(label, [...problems, ...consoleProblems()]);
    }
  } finally {
    cdp?.close();
    chrome?.child.kill();
    server.close();
    try {
      rmSync(profileDir, { recursive: true, force: true });
    } catch {
      // Chrome 可能仍在写入临时 profile；临时目录不影响测试结果。
    }
  }
  if (failures.length > 0) {
    for (const failure of failures) console.error(failure);
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});

#!/usr/bin/env node
// 无头 Chrome 渲染与交互检查。
// 矩阵：亮色 / 暗色 × 1440 / 880 / 560 / 320 px（减少动态效果）；亮色 / 暗色的高对比（1440 px）；
// 空图、读取失败、未绑定任务三种空态；亮色 / 暗色的交互自测（滚轮平移、Ctrl+滚轮以指针缩放、拖拽惯性、
// 点击选中与抽屉、Esc 关闭、小地图定位、缩放按钮、适应窗口）。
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

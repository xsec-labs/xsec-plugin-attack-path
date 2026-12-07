#!/usr/bin/env node
// 无头 Chrome 渲染检查：亮色 / 暗色 × 1440 / 880 / 560 / 320 px。
// 把真实前端 com.xsec.desktop/frontend/index.js 挂到 page.html 中检查标题栏、节点同行信息和横向溢出。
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
    for (const theme of THEMES) {
      for (const width of WIDTHS) {
        run += 1;
        const label = `${theme} ${width}px`;
        consoleErrors.length = 0;
        await cdp.send("Emulation.setDeviceMetricsOverride", {
          width,
          height: VIEW_HEIGHT,
          deviceScaleFactor: 1,
          mobile: false,
        });
        await cdp.send("Emulation.setEmulatedMedia", {
          media: "screen",
          features: [
            { name: "prefers-color-scheme", value: theme },
            { name: "prefers-reduced-motion", value: "reduce" },
          ],
        });
        await cdp.send("Page.navigate", { url: `${base}/page.html?run=${run}` });
        await waitUntil(cdp, `window.__attackPathRun === ${JSON.stringify(String(run))}`, `${label} 页面加载`);
        const report = await evaluate(
          cdp,
          `window.__attackPath.start(${JSON.stringify(theme)}).then(() => window.__attackPath.inspect())`,
        );

        const problems = [...report.issues];
        if (report.backgroundColor !== report.expectedBackground) {
          problems.push(`背景没有跟随宿主主题：${report.backgroundColor}，应为 ${report.expectedBackground}`);
        }
        if (report.nodeCount === 0) problems.push("没有渲染节点");
        for (const text of consoleErrors) problems.push(`控制台错误：${text}`);
        if (shotDir) {
          const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
          writeFileSync(join(shotDir, `${theme}-${width}.png`), Buffer.from(shot.data, "base64"));
        }
        for (const problem of problems) failures.push(`${label}: ${problem}`);
        console.log(`${problems.length === 0 ? "ok  " : "FAIL"} ${label}（节点 ${report.nodeCount}）`);
      }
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

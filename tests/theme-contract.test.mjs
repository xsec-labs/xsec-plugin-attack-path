import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const frontend = readFileSync(join(root, "com.xsec.desktop", "frontend", "index.js"), "utf8");

// 与 Desktop 的 themeVars（go/internal/app/webplugins.go）保持一致：宿主只推送这些 token。
// reduce-motion、ui-density、ui-font-size 是旧版本的兼容名，仍由宿主推送。
const HOST_THEME_TOKENS = new Set([
  "accent",
  "bg-hover",
  "bg-subtle",
  "border-default",
  "border-subtle",
  // 分类色由宿主注入（theme.Derived.Category），前端见下方“分类色”用例。
  "category-pink",
  "category-teal",
  "category-violet",
  "color-mode",
  "content-surface",
  "control-height",
  "density",
  "focus",
  "font-scale",
  "font-size-base",
  "motion-panel",
  "motion-popover",
  "motion-state",
  "on-accent",
  "on-primary",
  "radius-control",
  "radius-lg",
  "radius-md",
  "radius-panel",
  "radius-popover",
  "reduced-motion",
  "space-1",
  "space-2",
  "space-3",
  "space-4",
  "space-5",
  "space-6",
  "status-error",
  "status-success",
  "status-warning",
  "text-accent",
  "text-primary",
  "text-secondary",
  "window-background",
  "reduce-motion",
  "ui-density",
  "ui-font-size",
]);

test("前端只引用宿主推送的 --xsec-* 主题 token", () => {
  const used = new Set([...frontend.matchAll(/var\(--xsec-([a-z0-9-]+)/gu)].map((match) => match[1]));
  assert.ok(used.size > 0, "前端应当使用宿主主题 token");
  assert.deepEqual([...used].filter((token) => !HOST_THEME_TOKENS.has(token)), []);
});

test("分类色读取宿主注入的 --xsec-category-*，缺失时回退到本地色", () => {
  for (const name of ["violet", "teal", "pink"]) {
    assert.match(frontend, new RegExp(`--ap-${name}:var\\(--xsec-category-${name},var\\(--ap-d-${name}\\)\\)`, "u"), name);
    assert.match(frontend, new RegExp(`--ap-d-${name}:#[0-9a-f]{6}`, "iu"), `${name} 应有本地兜底色`);
  }
});

test("字体只用系统字体栈，不引用宿主没有推送的字体 token", () => {
  assert.doesNotMatch(frontend, /--xsec-font-family/u);
  assert.doesNotMatch(frontend, /\bInter\b/u);
});

test("每个 color-mix() 都在 @supports 判断之内，旧 WebView 走纯色回退", () => {
  // 允许的范围：@supports (color: color-mix(...)) 的条件部分，以及它紧随的整个代码块。
  const allowed = [];
  for (const match of frontend.matchAll(/@supports \(color:\s*color-mix\(/gu)) {
    const open = frontend.indexOf("{", match.index);
    let depth = 0;
    let close = open;
    for (; close < frontend.length; close += 1) {
      if (frontend[close] === "{") depth += 1;
      if (frontend[close] === "}") {
        depth -= 1;
        if (depth === 0) break;
      }
    }
    allowed.push([match.index, close]);
  }
  assert.ok(allowed.length > 0, "应当存在 @supports (color: color-mix(...)) 判断");
  const uses = [...frontend.matchAll(/color-mix\(/gu)].map((match) => match.index);
  const outside = uses.filter((index) => !allowed.some(([start, end]) => index >= start && index <= end));
  assert.deepEqual(outside, []);
});

test("实心主按钮的底色用宿主的 --xsec-text-accent（实心 Primary），字色用 --xsec-on-accent", () => {
  // --xsec-accent 是文字与焦点用的强调色，不是实心底色；底色与字色要和宿主配成一对。
  const rule = frontend.match(/\.ap-btn\.ap-btn-primary,\.ap-btn\.ap-btn-primary:hover\{([^}]*)\}/u);
  assert.ok(rule, "应当存在实心主按钮的样式");
  assert.match(rule[1], /background:var\(--xsec-text-accent,var\(--ap-accent\)\)/u);
  assert.match(rule[1], /border-color:var\(--xsec-text-accent,var\(--ap-accent\)\)/u);
  assert.match(rule[1], /color:var\(--ap-on-accent\)/u);
  assert.match(frontend, /--ap-on-accent:var\(--xsec-on-accent,/u);
});

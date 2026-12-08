// 顶栏计数（graphModel().counts，即顶栏 任务 / 动作 / 发现 徽标）不包含根节点。
// 期望值从输入节点推导，不写死会随数据变化的数量。
import { test } from "node:test";
import assert from "node:assert/strict";
import { graphModel } from "../com.xsec.desktop/frontend/index.js";

const root = { id: "root", parent_id: null, kind: "task", status: "running" };
const node = (id, parentId) => ({ id, parent_id: parentId, kind: "action", status: "pending" });
const vuln = (id, parentId) => ({ id, parent_id: parentId, kind: "finding", status: "vuln" });

test("a lone root leaves every top-bar count at zero", () => {
  const model = graphModel([root], []);
  assert.equal(model.rootId, root.id);
  assert.deepEqual(model.counts, { task: 0, action: 0, finding: 0 });
});

test("the root is not counted as a task; only its direct children are", () => {
  const children = [node("t1", root.id), node("t2", root.id), node("t3", root.id)];
  const model = graphModel([root, ...children], []);
  assert.equal(model.counts.task, children.length);
  assert.equal(model.counts.action, 0);
  assert.equal(model.counts.finding, 0);
});

test("every non-root node is counted once and the root never is", () => {
  const nodes = [
    root,
    node("t1", root.id),
    node("t2", root.id),
    node("a1", "t1"),
    node("a2", "t1"),
    vuln("f1", "a1"),
    node("a3", "t2"),
  ];
  const model = graphModel(nodes, []);
  const nonRoot = nodes.filter((item) => item.id !== model.rootId);
  const tasks = nonRoot.filter((item) => item.parent_id === model.rootId);
  const deeper = nonRoot.filter((item) => item.parent_id !== model.rootId);
  const findings = deeper.filter((item) => item.status === "vuln");
  assert.deepEqual(model.counts, {
    task: tasks.length,
    action: deeper.length - findings.length,
    finding: findings.length,
  });
  assert.equal(model.counts.task + model.counts.action + model.counts.finding, nodes.length - 1);
});

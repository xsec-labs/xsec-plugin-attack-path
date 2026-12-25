// Package treestatus 是测试树节点（tree_nodes.status）和子 Agent 会话（subagent_sessions.status）的状态分类。
//
// 两张表共用一部分取值，但“结束了没有”有三种问法，各自的取值不同。原来它们以同样的名字（terminal）散在
// 攻击路径库、MCP 工具、侧车、子 Agent 运行器和观察墙里，这里各给一个名字：
//
//	取值          Settled   Verdict   SubagentEnded
//	done            ✓         ✓          ✓
//	vuln            ✓         ✓
//	failed          ✓         ✓          ✓
//	cancelled       ✓         ✓          ✓
//	completed       ✓                    ✓
//	skipped         ✓
//
// 节点的其余取值（pending、idle、waiting、running、blocked、not-found、closed、stopped）三种问法都答“否”。
// SQL 里的状态列表照 Rust 原样内联，不从这里拼。
package treestatus

// Settled 报告节点是否已经有了结果，不再需要有人继续做（done、vuln、failed、cancelled、completed、skipped）。
// 任务还有没有未完成的节点、能不能把节点派给子 Agent、观察墙的完成计数都用它。
func Settled(status string) bool {
	switch status {
	case "done", "vuln", "skipped", "failed", "cancelled", "completed":
		return true
	}
	return false
}

// Verdict 报告 status 是不是子 Agent 交卷时可以给出的结论（done、vuln、failed、cancelled）。
// 结论只能经 xsec_subagent_complete 提交：它同时收尾会话和节点。所以子 Agent 不能用节点更新直接写这些状态，
// 主 Agent 也不能在子 Agent 还活动时把它的节点写成这些状态。
func Verdict(status string) bool {
	switch status {
	case "done", "vuln", "failed", "cancelled":
		return true
	}
	return false
}

// SubagentEnded 报告子 Agent 会话是否已经结束（done、failed、cancelled、completed）。
// 结论是 vuln 的会话记为 done，漏洞记在节点上，所以这里没有 vuln。
func SubagentEnded(status string) bool {
	switch status {
	case "done", "failed", "cancelled", "completed":
		return true
	}
	return false
}

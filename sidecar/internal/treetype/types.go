// Package treetype 是攻击路径节点类型、优先级与边类型的唯一定义，宿主库与 MCP 边车共用同一个 store.sqlite，
// 两边的建表脚本、迁移与读取兜底都从这里取规则。
//
// tree_nodes.node_type 与 tree_nodes.priority 是后加的列，edges 表也是后加的。旧库里的行没有这些值：
// Migrate 按 kind 推出节点类型、按 testValue 推出优先级并写回，再为有父节点的行补 derive 边；
// Resolve 给读取路径用，对仍为空的行（旧二进制写入的）按同样的规则兜底。kind 与 test_value 原样保留，
// Rollback 只删新列与边表。
package treetype

import "slices"

// 节点类型，取值与建表脚本里 node_type 的 CHECK 约束一致。
const (
	NodeRoot    = "root"
	NodeGoal    = "goal"
	NodeIntent  = "intent"
	NodeFact    = "fact"
	NodeVuln    = "vuln"
	NodeHint    = "hint"
	NodeSummary = "summary"
)

// 边类型，取值与建表脚本里 edges.type 的 CHECK 约束一致。
const (
	EdgeDerive      = "derive"
	EdgeProduce     = "produce"
	EdgeIntentChain = "intent_chain"
	EdgeProve       = "prove"
)

// NodeTypes 与 EdgeTypes 是全部取值，迁移加列时拼 CHECK 用。
var (
	NodeTypes = []string{NodeRoot, NodeGoal, NodeIntent, NodeFact, NodeVuln, NodeHint, NodeSummary}
	EdgeTypes = []string{EdgeDerive, EdgeProduce, EdgeIntentChain, EdgeProve}
)

// AgentEdgeTypes 是 Agent 工具能直接建的边类型，宿主与边车共用。derive 只由 parentId 产生，与树的父指针一致，
// 不另存一份；produce 是发现到产出它的节点的关联，存在 shared_findings.node_id 上，不进 edges 表（edges.to_id 外键指向 tree_nodes）。
var AgentEdgeTypes = []string{EdgeIntentChain, EdgeProve}

// 优先级取值范围，两端含。
const (
	MinPriority int64 = 0
	MaxPriority int64 = 9
)

// ValidNodeType 报告 value 是否是节点类型枚举里的值。
func ValidNodeType(value string) bool { return slices.Contains(NodeTypes, value) }

// ValidEdgeType 报告 value 是否是边类型枚举里的值。
func ValidEdgeType(value string) bool { return slices.Contains(EdgeTypes, value) }

// ValidAgentEdgeType 报告 value 是否是 Agent 工具可以建的边类型（AgentEdgeTypes）。
func ValidAgentEdgeType(value string) bool { return slices.Contains(AgentEdgeTypes, value) }

// ValidPriority 报告 value 是否在 MinPriority 到 MaxPriority 之间。
func ValidPriority(value int64) bool { return value >= MinPriority && value <= MaxPriority }

// NodeTypeForKind 把旧 kind 归一为节点类型：已是枚举值的原样返回；旧默认值 trigger（对一个测试点的一次尝试）
// 归为 intent；其余未知取值归为 fact。
func NodeTypeForKind(kind string) string {
	switch {
	case kind == "trigger":
		return NodeIntent
	case ValidNodeType(kind):
		return kind
	default:
		return NodeFact
	}
}

// PriorityForTestValue 把旧 testValue 映射为优先级：high→8、medium→5、low→2。unknown 与其它取值没有对应的优先级，返回 nil。
// 迁移与新建节点都用它写 priority，所以两者写出的值一致。
func PriorityForTestValue(testValue string) *int64 {
	var p int64
	switch testValue {
	case "high":
		p = 8
	case "medium":
		p = 5
	case "low":
		p = 2
	default:
		return nil
	}
	return &p
}

// Resolve 给读取路径用。node_type 有值的行原样返回（priority 为空就是空，不再按 testValue 推算）。
// node_type 为空的是旧行，或旧二进制在迁移之后写入的行，按 kind 与 testValue 推算。
func Resolve(nodeType *string, priority *int64, kind, testValue string) (string, *int64) {
	if nodeType != nil {
		return *nodeType, priority
	}
	return NodeTypeForKind(kind), PriorityForTestValue(testValue)
}

// ForCreate 给新建的节点定值，写入路径用它。Agent 显式给的 type 与 priority 原样保留；没给 type 时按 kind 归一，
// 没给 priority 时按 testValue 映射。不用 Resolve：它在 type 为空时会丢掉显式给的 priority。
func ForCreate(nodeType *string, priority *int64, kind, testValue string) (string, *int64) {
	t := NodeTypeForKind(kind)
	if nodeType != nil {
		t = *nodeType
	}
	p := PriorityForTestValue(testValue)
	if priority != nil {
		p = priority
	}
	return t, p
}

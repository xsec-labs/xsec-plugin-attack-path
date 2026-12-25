package treetype

import "testing"

func TestForCreateKeepsExplicitTypeAndPriority(t *testing.T) {
	for _, nodeType := range NodeTypes {
		gotType, gotPriority := ForCreate(&nodeType, ptrInt64(7), "trigger", "low")
		if gotType != nodeType || gotPriority == nil || *gotPriority != 7 {
			t.Fatalf("explicit %s with priority 7 gave (%s, %v)", nodeType, gotType, gotPriority)
		}
	}
}

func TestForCreateFallsBackToKindAndTestValue(t *testing.T) {
	cases := []struct {
		name         string
		kind         string
		testValue    string
		wantType     string
		wantPriority *int64
	}{
		{name: "legacy trigger without test value", kind: "trigger", testValue: "unknown", wantType: NodeIntent},
		{name: "vuln with high test value", kind: "vuln", testValue: "high", wantType: NodeVuln, wantPriority: ptrInt64(8)},
		{name: "fact with medium test value", kind: "fact", testValue: "medium", wantType: NodeFact, wantPriority: ptrInt64(5)},
		{name: "unknown kind is a fact", kind: "banner", testValue: "low", wantType: NodeFact, wantPriority: ptrInt64(2)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotType, gotPriority := ForCreate(nil, nil, c.kind, c.testValue)
			if gotType != c.wantType || !samePriority(gotPriority, c.wantPriority) {
				t.Fatalf("ForCreate(nil, nil, %q, %q) = (%s, %v), want (%s, %v)",
					c.kind, c.testValue, gotType, gotPriority, c.wantType, c.wantPriority)
			}
		})
	}
}

// 没给 type 时显式 priority 必须保留：Resolve 在 type 为空时会按 testValue 覆盖它，写入路径不能用它。
func TestForCreateKeepsExplicitPriorityWithoutType(t *testing.T) {
	gotType, gotPriority := ForCreate(nil, ptrInt64(9), "trigger", "low")
	if gotType != NodeIntent || gotPriority == nil || *gotPriority != 9 {
		t.Fatalf("ForCreate without type = (%s, %v), want (intent, 9)", gotType, gotPriority)
	}
	if _, resolved := Resolve(nil, ptrInt64(9), "trigger", "low"); resolved == nil || *resolved != 2 {
		t.Fatalf("Resolve should still drop the explicit priority, got %v", resolved)
	}
}

func TestExplicitZeroPriorityBeatsTestValueDefault(t *testing.T) {
	_, priority := ForCreate(nil, ptrInt64(0), "vuln", "high")
	if priority == nil || *priority != 0 {
		t.Fatalf("explicit priority 0 became %v", priority)
	}
}

func TestValidAgentEdgeType(t *testing.T) {
	for _, edgeType := range []string{EdgeIntentChain, EdgeProve} {
		if !ValidAgentEdgeType(edgeType) {
			t.Fatalf("%s should be creatable by the agent", edgeType)
		}
	}
	// derive 只由 parentId 产生，produce 由发现的 node_id 表达；二者和未知值都不能经边工具建。
	for _, edgeType := range []string{EdgeDerive, EdgeProduce, "", "bogus"} {
		if ValidAgentEdgeType(edgeType) {
			t.Fatalf("%q should not be creatable as an edge by the agent", edgeType)
		}
	}
}

func ptrInt64(v int64) *int64 { return &v }

func samePriority(got, want *int64) bool {
	if got == nil || want == nil {
		return got == want
	}
	return *got == *want
}

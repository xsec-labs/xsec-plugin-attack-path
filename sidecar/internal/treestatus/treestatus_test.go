package treestatus

import "testing"

// 三种问法对每个取值的回答，和包注释里的表逐行对应。
func TestClassification(t *testing.T) {
	for _, c := range []struct {
		status                          string
		settled, verdict, subagentEnded bool
	}{
		{"done", true, true, true},
		{"vuln", true, true, false},
		{"failed", true, true, true},
		{"cancelled", true, true, true},
		{"completed", true, false, true},
		{"skipped", true, false, false},
		{"pending", false, false, false},
		{"idle", false, false, false},
		{"waiting", false, false, false},
		{"running", false, false, false},
		{"blocked", false, false, false},
		{"not-found", false, false, false},
		{"closed", false, false, false},
		{"stopped", false, false, false},
		{"", false, false, false},
	} {
		if got := Settled(c.status); got != c.settled {
			t.Errorf("Settled(%q) = %v, want %v", c.status, got, c.settled)
		}
		if got := Verdict(c.status); got != c.verdict {
			t.Errorf("Verdict(%q) = %v, want %v", c.status, got, c.verdict)
		}
		if got := SubagentEnded(c.status); got != c.subagentEnded {
			t.Errorf("SubagentEnded(%q) = %v, want %v", c.status, got, c.subagentEnded)
		}
	}
}

// 能交卷的结论都让节点有结果；除了 vuln（会话记成 done），也都是会话的结束状态。
func TestVerdictImpliesSettled(t *testing.T) {
	for _, s := range []string{"done", "vuln", "failed", "cancelled"} {
		if !Verdict(s) || !Settled(s) {
			t.Errorf("%q: Verdict=%v Settled=%v, want both true", s, Verdict(s), Settled(s))
		}
		if s != "vuln" && !SubagentEnded(s) {
			t.Errorf("%q is a verdict but not a sub-agent end state", s)
		}
	}
}

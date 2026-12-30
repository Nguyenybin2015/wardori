package report

import (
	"encoding/json"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

func TestAgentGate(t *testing.T) {
	pol := policy.Policy{FailOn: model.High, FailOnReachableOnly: true}
	sca := func(id string, score int, reach model.Reachability) model.Finding {
		return model.Finding{Kind: model.KindSCA, RuleID: id, Fingerprint: id, Severity: model.High, Score: score, Reachability: reach,
			Package: &model.Package{Name: id, Version: "1.0.0"}}
	}
	r := &model.Report{
		Scanners: []model.ScannerRun{{Name: "trivy", Status: "ok"}},
		Findings: []model.Finding{
			sca("unused", 900, model.ReachNotImported),
			sca("uncalled", 800, model.ReachNotCalled),
			sca("unknown", 400, model.ReachUnknown),
			{Kind: model.KindCode, RuleID: "style", Fingerprint: "style", Severity: model.Low, Score: 100},
		},
	}
	agent := func(opt Options) (got AgentReport) {
		t.Helper()
		if err := json.Unmarshal([]byte(render(t, "agent", r, opt)), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	got := agent(Options{Passes: pol.Passes})
	want := [][2]string{
		{"unknown", "fails"}, // first, although two others have a higher score
		{"unused", "passes: the package is not imported"},
		{"uncalled", "passes: the vulnerable function is not called"},
		{"style", "passes: below high"},
	}
	if len(got.Findings) != len(want) {
		t.Fatalf("%d findings, want %d", len(got.Findings), len(want))
	}
	for i, w := range want {
		if f := got.Findings[i]; f.RuleID != w[0] || f.Gate != w[1] {
			t.Errorf("finding %d is %s, %q; want %s, %q", i, f.RuleID, f.Gate, w[0], w[1])
		}
	}
	if got := agent(Options{Passes: pol.Passes, Limit: 1}); !got.Truncated || got.Findings[0].RuleID != "unknown" {
		t.Errorf("the limit cut the finding that fails: %+v", got)
	}
	if got := agent(Options{}); got.Findings[0].RuleID != "unused" || got.Findings[0].Gate != "" {
		t.Errorf("without a policy: %+v", got.Findings[0])
	}

	line := "3 open finding(s) do not violate the policy: 1 below high, 1 the package is not imported, 1 the vulnerable function is not called"
	if got := PassingLine(r.Findings, pol.Passes); got != line {
		t.Errorf("PassingLine = %q\nwant %q", got, line)
	}
	if got := PassingLine(r.Findings[2:3], pol.Passes); got != "" {
		t.Errorf("PassingLine = %q, want nothing", got)
	}
}

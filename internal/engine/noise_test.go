package engine

import (
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

func TestComputeNoiseSummary(t *testing.T) {
	var fs []model.Finding
	// 5 actionable: 2 reachable SCA with fix, 1 secret, 1 SAST, 1 IaC
	fs = append(fs,
		model.Finding{Kind: model.KindSCA, Severity: model.Critical, Reachability: model.ReachCalled, Package: &model.Package{FixedVersion: "1.2.3"}},
		model.Finding{Kind: model.KindSCA, Severity: model.High, Reachability: model.ReachImported, Package: &model.Package{FixedVersion: "2.0.0"}},
		model.Finding{Kind: model.KindSecret, Severity: model.Critical},
		model.Finding{Kind: model.KindCode, Severity: model.High},
		model.Finding{Kind: model.KindIaC, Severity: model.High},
	)
	// 58 unreachable SCA (mix of not_imported and not_called)
	for i := range 30 {
		_ = i
		fs = append(fs, model.Finding{Kind: model.KindSCA, Severity: model.High, Reachability: model.ReachNotImported, Package: &model.Package{FixedVersion: "1.1"}})
	}
	for i := range 28 {
		_ = i
		fs = append(fs, model.Finding{Kind: model.KindSCA, Severity: model.Critical, Reachability: model.ReachNotCalled, Package: &model.Package{FixedVersion: "1.1"}})
	}
	// 4 low-risk/no-fix: 2 medium/low, 2 SCA without a fixed version
	fs = append(fs,
		model.Finding{Kind: model.KindCode, Severity: model.Low},
		model.Finding{Kind: model.KindIaC, Severity: model.Medium},
		model.Finding{Kind: model.KindSCA, Severity: model.High, Reachability: model.ReachImported, Package: &model.Package{}},
		model.Finding{Kind: model.KindSCA, Severity: model.Critical, Reachability: model.ReachCalled, Package: &model.Package{}},
	)

	// 17 deduplicated during Merge -> total raw = 17 + 67 = 84.
	ns := computeNoiseSummary(84, 17, fs, policy.Default())
	if ns.Raw != 84 || ns.Actionable != 5 || ns.Unreachable != 58 || ns.Deduplicated != 17 || ns.LowRiskNoFix != 4 || ns.Ignored != 0 {
		t.Fatalf("unexpected noise summary: %+v", ns)
	}
	if sum := ns.Actionable + ns.Unreachable + ns.Deduplicated + ns.LowRiskNoFix + ns.Ignored; sum != ns.Raw {
		t.Errorf("partition mismatch: %d != %d", sum, ns.Raw)
	}

	// With fail_on_reachable_only: true, unknown-reachability SCA counts as unverified, not unreachable.
	pol := &policy.Policy{Version: 1, FailOn: model.High, FailOnReachableOnly: true}
	fs2 := []model.Finding{
		{Kind: model.KindSCA, Severity: model.High, Reachability: model.ReachUnknown, Package: &model.Package{FixedVersion: "1.0"}},
		{Kind: model.KindSCA, Severity: model.High, Reachability: model.ReachCalled, Package: &model.Package{FixedVersion: "1.0"}},
		{Kind: model.KindSecret, Severity: model.High, Ignored: true},
	}
	ns2 := computeNoiseSummary(4, 1, fs2, pol)
	if ns2.Raw != 4 || ns2.Actionable != 1 || ns2.Unreachable != 0 || ns2.Unverified != 1 || ns2.Deduplicated != 1 || ns2.Ignored != 1 {
		t.Fatalf("unexpected reachable-only summary: %+v", ns2)
	}
}

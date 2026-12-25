package fix

import (
	"slices"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestPlanUpgradesWithinMajorFirst(t *testing.T) {
	r := &model.Report{TargetType: "directory"}
	for id, fixed := range map[string]string{
		"CVE-1": "3.2.5, 4.0.1",
		"CVE-2": "3.2.14",
		"CVE-3": "4.2.8, 5.2.19",
	} {
		r.Findings = append(r.Findings, model.Finding{
			Kind: model.KindSCA, RuleID: id,
			Package: &model.Package{Name: "Django", Version: "3.2.1", Ecosystem: "pypi", FixedVersion: fixed, File: "requirements.txt"},
		})
	}
	p := BuildPlan(r, false)
	if len(p.Upgrades) != 1 || p.Upgrades[0].To != "3.2.14" || p.Upgrades[0].Major || !slices.Equal(p.Upgrades[0].Fixes, []string{"CVE-1", "CVE-2"}) {
		t.Errorf("upgrades = %+v", p.Upgrades)
	}
	if len(p.Manual) != 1 || p.Manual[0].From != "3.2.14" || p.Manual[0].To != "4.2.8" || !slices.Equal(p.Manual[0].Fixes, []string{"CVE-3"}) {
		t.Errorf("manual = %+v", p.Manual)
	}
	if p := BuildPlan(r, true); len(p.Upgrades) != 1 || p.Upgrades[0].To != "4.2.8" || len(p.Manual) != 0 {
		t.Errorf("with majors = %+v", p)
	}
}

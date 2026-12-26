package engine

import (
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV14Review1DiffUsesCompleteSources(t *testing.T) {
	base := &model.Report{
		Findings: []model.Finding{{
			Fingerprint: "fp1",
			Kind:        model.KindIaC,
			Sources:     []string{"checkov"},
		}},
	}

	headWithoutCheckov := &model.Report{
		Scanners: []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindIaC}},
		},
	}
	if _, fixed := Diff(base, headWithoutCheckov); len(fixed) != 0 {
		t.Errorf("Diff without checkov: len(fixed) = %d (%+v), want 0", len(fixed), fixed)
	}

	headWithCheckov := &model.Report{
		Scanners: []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindIaC}},
			{Name: "checkov", Status: "ok", Kinds: []model.Kind{model.KindIaC}},
		},
	}
	if _, fixed := Diff(base, headWithCheckov); len(fixed) != 1 || fixed[0].Fingerprint != "fp1" {
		t.Errorf("Diff with trivy+checkov: fixed = %+v, want 1 finding with fingerprint %q", fixed, "fp1")
	}
}

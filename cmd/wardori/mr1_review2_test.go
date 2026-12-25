package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV11Review2UnknownScannerFailsCLI(t *testing.T) {
	r := &model.Report{
		Scanners: []model.ScannerRun{
			{Name: "trivy", Kinds: []model.Kind{model.KindSCA}, Status: "ok"},
			{Name: "bogus", Kinds: []model.Kind{}, Status: "error", Error: "unknown scanner"},
			{Name: "target", Kinds: []model.Kind{}, Status: "error", Error: "bad target"},
			{Name: "intel", Kinds: []model.Kind{}, Status: "error", Error: "epss unavailable"},
			{Name: "reach", Kinds: []model.Kind{}, Status: "error", Error: "govulncheck missing"},
		},
	}

	failed := failedScanners(r)
	for _, want := range []string{"bogus: unknown scanner", "target: bad target"} {
		if !slices.Contains(failed, want) {
			t.Errorf("failedScanners = %v, missing %q", failed, want)
		}
	}

	gaps := partialScanners(r)
	for _, g := range gaps {
		if strings.Contains(g, "bogus") || strings.Contains(g, "target") {
			t.Errorf("partialScanners = %v, must not contain bogus/target (got %q)", gaps, g)
		}
	}
	for _, want := range []string{"intel: epss unavailable", "reach: govulncheck missing"} {
		if !slices.Contains(gaps, want) {
			t.Errorf("partialScanners = %v, missing %q", gaps, want)
		}
	}
}

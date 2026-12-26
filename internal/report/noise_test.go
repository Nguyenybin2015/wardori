package report

import (
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestNoiseReductionSummary(t *testing.T) {
	ns := &model.NoiseSummary{
		Raw:          84,
		Actionable:   5,
		Unreachable:  58,
		Deduplicated: 17,
		LowRiskNoFix: 4,
	}
	want := "84 raw -> 5 actionable (58 unreachable, 17 deduplicated, 4 low-risk/no-fix)"
	if got := NoiseReductionLine(ns); got != want {
		t.Fatalf("NoiseReductionLine = %q, want %q", got, want)
	}
	if got := NoiseReductionLine(nil); got != "" {
		t.Errorf("nil summary = %q", got)
	}
	if got := NoiseReductionLine(&model.NoiseSummary{Raw: 0}); got != "" {
		t.Errorf("zero summary = %q", got)
	}
	if got := NoiseReductionLine(&model.NoiseSummary{Raw: 3, Actionable: 3}); got != "3 raw -> 3 actionable" {
		t.Errorf("no-noise summary = %q", got)
	}

	r := sample()
	r.NoiseSummary = ns

	tableOut := render(t, "table", r, Options{})
	if !strings.Contains(tableOut, "Noise reduction: "+want) {
		t.Errorf("table output missing noise reduction summary:\n%s", tableOut)
	}

	mdOut := render(t, "markdown", r, Options{})
	if !strings.Contains(mdOut, "**Noise reduction:** "+want) {
		t.Errorf("markdown PR comment missing noise reduction summary:\n%s", mdOut)
	}

	// Verify unverified reachability bucket is rendered and sums cleanly.
	nsUnverified := &model.NoiseSummary{
		Raw:          12,
		Actionable:   2,
		Unreachable:  4,
		Unverified:   3,
		Deduplicated: 2,
		Ignored:      1,
	}
	wantUnverified := "12 raw -> 2 actionable (4 unreachable, 3 unverified reachability, 2 deduplicated, 1 ignored)"
	if got := NoiseReductionLine(nsUnverified); got != wantUnverified {
		t.Fatalf("NoiseReductionLine(unverified) = %q, want %q", got, wantUnverified)
	}
}

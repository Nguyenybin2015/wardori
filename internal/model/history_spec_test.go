package model

// Tests of docs/specs/secrets-in-history.md.

import "testing"

func historyRuns(gitleaks, history ScannerRun) *Report {
	r := &Report{}
	for name, run := range map[string]ScannerRun{"gitleaks": gitleaks, "gitleaks-history": history} {
		if run.Status != "" {
			run.Name, run.Kinds = name, []Kind{KindSecret}
			r.Scanners = append(r.Scanners, run)
		}
	}
	return r
}

func TestH15HistoryDoesNotCountForCurrentSecrets(t *testing.T) {
	ok, failed, noted, none := ScannerRun{Status: "ok"}, ScannerRun{Status: "error", Error: "boom"}, ScannerRun{Status: "ok", Error: "shallow clone"}, ScannerRun{}
	for _, tc := range []struct {
		name                        string
		gitleaks, history           ScannerRun
		complete, current, history2 bool // Complete, CompleteSources of gitleaks and of gitleaks-history
	}{
		{"both ok", ok, ok, true, true, true},
		{"history failed", ok, failed, true, true, false},
		{"history has a note", ok, noted, true, true, false},
		{"no history", ok, none, true, true, false},
		{"gitleaks failed", failed, none, false, false, false},
		{"gitleaks has a note", noted, none, false, false, false},
	} {
		r := historyRuns(tc.gitleaks, tc.history)
		if got := r.Complete(KindSecret); got != tc.complete {
			t.Errorf("%s: Complete(secret) = %t, want %t", tc.name, got, tc.complete)
		}
		if got := r.CompleteSources([]string{"gitleaks"}, KindSecret); got != tc.current {
			t.Errorf("%s: CompleteSources(gitleaks) = %t, want %t", tc.name, got, tc.current)
		}
		if got := r.CompleteSources([]string{"gitleaks-history"}, KindSecret); got != tc.history2 {
			t.Errorf("%s: CompleteSources(gitleaks-history) = %t, want %t", tc.name, got, tc.history2)
		}
	}
	// A clean look at the past says nothing about the current code.
	if historyRuns(failed, ok).Complete(KindSecret) || historyRuns(none, ok).Complete(KindSecret) {
		t.Error("Complete(secret) = true because of gitleaks-history, want false")
	}
}

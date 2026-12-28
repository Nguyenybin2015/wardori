package main

import (
	"encoding/json"
	"slices"
	"testing"
)

// Spec: docs/specs/java-scan-and-missed-rules.md, V21.

func TestV21VerifyOnlyLicenseReportsMavenGap(t *testing.T) {
	t.Run("CLI", func(t *testing.T) {
		log := gapFakeTools(t, gapMaven429, gapOpengrepOK)
		code, stdout, _, err := runCLI(t, "verify", changedPomRepo(t), "--only", "license")
		wantDependencyScans(t, log, 2)
		if code != 2 {
			t.Errorf("exit code %d (err %v), want 2", code, err)
		}
		if err != nil && !mentionsMaven(err.Error()) {
			t.Errorf("exit 2 for another reason: %v", err)
		}
		ar := agentReport(t, stdout)
		if ar.Status != "incomplete" {
			t.Errorf("report status %q, want incomplete", ar.Status)
		}
		if !slices.ContainsFunc(ar.Gaps, mentionsMaven) {
			t.Errorf("report gaps %q, want an entry that names Maven", ar.Gaps)
		}
	})
	t.Run("MCP", func(t *testing.T) {
		log := gapFakeTools(t, gapMaven429, gapOpengrepOK)
		resps := runMCPSequence(t, []map[string]any{
			{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
				"name":      "wardori_verify",
				"arguments": map[string]any{"directory": changedPomRepo(t), "only": []string{"license"}},
			}},
		})
		wantDependencyScans(t, log, 2)
		if len(resps) != 1 || resps[0].Error != nil || resps[0].Result.IsError || len(resps[0].Result.Content) == 0 {
			t.Fatalf("wardori_verify failed: %+v", resps)
		}
		var r gapVerifyResult
		if err := json.Unmarshal([]byte(resps[0].Result.Content[0].Text), &r); err != nil {
			t.Fatal(err)
		}
		if r.Status != "incomplete" {
			t.Errorf("status %q, want incomplete", r.Status)
		}
		if !slices.ContainsFunc(r.CoverageGaps, mentionsMaven) {
			t.Errorf("coverageGaps %q, want an entry that names Maven", r.CoverageGaps)
		}
	})
}

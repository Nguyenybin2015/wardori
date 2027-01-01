package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type mcpRPCResp struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func runMCPSequence(t *testing.T, requests []map[string]any) []mcpRPCResp {
	t.Helper()
	var in bytes.Buffer
	for _, req := range requests {
		b, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		in.Write(b)
		in.WriteByte('\n')
	}
	var out bytes.Buffer
	srv := buildMCPServer()
	if err := srv.Serve(context.Background(), &in, &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	var resps []mcpRPCResp
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r mcpRPCResp
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("unmarshal response %q: %v", line, err)
		}
		resps = append(resps, r)
	}
	return resps
}

func writeSampleReport(t *testing.T, path string, findings []map[string]any) {
	t.Helper()
	doc := map[string]any{
		"schemaVersion": 1,
		"project":       "demo/app",
		"target":        ".",
		"targetType":    "directory",
		"scanners": []map[string]any{
			{"name": "trivy", "status": "ok", "kinds": []string{"sca", "code"}},
		},
		"findings": findings,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMCPAllSevenToolsEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	basePath := filepath.Join(tmp, "base.json")
	headPath := filepath.Join(tmp, "head.json")

	cleanRepo := initTestGitRepo(t)
	unlockedRepo := initTestGitRepo(t)
	writeFile(t, filepath.Join(unlockedRepo, "package.json"), `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}`)
	runGit(t, unlockedRepo, "add", ".")
	runGit(t, unlockedRepo, "commit", "-q", "-m", "add unlocked manifest")

	keptFinding := map[string]any{
		"fingerprint": "fp-kept",
		"kind":        "sca",
		"ruleId":      "CVE-2024-0001",
		"aliases":     []string{"GHSA-1111-2222-3333"},
		"severity":    "high",
		"score":       720,
		"title":       "Existing vuln",
		"package": map[string]any{
			"ecosystem":    "pypi",
			"name":         "django",
			"version":      "3.2",
			"fixedVersion": "3.2.13",
			"file":         "requirements.txt",
			"direct":       true,
		},
	}
	fixedFinding := map[string]any{
		"fingerprint": "fp-fixed",
		"kind":        "sca",
		"ruleId":      "CVE-2024-0002",
		"severity":    "medium",
		"score":       400,
		"title":       "Fixed vuln",
	}
	addedFinding := map[string]any{
		"fingerprint": "fp-added",
		"kind":        "code",
		"ruleId":      "wdr-go-sql-injection",
		"severity":    "critical",
		"score":       910,
		"title":       "New PR SQL injection",
	}

	writeSampleReport(t, basePath, []map[string]any{keptFinding, fixedFinding})
	writeSampleReport(t, headPath, []map[string]any{keptFinding, addedFinding})

	resps := runMCPSequence(t, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}},
		{"jsonrpc": "2.0", "method": "notifications/initialized"},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
		{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "wardori_tools_status", "arguments": map[string]any{}}},
		{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{"name": "wardori_diff", "arguments": map[string]any{"base_report": basePath, "head_report": headPath}}},
		{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{"name": "wardori_explain", "arguments": map[string]any{"report": headPath, "rule_id": "GHSA-1111-2222-3333"}}},
		{"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": map[string]any{"name": "wardori_fix_plan", "arguments": map[string]any{"directory": tmp, "report": headPath}}},
		{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": map[string]any{"name": "wardori_container_scan", "arguments": map[string]any{"image": "--bad-flag"}}},
		{"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": map[string]any{"name": "wardori_scan", "arguments": map[string]any{"directory": tmp, "only": []string{"invalid-kind"}}}},
		{"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": map[string]any{"name": "wardori_verify", "arguments": map[string]any{"directory": cleanRepo}}},
		{"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": map[string]any{"name": "wardori_verify", "arguments": map[string]any{"directory": unlockedRepo}}},
		{"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": map[string]any{"name": "wardori_verify", "arguments": map[string]any{"directory": cleanRepo, "base": "--bad-ref"}}},
	})

	if len(resps) != 11 {
		t.Fatalf("expected 11 JSON-RPC responses (notification excluded), got %d", len(resps))
	}

	// 1. tools/list must expose all 8 tools.
	gotTools := map[string]bool{}
	for _, tool := range resps[1].Result.Tools {
		gotTools[tool.Name] = true
	}
	wantTools := []string{
		"wardori_scan",
		"wardori_explain",
		"wardori_fix_plan",
		"wardori_tools_status",
		"wardori_diff",
		"wardori_container_scan",
		"wardori_verify",
		"wardori_admit",
	}
	if len(gotTools) != len(wantTools) {
		t.Errorf("tools/list count = %d, want %d (got %v)", len(gotTools), len(wantTools), gotTools)
	}
	for _, want := range wantTools {
		if !gotTools[want] {
			t.Errorf("tools/list missing expected tool %q (got %v)", want, gotTools)
		}
	}

	// 2. wardori_tools_status returns valid JSON containing "tools".
	if resps[2].Result.IsError || len(resps[2].Result.Content) == 0 || !strings.Contains(resps[2].Result.Content[0].Text, `"tools"`) {
		t.Errorf("wardori_tools_status unexpected response: %+v", resps[2])
	}

	// 3. wardori_diff detects exactly 1 added, 1 fixed, 1 known.
	if resps[3].Result.IsError || len(resps[3].Result.Content) == 0 {
		t.Fatalf("wardori_diff failed: %+v", resps[3])
	}
	var diffOut struct {
		AddedCount int `json:"addedCount"`
		FixedCount int `json:"fixedCount"`
		KnownCount int `json:"knownCount"`
		Added      []struct {
			RuleID string `json:"ruleId"`
		} `json:"added"`
		Fixed []struct {
			RuleID string `json:"ruleId"`
		} `json:"fixed"`
	}
	if err := json.Unmarshal([]byte(resps[3].Result.Content[0].Text), &diffOut); err != nil {
		t.Fatalf("unmarshal wardori_diff: %v", err)
	}
	if diffOut.AddedCount != 1 || diffOut.FixedCount != 1 || diffOut.KnownCount != 1 {
		t.Errorf("diff counts = (%d, %d, %d), want (1, 1, 1)", diffOut.AddedCount, diffOut.FixedCount, diffOut.KnownCount)
	}
	if len(diffOut.Added) != 1 || diffOut.Added[0].RuleID != "wdr-go-sql-injection" {
		t.Errorf("unexpected added findings: %+v", diffOut.Added)
	}
	if len(diffOut.Fixed) != 1 || diffOut.Fixed[0].RuleID != "CVE-2024-0002" {
		t.Errorf("unexpected fixed findings: %+v", diffOut.Fixed)
	}

	// 4. wardori_explain resolves finding by alias.
	if resps[4].Result.IsError || len(resps[4].Result.Content) == 0 || !strings.Contains(resps[4].Result.Content[0].Text, `"CVE-2024-0001"`) {
		t.Errorf("wardori_explain alias lookup failed: %+v", resps[4])
	}

	// 5. wardori_fix_plan returns readOnly=true and automatic upgrade for django.
	if resps[5].Result.IsError || len(resps[5].Result.Content) == 0 {
		t.Fatalf("wardori_fix_plan failed: %+v", resps[5])
	}
	fixText := resps[5].Result.Content[0].Text
	if !strings.Contains(fixText, `"readOnly": true`) || !strings.Contains(fixText, `"3.2.13"`) {
		t.Errorf("wardori_fix_plan unexpected output: %s", fixText)
	}

	// 6. wardori_container_scan rejects flag-like image ref (fail-closed).
	if !resps[6].Result.IsError || len(resps[6].Result.Content) == 0 || !strings.Contains(resps[6].Result.Content[0].Text, "invalid image reference") {
		t.Errorf("wardori_container_scan did not reject invalid image ref: %+v", resps[6])
	}

	// 7. wardori_scan rejects unknown kind (fail-closed).
	if !resps[7].Result.IsError || len(resps[7].Result.Content) == 0 || !strings.Contains(resps[7].Result.Content[0].Text, "unknown kind") {
		t.Errorf("wardori_scan did not reject invalid kind: %+v", resps[7])
	}

	// 8. wardori_verify on clean repo returns status="clean" and incomplete=false.
	if resps[8].Result.IsError || len(resps[8].Result.Content) == 0 {
		t.Fatalf("wardori_verify clean failed: %+v", resps[8])
	}
	var verifyClean struct {
		Status     string `json:"status"`
		Incomplete bool   `json:"incomplete"`
		BaseRef    string `json:"baseRef"`
	}
	if err := json.Unmarshal([]byte(resps[8].Result.Content[0].Text), &verifyClean); err != nil {
		t.Fatalf("unmarshal wardori_verify clean: %v", err)
	}
	if verifyClean.Status != "clean" || verifyClean.Incomplete || verifyClean.BaseRef != "HEAD" {
		t.Errorf("unexpected clean verify output: %+v", verifyClean)
	}

	// 9. wardori_verify on repo with missing lockfile MUST fail closed with incomplete=true.
	if resps[9].Result.IsError || len(resps[9].Result.Content) == 0 {
		t.Fatalf("wardori_verify unlocked failed unexpectedly: %+v", resps[9])
	}
	var verifyUnlocked struct {
		Status       string   `json:"status"`
		Incomplete   bool     `json:"incomplete"`
		CoverageGaps []string `json:"coverageGaps"`
	}
	if err := json.Unmarshal([]byte(resps[9].Result.Content[0].Text), &verifyUnlocked); err != nil {
		t.Fatalf("unmarshal wardori_verify unlocked: %v", err)
	}
	if !verifyUnlocked.Incomplete || verifyUnlocked.Status != "incomplete" || len(verifyUnlocked.CoverageGaps) == 0 {
		t.Errorf("wardori_verify did not fail closed on missing lockfile: %+v", verifyUnlocked)
	}

	// 10. wardori_verify rejects flag-like base ref (fail-closed).
	if !resps[10].Result.IsError || len(resps[10].Result.Content) == 0 || !strings.Contains(resps[10].Result.Content[0].Text, "invalid --base ref") {
		t.Errorf("wardori_verify did not reject invalid base ref: %+v", resps[10])
	}
}

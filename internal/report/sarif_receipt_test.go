package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

type vendoredSARIFSchema struct {
	Version                  string   `json:"version"`
	RequiredRootFields       []string `json:"requiredRootFields"`
	RequiredRunFields        []string `json:"requiredRunFields"`
	RequiredInvocationFields []string `json:"requiredInvocationFields"`
	NotificationLevels       []string `json:"notificationLevels"`
	ResultLevels             []string `json:"resultLevels"`
	RequiredResultFields     []string `json:"requiredResultFields"`
	RequiredVcsFields        []string `json:"requiredVcsFields"`
}

func validateSARIFOffline(t *testing.T, raw string) map[string]any {
	t.Helper()
	sb, err := os.ReadFile(filepath.Join("testdata", "sarif-2.1.0.json"))
	if err != nil {
		t.Fatalf("read vendored SARIF schema: %v", err)
	}
	var schema vendoredSARIFSchema
	if err := json.Unmarshal(sb, &schema); err != nil {
		t.Fatalf("parse vendored SARIF schema: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\n%s", err, raw)
	}
	for _, f := range schema.RequiredRootFields {
		if _, ok := doc[f]; !ok {
			t.Errorf("SARIF root missing required field %q", f)
		}
	}
	if doc["version"] != schema.Version {
		t.Errorf("SARIF version = %v, want %q", doc["version"], schema.Version)
	}
	runs, ok := doc["runs"].([]any)
	if !ok || len(runs) == 0 {
		t.Fatalf("SARIF runs must be non-empty array")
	}
	for ri, rAny := range runs {
		run, ok := rAny.(map[string]any)
		if !ok {
			t.Fatalf("runs[%d] is not an object", ri)
		}
		for _, f := range schema.RequiredRunFields {
			if _, ok := run[f]; !ok {
				t.Errorf("runs[%d] missing required field %q", ri, f)
			}
		}
		tool := run["tool"].(map[string]any)
		driver := tool["driver"].(map[string]any)
		if _, ok := driver["name"].(string); !ok {
			t.Errorf("runs[%d].tool.driver.name missing", ri)
		}
		if _, ok := driver["rules"].([]any); !ok {
			t.Errorf("runs[%d].tool.driver.rules must be array, got %T", ri, driver["rules"])
		}
		results, ok := run["results"].([]any)
		if !ok {
			t.Errorf("runs[%d].results must be array, got %T", ri, run["results"])
		}
		for j, resAny := range results {
			res := resAny.(map[string]any)
			for _, f := range schema.RequiredResultFields {
				if _, ok := res[f]; !ok {
					t.Errorf("runs[%d].results[%d] missing required field %q", ri, j, f)
				}
			}
			lvl, _ := res["level"].(string)
			if !slices.Contains(schema.ResultLevels, lvl) {
				t.Errorf("runs[%d].results[%d].level = %q invalid", ri, j, lvl)
			}
			if _, ok := res["suppressions"].([]any); !ok {
				t.Errorf("runs[%d].results[%d].suppressions must be array", ri, j)
			}
		}
		invs, ok := run["invocations"].([]any)
		if !ok || len(invs) == 0 {
			t.Fatalf("runs[%d].invocations must be non-empty array", ri)
		}
		for j, invAny := range invs {
			inv := invAny.(map[string]any)
			for _, f := range schema.RequiredInvocationFields {
				if _, ok := inv[f]; !ok {
					t.Errorf("runs[%d].invocations[%d] missing required field %q", ri, j, f)
				}
			}
			notifs, ok := inv["toolExecutionNotifications"].([]any)
			if !ok {
				t.Errorf("runs[%d].invocations[%d].toolExecutionNotifications must be array", ri, j)
			}
			for k, nAny := range notifs {
				n := nAny.(map[string]any)
				lvl, _ := n["level"].(string)
				if !slices.Contains(schema.NotificationLevels, lvl) {
					t.Errorf("notification[%d].level = %q invalid", k, lvl)
				}
				if msg, ok := n["message"].(map[string]any); !ok || msg["text"] == nil {
					t.Errorf("notification[%d].message.text missing", k)
				}
			}
		}
		if vcsList, exists := run["versionControlProvenance"]; exists {
			arr, ok := vcsList.([]any)
			if !ok {
				t.Errorf("versionControlProvenance must be array")
			}
			for _, vAny := range arr {
				v := vAny.(map[string]any)
				for _, f := range schema.RequiredVcsFields {
					if val, ok := v[f].(string); !ok || val == "" {
						t.Errorf("versionControlProvenance missing required %q", f)
					}
				}
			}
		}
	}
	return doc
}

// Test 18: Coverage gap (Unlocked-only) sets executionSuccessful=false and notification with descriptor.id.
func TestSARIF_IncompleteCoverage_ExecutionSuccessfulFalse(t *testing.T) {
	t.Run("with coverage unlocked run only", func(t *testing.T) {
		r := &model.Report{
			SchemaVersion: 1,
			ToolVersion:   "0.6.0",
			Project:       "acme/app",
			Target:        "app",
			TargetType:    "directory",
			Scanners: []model.ScannerRun{
				{Name: "trivy", Kinds: []model.Kind{model.KindSCA}, Status: "ok"},
				{Name: "coverage", Kinds: []model.Kind{}, Status: "ok", Error: "dependencies not checked, versions are not pinned by a lockfile: package.json"},
			},
		}
		out := render(t, "sarif", r, Options{})
		doc := validateSARIFOffline(t, out)
		run := doc["runs"].([]any)[0].(map[string]any)
		inv := run["invocations"].([]any)[0].(map[string]any)
		if inv["executionSuccessful"] != false {
			t.Fatalf("executionSuccessful = %v, want false for unlocked coverage gap", inv["executionSuccessful"])
		}
		notifs := inv["toolExecutionNotifications"].([]any)
		foundDesc := false
		for _, nAny := range notifs {
			n := nAny.(map[string]any)
			if n["level"] == "error" {
				if desc, ok := n["descriptor"].(map[string]any); ok && desc["id"] != "" {
					foundDesc = true
				}
			}
		}
		if !foundDesc {
			t.Errorf("expected error notification with descriptor.id, got %+v", notifs)
		}
	})

	t.Run("with attached ReceiptInfo", func(t *testing.T) {
		r := sample()
		r.Findings = []model.Finding{}
		r.Receipt = &model.ReceiptInfo{
			Verdict:         "UNKNOWN_INCOMPLETE",
			ExitCode:        2,
			Complete:        false,
			DiffHash:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			PredicateDigest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			Reasons: []model.ReceiptReason{
				{Code: "UNLOCKED", Detail: "1 manifest(s) without lockfile"},
			},
		}
		out := render(t, "sarif", r, Options{})
		doc := validateSARIFOffline(t, out)
		run := doc["runs"].([]any)[0].(map[string]any)
		inv := run["invocations"].([]any)[0].(map[string]any)
		if inv["executionSuccessful"] != false {
			t.Fatalf("executionSuccessful = %v, want false", inv["executionSuccessful"])
		}
		notifs := inv["toolExecutionNotifications"].([]any)
		foundUnlocked := false
		for _, nAny := range notifs {
			n := nAny.(map[string]any)
			if n["level"] == "error" {
				if desc, ok := n["descriptor"].(map[string]any); ok && desc["id"] == "UNLOCKED" {
					foundUnlocked = true
				}
			}
		}
		if !foundUnlocked {
			t.Errorf("expected error notification with descriptor.id=UNLOCKED, got %+v", notifs)
		}
		props, ok := run["properties"].(map[string]any)
		if !ok {
			t.Fatalf("run.properties missing")
		}
		rc, ok := props["wardoriReceipt"].(map[string]any)
		if !ok {
			t.Fatalf("run.properties.wardoriReceipt missing")
		}
		if rc["verdict"] != "UNKNOWN_INCOMPLETE" || rc["predicateDigest"] != r.Receipt.PredicateDigest {
			t.Errorf("unexpected wardoriReceipt properties: %+v", rc)
		}
	})
}

// Test 19: Empty arrays are always [] and never null.
func TestSARIF_EmptyArraysNotNull(t *testing.T) {
	r := &model.Report{
		SchemaVersion: 1,
		ToolVersion:   "0.6.0",
		Project:       "empty",
		Target:        "empty",
		TargetType:    "directory",
		StartedAt:     time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC),
		FinishedAt:    time.Date(2026, 12, 25, 10, 0, 1, 0, time.UTC),
		Scanners: []model.ScannerRun{
			{Name: "gitleaks", Kinds: []model.Kind{model.KindSecret}, Status: "ok"},
		},
	}
	out := render(t, "sarif", r, Options{})
	doc := validateSARIFOffline(t, out)
	run := doc["runs"].([]any)[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	inv := run["invocations"].([]any)[0].(map[string]any)

	if arr, ok := run["results"].([]any); !ok || arr == nil {
		t.Errorf("results is not [] : %#v", run["results"])
	}
	if arr, ok := driver["rules"].([]any); !ok || arr == nil {
		t.Errorf("rules is not [] : %#v", driver["rules"])
	}
	if arr, ok := inv["toolExecutionNotifications"].([]any); !ok || arr == nil {
		t.Errorf("toolExecutionNotifications is not [] : %#v", inv["toolExecutionNotifications"])
	}

	// Also verify suppressions is [] on a result with no suppressions.
	r2 := sample()
	out2 := render(t, "sarif", r2, Options{})
	doc2 := validateSARIFOffline(t, out2)
	res0 := doc2["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)
	if arr, ok := res0["suppressions"].([]any); !ok || arr == nil {
		t.Errorf("result.suppressions is not [] : %#v", res0["suppressions"])
	}
}

// Test 20: versionControlProvenance (including diffHash & NO_VCS fallback) and partialFingerprints.
func TestSARIF_VersionControlProvenance_AndFingerprints(t *testing.T) {
	t.Run("with safe sourceRepo and diffHash", func(t *testing.T) {
		r := sample()
		r.Receipt = &model.ReceiptInfo{
			Verdict:         "FAIL_FINDINGS",
			ExitCode:        1,
			Complete:        true,
			Reasons:         []model.ReceiptReason{},
			DiffHash:        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			PredicateDigest: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		}
		out := render(t, "sarif", r, Options{})
		doc := validateSARIFOffline(t, out)
		run := doc["runs"].([]any)[0].(map[string]any)
		vcsArr, ok := run["versionControlProvenance"].([]any)
		if !ok || len(vcsArr) != 1 {
			t.Fatalf("versionControlProvenance missing: %#v", run["versionControlProvenance"])
		}
		vcs := vcsArr[0].(map[string]any)
		if vcs["revisionId"] != r.Commit || vcs["branch"] != "main" {
			t.Errorf("unexpected vcs: %+v", vcs)
		}
		vcsProps, ok := vcs["properties"].(map[string]any)
		if !ok || vcsProps["diffHash"] != r.Receipt.DiffHash {
			t.Errorf("missing vcs.properties.diffHash: %+v", vcs)
		}
		res0 := run["results"].([]any)[0].(map[string]any)
		pf := res0["partialFingerprints"].(map[string]any)
		for _, k := range []string{"wardori/v1", "wardori/receipt/v1", "primaryLocationLineHash"} {
			if pf[k] == "" || pf[k] == nil {
				t.Errorf("partialFingerprints missing %q: %+v", k, pf)
			}
		}
		auto, ok := run["automationDetails"].(map[string]any)
		if !ok || auto["id"] != "wardori/0123456789ab" {
			t.Errorf("automationDetails = %+v", auto)
		}
	})

	t.Run("commit present but SourceRepo empty omits provenance and emits NO_VCS notification", func(t *testing.T) {
		r := sample()
		r.SourceRepo = ""
		out := render(t, "sarif", r, Options{})
		doc := validateSARIFOffline(t, out)
		run := doc["runs"].([]any)[0].(map[string]any)
		if _, exists := run["versionControlProvenance"]; exists {
			t.Errorf("versionControlProvenance must be omitted when SourceRepo is empty")
		}
		inv := run["invocations"].([]any)[0].(map[string]any)
		notifs := inv["toolExecutionNotifications"].([]any)
		foundNoVCS := false
		for _, nAny := range notifs {
			n := nAny.(map[string]any)
			if desc, ok := n["descriptor"].(map[string]any); ok && desc["id"] == "NO_VCS" {
				foundNoVCS = true
			}
		}
		if !foundNoVCS {
			t.Errorf("expected NO_VCS notification when Commit is set but SourceRepo is empty, got %+v", notifs)
		}
	})
}

func TestSARIF_SuppressionsAlwaysEmptyArrayNotNull(t *testing.T) {
	// Zero-value sarifResult with nil Suppressions must still marshal "suppressions": [].
	raw, err := json.Marshal(sarifResult{
		RuleID:  "rule-1",
		Level:   "warning",
		Message: sarifMessage{Text: "msg"},
	})
	if err != nil {
		t.Fatalf("marshal sarifResult: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal sarifResult: %v", err)
	}
	sup, ok := m["suppressions"].([]any)
	if !ok || sup == nil {
		t.Errorf("sarifResult.suppressions = %#v (raw=%s), want empty JSON array []", m["suppressions"], raw)
	}

	// Every result emitted by writeSARIF must have suppressions as a non-null JSON array.
	out := render(t, "sarif", sample(), Options{})
	if bytes.Contains([]byte(out), []byte(`"suppressions": null`)) {
		t.Errorf("SARIF output contains null suppressions:\n%s", out)
	}
	doc := validateSARIFOffline(t, out)
	results := doc["runs"].([]any)[0].(map[string]any)["results"].([]any)
	if len(results) == 0 {
		t.Fatal("expected non-empty results")
	}
	for i, rAny := range results {
		res := rAny.(map[string]any)
		arr, ok := res["suppressions"].([]any)
		if !ok || arr == nil {
			t.Errorf("results[%d].suppressions = %#v, want non-null array", i, res["suppressions"])
		}
	}
}

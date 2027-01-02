package forge

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/fix"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

func completeGateReport(findings ...model.Finding) *model.Report {
	return &model.Report{
		SchemaVersion: 1,
		TargetType:    "directory",
		Scanners: []model.ScannerRun{
			{Name: "osv-scanner", Kinds: []model.Kind{model.KindSCA}, Status: "ok"},
			{Name: "trivy", Kinds: []model.Kind{model.KindSCA, model.KindIaC, model.KindLicense}, Status: "ok"},
			{Name: "opengrep", Kinds: []model.Kind{model.KindCode}, Status: "ok"},
			{Name: "gitleaks", Kinds: []model.Kind{model.KindSecret}, Status: "ok"},
			{Name: "coverage", Kinds: []model.Kind{}, Status: "ok"},
		},
		Findings: findings,
	}
}

func passingGateOpts() FixGateOptions {
	return FixGateOptions{
		BuildCommand: "true",
		TestCommand:  `echo '{"discovered":2,"passed":2,"failed":0}'`,
		Timeout:      30 * time.Second,
		Rescan: func(_ context.Context, dir string) (*model.Report, error) {
			data, err := os.ReadFile(filepath.Join(dir, "requirements.txt"))
			if err != nil {
				return nil, err
			}
			if strings.Contains(string(data), "django==3.2.13") || strings.Contains(string(data), "django==3.2.14") {
				return completeGateReport(), nil
			}
			return completeGateReport(model.Finding{
				Fingerprint: "fp-django",
				Kind:        model.KindSCA,
				RuleID:      "CVE-1",
				Severity:    model.High,
				Sources:     []string{"osv-scanner"},
				Package: &model.Package{
					Ecosystem: "pypi",
					Name:      "django",
					Version:   "3.2",
					File:      "requirements.txt",
					Direct:    true,
				},
			}), nil
		},
	}
}

// Case 14: Evidence Markdown and JSON include all required fields; JSON
// round-trips, and secrets/full test output are absent.
func TestGate4_Case14_RemediationEvidenceMarkdownJSON(t *testing.T) {
	t.Run("unverified status refuses to emit evidence", func(t *testing.T) {
		ev := RemediationEvidence{Status: fix.GateUnverified}
		if md, err := ev.MarkdownJSON(); err == nil || md != "" {
			t.Fatalf("expected error for UNVERIFIED evidence, got md=%q err=%v", md, err)
		}
	})

	t.Run("verified evidence contains required fields, round-trips, redacts secrets", func(t *testing.T) {
		ev := RemediationEvidence{
			Status: fix.GateVerified,
			Fixes: []fix.Upgrade{{
				Ecosystem: "npm",
				Name:      "lodash",
				From:      "4.17.15",
				To:        "4.17.21",
				File:      "package-lock.json",
				Fixes:     []string{"CVE-2021-23337"},
			}},
			Relock: []fix.RelockResult{{
				Manager:      "npm",
				Version:      "10.9.0",
				Command:      "npm install --package-lock-only --ignore-scripts --registry=https://user:ghp_secret1234567890@registry.npmjs.org",
				Lockfile:     "package-lock.json",
				BeforeSHA256: "aaa",
				AfterSHA256:  "bbb",
				Stable:       true,
			}},
			Build: fix.CommandResult{
				Command:  "npm run build",
				Started:  true,
				ExitCode: 0,
				Duration: 120 * time.Millisecond,
				Error:    "Bearer super-secret-token-value RAW_BUILD_OUTPUT_LINE",
			},
			Test: fix.CommandResult{
				Command:    "npm test",
				Started:    true,
				ExitCode:   0,
				Duration:   450 * time.Millisecond,
				Discovered: 12,
				Passed:     12,
				Failed:     0,
				Error:      "RAW_FULL_TEST_OUTPUT_SHOULD_NOT_APPEAR ghp_secret1234567890",
			},
			CoverageReceipt: fix.BuildCoverageReceipt("base123", "tree456", completeGateReport(), fix.RequiredDirectoryKinds()),
			RatePolicy:      RatePolicyText,
		}

		md, err := ev.MarkdownJSON()
		if err != nil {
			t.Fatalf("MarkdownJSON failed: %v", err)
		}
		for _, want := range []string{
			"Remediation Evidence Block",
			"VERIFIED",
			"CVE-2021-23337",
			"lodash",
			"4.17.15",
			"4.17.21",
			"10.9.0",
			"--ignore-scripts",
			"npm run build",
			"npm test",
			"12",
			ev.CoverageReceipt.Digest,
			RatePolicyText,
			"```json",
		} {
			if !strings.Contains(md, want) {
				t.Errorf("evidence markdown missing %q:\n%s", want, md)
			}
		}
		for _, forbidden := range []string{
			"ghp_secret1234567890",
			"super-secret-token-value",
			"RAW_FULL_TEST_OUTPUT_SHOULD_NOT_APPEAR",
			"RAW_BUILD_OUTPUT_LINE",
		} {
			if strings.Contains(md, forbidden) {
				t.Errorf("evidence leaked forbidden content %q:\n%s", forbidden, md)
			}
		}

		// Extract fenced JSON and verify it round-trips cleanly.
		_, after, ok := strings.Cut(md, "```json\n")
		if !ok {
			t.Fatalf("missing fenced json block:\n%s", md)
		}
		rawJSON, _, ok := strings.Cut(after, "\n```")
		if !ok {
			t.Fatalf("unterminated fenced json block:\n%s", md)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
			t.Fatalf("fenced json invalid: %v\n%s", err, rawJSON)
		}
		if parsed["status"] != "VERIFIED" || parsed["rate_policy"] != RatePolicyText {
			t.Errorf("unexpected json fields: %+v", parsed)
		}
	})
}

// Case 15: Open and update PR flows do not push/create/edit on UNVERIFIED;
// update failure leaves the pre-existing branch and PR unchanged.
func TestGate4_Case15_UnverifiedBlocksPushAndPreservesExistingPR(t *testing.T) {
	t.Run("open PR blocked on UNVERIFIED leaves remote and API clean", func(t *testing.T) {
		e := newUpdateEnv(t, GitHub)
		failGate := passingGateOpts()
		failGate.TestCommand = "echo 'boom' >&2; exit 1"

		url, err := openVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.13"), "Body", func(r Repo, tok string) (*Client, error) {
			c, err := New(r, tok)
			if err == nil {
				c.BaseURL = e.api.URL
			}
			return c, err
		}, failGate)
		if err == nil || url != "" {
			t.Fatalf("expected UNVERIFIED error, got url=%q err=%v", url, err)
		}
		if e.countPushes() != 0 || len(e.api.writes) != 0 {
			t.Errorf("unverified open pushed=%d writes=%v", e.countPushes(), e.api.writes)
		}
		if got := gitOut(t, e.bare, "for-each-ref", "--format=%(refname)"); got != "refs/heads/main" {
			t.Errorf("unexpected remote refs: %s", got)
		}
		if left, _ := os.ReadDir(os.Getenv("TMPDIR")); len(left) != 0 {
			t.Errorf("temporary files left: %v", left)
		}
	})

	t.Run("update PR failure preserves pre-existing branch and PR", func(t *testing.T) {
		e := newUpdateEnv(t, GitHub)
		newClient := func(r Repo, tok string) (*Client, error) {
			c, err := New(r, tok)
			if err == nil {
				c.BaseURL = e.api.URL
			}
			return c, err
		}

		// First verified open succeeds and embeds Remediation Evidence Block.
		pr, err := updateVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.13"), "Body", newClient, passingGateOpts())
		if err != nil || pr.Status != Opened {
			t.Fatalf("initial verified open failed: pr=%+v err=%v", pr, err)
		}
		if !strings.Contains(e.api.prs[0].body, "Remediation Evidence Block") || !strings.Contains(e.api.prs[0].body, "VERIFIED") {
			t.Errorf("opened PR body missing Remediation Evidence Block:\n%s", e.api.prs[0].body)
		}

		origSHA := e.sha(e.branch)
		origBody := e.api.prs[0].body
		origTitle := e.api.prs[0].title
		pushesBefore := e.countPushes()
		writesBefore := len(e.api.writes)

		// Second update introduces a new finding -> UNVERIFIED.
		regressingGate := passingGateOpts()
		regressingGate.Rescan = func(_ context.Context, dir string) (*model.Report, error) {
			data, _ := os.ReadFile(filepath.Join(dir, "requirements.txt"))
			if strings.Contains(string(data), "django==3.2.14") {
				return completeGateReport(model.Finding{
					Fingerprint: "fp-regression",
					Kind:        model.KindCode,
					RuleID:      "RULE-NEW-REGRESSION",
					Severity:    model.High,
					Sources:     []string{"opengrep"},
					Location:    model.Location{File: "app.py", StartLine: 1},
				}), nil
			}
			return completeGateReport(model.Finding{
				Fingerprint: "fp-django",
				Kind:        model.KindSCA,
				RuleID:      "CVE-1",
				Severity:    model.High,
				Sources:     []string{"osv-scanner"},
				Package:     &model.Package{Ecosystem: "pypi", Name: "django", Version: "3.2", File: "requirements.txt", Direct: true},
			}), nil
		}

		res, err := updateVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.14"), "Body", newClient, regressingGate)
		if err == nil || res.Status != "" {
			t.Fatalf("expected UNVERIFIED update error, got res=%+v err=%v", res, err)
		}
		if e.countPushes() != pushesBefore || len(e.api.writes) != writesBefore {
			t.Errorf("failed update mutated remote/API: pushes %d->%d writes %d->%d", pushesBefore, e.countPushes(), writesBefore, len(e.api.writes))
		}
		if e.sha(e.branch) != origSHA {
			t.Errorf("existing branch moved from %s to %s", origSHA, e.sha(e.branch))
		}
		if e.api.prs[0].body != origBody || e.api.prs[0].title != origTitle {
			t.Errorf("existing PR was mutated")
		}
	})
}

// Case 16: The fifth new PR in a rolling week is allowed, the sixth is refused,
// an update does not consume quota, and API failure refuses a new PR.
func TestGate4_Case16_WeeklyPRRateLimiter(t *testing.T) {
	for _, provider := range []string{GitHub, GitLab} {
		t.Run(provider, func(t *testing.T) {
			e := newUpdateEnv(t, provider)
			newClient := func(r Repo, tok string) (*Client, error) {
				c, err := New(r, tok)
				if err == nil {
					c.BaseURL = e.api.URL
				}
				return c, err
			}

			// Seed 4 recent Wardori fix PRs + 1 older than 7 days + 1 non-Wardori PR + 1 fork PR.
			now := time.Now().UTC()
			for i := 1; i <= 4; i++ {
				e.api.add(statefulPR{
					state:     "closed",
					head:      "wardori/fix-recent00000" + string(rune('0'+i)),
					base:      "main",
					title:     "recent",
					createdAt: now.Add(-time.Duration(i) * 24 * time.Hour),
				})
			}
			e.api.add(statefulPR{state: "closed", head: "wardori/fix-old000000001", base: "main", createdAt: now.Add(-8 * 24 * time.Hour)})
			e.api.add(statefulPR{state: "open", head: "feat/unrelated", base: "main", createdAt: now.Add(-1 * time.Hour)})
			e.api.add(statefulPR{state: "open", head: "wardori/fix-fork00000001", base: "main", fork: true, createdAt: now.Add(-1 * time.Hour)})

			// 5th new PR in rolling 7 days is ALLOWED.
			pr, err := updateVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.13"), "Body", newClient, passingGateOpts())
			if err != nil || pr.Status != Opened {
				t.Fatalf("5th PR should be allowed, got pr=%+v err=%v", pr, err)
			}

			// Updating that existing PR does NOT consume a new slot even though we are now at 5/5.
			pr, err = updateVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.14"), "Body", newClient, passingGateOpts())
			if err != nil || pr.Status != Updated {
				t.Fatalf("update to existing PR must not consume quota, got pr=%+v err=%v", pr, err)
			}

			// 6th new PR (via OpenVerifiedFixPR for a new branch) is REFUSED before push/create.
			pushesBefore := e.countPushes()
			writesBefore := len(e.api.writes)
			url, err := openVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.14"), "Body", newClient, passingGateOpts())
			var rle *RateLimitError
			if !errors.As(err, &rle) || url != "" || rle.Decision.Allowed || rle.Decision.CreatedLast7Days != 5 || rle.Decision.Limit != 5 {
				t.Fatalf("6th PR should fail with RateLimitError (5/5), got url=%q err=%v", url, err)
			}
			if e.countPushes() != pushesBefore || len(e.api.writes) != writesBefore {
				t.Errorf("rate-limited PR must not push or call POST: pushes %d->%d writes %d->%d", pushesBefore, e.countPushes(), writesBefore, len(e.api.writes))
			}

			// API failure fails closed and refuses a new PR.
			e.api.fail = "GET"
			url, err = openVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.15"), "Body", newClient, passingGateOpts())
			if err == nil || url != "" {
				t.Fatalf("API error during rate limit check must fail closed, got url=%q err=%v", url, err)
			}
			if e.countPushes() != pushesBefore {
				t.Errorf("API error on rate limit check must not push")
			}
		})
	}
}

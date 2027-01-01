package forge

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/fix"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	// WeeklyFixPRLimit is the hard cap on new Wardori fix PRs per repository per rolling 7 days.
	WeeklyFixPRLimit = 5
	// DefaultFixBranchPrefix matches both OpenFixPR (wardori/fix-*) and UpdateFixPR (wardori/fixes-*).
	DefaultFixBranchPrefix = "wardori/fix"
	// evidenceHeading starts every Remediation Evidence Block; fit never cuts one.
	evidenceHeading = "## Remediation Evidence Block\n"
	// RatePolicyText is embedded in every Remediation Evidence Block.
	RatePolicyText = "max 5 new Wardori fix PRs per repository per rolling 7 days"
)

// RemediationEvidence holds the verified Gate 4 proof embedded in PR descriptions.
type RemediationEvidence struct {
	Status          fix.GateStatus
	Fixes           []fix.Upgrade
	Relock          []fix.RelockResult
	Build, Test     fix.CommandResult
	CoverageReceipt fix.CoverageReceipt
	RatePolicy      string
}

// RateDecision reports the server-side weekly Wardori fix PR quota check.
type RateDecision struct {
	CreatedLast7Days int
	Limit            int
	Allowed          bool
}

// PRRateLimiter enforces the rolling 7-day PR creation limit via the forge API.
type PRRateLimiter interface {
	Check(ctx context.Context, repo Repo, branchPrefix string) (RateDecision, error)
}

// RateLimitError is returned when creating a new Wardori fix PR would exceed WeeklyFixPRLimit.
type RateLimitError struct {
	Decision RateDecision
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("rate limited: %d/%d new Wardori fix PRs created in the last 7 days (%s); consolidate remaining upgrades into an existing PR or retry later",
		e.Decision.CreatedLast7Days, e.Decision.Limit, RatePolicyText)
}

// FixGateOptions configures the mandatory Gate 4 verification pipeline for PR workflows.
type FixGateOptions struct {
	BuildCommand string
	TestCommand  string
	Timeout      time.Duration
	Rescan       fix.RescanFunc
	RateLimiter  PRRateLimiter
	BranchPrefix string
}

type evidenceJSON struct {
	SchemaVersion   int                 `json:"schema_version"`
	Status          fix.GateStatus      `json:"status"`
	Fixes           []evidenceFix       `json:"fixes"`
	Relock          []evidenceRelock    `json:"relock"`
	Build           evidenceCommand     `json:"build"`
	Test            evidenceTestCommand `json:"test"`
	CoverageReceipt fix.CoverageReceipt `json:"coverage_receipt"`
	RatePolicy      string              `json:"rate_policy"`
}

type evidenceFix struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	From      string   `json:"from"`
	To        string   `json:"to"`
	File      string   `json:"file"`
	Fixes     []string `json:"fixes"`
}

type evidenceRelock struct {
	Manager      string `json:"manager"`
	Version      string `json:"version"`
	Command      string `json:"command"`
	Lockfile     string `json:"lockfile"`
	BeforeSHA256 string `json:"before_sha256"`
	AfterSHA256  string `json:"after_sha256"`
	Stable       bool   `json:"stable"`
	CleanDiff    bool   `json:"clean_diff"`
}

type evidenceCommand struct {
	Command    string `json:"command"`
	Started    bool   `json:"started"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	TimedOut   bool   `json:"timed_out"`
}

type evidenceTestCommand struct {
	Command    string `json:"command"`
	Started    bool   `json:"started"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	TimedOut   bool   `json:"timed_out"`
	Discovered int    `json:"discovered"`
	Passed     int    `json:"passed"`
	Failed     int    `json:"failed"`
}

func cleanEvidenceString(s string) string {
	return sanitizeText(fix.RedactSensitive(strings.TrimSpace(s)))
}

func cleanEvidenceRaw(s string) string {
	s = fix.RedactSensitive(strings.TrimSpace(s))
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// MarkdownJSON renders one versioned Remediation Evidence Block (Markdown + fenced JSON).
// It fails closed unless Status is GateVerified.
func (e RemediationEvidence) MarkdownJSON() (string, error) {
	if e.Status != fix.GateVerified {
		return "", fmt.Errorf("cannot render remediation evidence for status %q", e.Status)
	}
	policy := cmp.Or(cleanEvidenceRaw(e.RatePolicy), RatePolicyText)

	fixes := make([]evidenceFix, 0, len(e.Fixes))
	for _, u := range e.Fixes {
		ids := make([]string, 0, len(u.Fixes))
		for _, id := range u.Fixes {
			ids = append(ids, cleanEvidenceRaw(id))
		}
		slices.Sort(ids)
		fixes = append(fixes, evidenceFix{
			Ecosystem: cleanEvidenceRaw(u.Ecosystem),
			Name:      cleanEvidenceRaw(u.Name),
			From:      cleanEvidenceRaw(u.From),
			To:        cleanEvidenceRaw(u.To),
			File:      cleanEvidenceRaw(u.File),
			Fixes:     ids,
		})
	}

	relocks := make([]evidenceRelock, 0, len(e.Relock))
	for _, r := range e.Relock {
		relocks = append(relocks, evidenceRelock{
			Manager:      cleanEvidenceRaw(r.Manager),
			Version:      cleanEvidenceRaw(r.Version),
			Command:      cleanEvidenceRaw(r.Command),
			Lockfile:     cleanEvidenceRaw(r.Lockfile),
			BeforeSHA256: cleanEvidenceRaw(r.BeforeSHA256),
			AfterSHA256:  cleanEvidenceRaw(r.AfterSHA256),
			Stable:       r.Stable,
			CleanDiff:    r.Stable,
		})
	}

	receipt := e.CoverageReceipt
	receipt.BaseSHA = cleanEvidenceRaw(receipt.BaseSHA)
	receipt.PatchedTree = cleanEvidenceRaw(receipt.PatchedTree)
	receipt.Digest = cleanEvidenceRaw(receipt.Digest)
	if receipt.RequiredKinds == nil {
		receipt.RequiredKinds = fix.RequiredDirectoryKinds()
	}
	if receipt.CompleteKinds == nil {
		receipt.CompleteKinds = []model.Kind{}
	}
	if receipt.Gaps == nil {
		receipt.Gaps = []string{}
	}
	if receipt.FindingIDs == nil {
		receipt.FindingIDs = []string{}
	}
	sanitizedRuns := make([]fix.ScannerReceipt, 0, len(receipt.ScannerRuns))
	for _, sr := range receipt.ScannerRuns {
		sr.Name = cleanEvidenceRaw(sr.Name)
		sr.Status = cleanEvidenceRaw(sr.Status)
		sr.Error = cleanEvidenceRaw(sr.Error)
		sanitizedRuns = append(sanitizedRuns, sr)
	}
	receipt.ScannerRuns = sanitizedRuns

	payload := evidenceJSON{
		SchemaVersion: 1,
		Status:        fix.GateVerified,
		Fixes:         fixes,
		Relock:        relocks,
		Build: evidenceCommand{
			Command:    cleanEvidenceRaw(e.Build.Command),
			Started:    e.Build.Started,
			ExitCode:   e.Build.ExitCode,
			DurationMS: e.Build.Duration.Milliseconds(),
			TimedOut:   e.Build.TimedOut,
		},
		Test: evidenceTestCommand{
			Command:    cleanEvidenceRaw(e.Test.Command),
			Started:    e.Test.Started,
			ExitCode:   e.Test.ExitCode,
			DurationMS: e.Test.Duration.Milliseconds(),
			TimedOut:   e.Test.TimedOut,
			Discovered: e.Test.Discovered,
			Passed:     e.Test.Passed,
			Failed:     e.Test.Failed,
		},
		CoverageReceipt: receipt,
		RatePolicy:      policy,
	}

	rawJSON, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString(evidenceHeading + "\n")
	fmt.Fprintf(&b, "- **Status:** `%s`\n", payload.Status)
	fmt.Fprintf(&b, "- **Rate Policy:** %s\n", sanitizeText(policy))
	if len(fixes) > 0 {
		b.WriteString("- **Verified Upgrades:**\n")
		for _, f := range fixes {
			ruleList := "none"
			if len(f.Fixes) > 0 {
				escaped := make([]string, len(f.Fixes))
				for i, id := range f.Fixes {
					escaped[i] = sanitizeText(id)
				}
				ruleList = strings.Join(escaped, ", ")
			}
			fmt.Fprintf(&b, "  - `%s` `%s` -> `%s` (%s)\n", sanitizeText(f.Name), sanitizeText(f.From), sanitizeText(f.To), ruleList)
		}
	}
	if len(relocks) > 0 {
		b.WriteString("- **Safe Relock:**\n")
		for _, r := range relocks {
			fmt.Fprintf(&b, "  - `%s` (`%s`): `%s` (clean diff & stable: `%t`)\n",
				sanitizeText(r.Manager), sanitizeText(r.Version), sanitizeText(r.Command), r.CleanDiff)
		}
	}
	fmt.Fprintf(&b, "- **Build:** `%s` — exit `%d` in `%dms`\n",
		sanitizeText(payload.Build.Command), payload.Build.ExitCode, payload.Build.DurationMS)
	fmt.Fprintf(&b, "- **Tests:** `%s` — exit `%d` in `%dms` (`%d` discovered, `%d` passed, `%d` failed)\n",
		sanitizeText(payload.Test.Command), payload.Test.ExitCode, payload.Test.DurationMS,
		payload.Test.Discovered, payload.Test.Passed, payload.Test.Failed)

	kinds := make([]string, len(receipt.CompleteKinds))
	for i, k := range receipt.CompleteKinds {
		kinds[i] = string(k)
	}
	fmt.Fprintf(&b, "- **Post-Fix Coverage Receipt:** `%s` (complete kinds: %s)\n\n",
		sanitizeText(receipt.Digest), cmp.Or(strings.Join(kinds, ", "), "none"))
	b.WriteString("```json\n")
	b.Write(rawJSON)
	b.WriteString("\n```\n")
	return b.String(), nil
}

// Check counts Wardori fix PRs created in the last rolling 7 days via the forge API.
// It fails closed on API or timestamp parse errors, and when it cannot read the
// list far enough to tell that the limit is not reached.
func (c *Client) Check(ctx context.Context, repo Repo, branchPrefix string) (RateDecision, error) {
	prefix := cmp.Or(strings.TrimSpace(branchPrefix), DefaultFixBranchPrefix)
	nowFn := c.now
	if nowFn == nil {
		nowFn = time.Now
	}
	cutoff := nowFn().UTC().Add(-7 * 24 * time.Hour)
	decision := RateDecision{Limit: WeeklyFixPRLimit, Allowed: false}

	count, complete := 0, false
	for page := 1; page <= maxPages; page++ {
		if c.repo.Provider == GitHub {
			var prs []struct {
				CreatedAt string `json:"created_at"`
				Head      struct {
					Ref  string `json:"ref"`
					Repo *struct {
						FullName string `json:"full_name"`
					} `json:"repo"`
				} `json:"head"`
			}
			q := url.Values{
				"state":     {"all"},
				"sort":      {"created"},
				"direction": {"desc"},
				"per_page":  {fmt.Sprint(pageSize)},
				"page":      {fmt.Sprint(page)},
			}
			header, err := c.send(ctx, http.MethodGet, c.repoPath("/pulls"), q, nil, &prs)
			if err != nil {
				return decision, err
			}
			olderReached := false
			for _, pr := range prs {
				if pr.Head.Repo != nil && pr.Head.Repo.FullName != "" &&
					!strings.EqualFold(pr.Head.Repo.FullName, c.repo.Owner+"/"+c.repo.Name) {
					continue
				}
				createdAt, err := parseForgeTime(pr.CreatedAt)
				if err != nil {
					return decision, fmt.Errorf("rate limit check: invalid PR created_at %q: %w", pr.CreatedAt, err)
				}
				if createdAt.Before(cutoff) {
					olderReached = true
					continue
				}
				if strings.HasPrefix(pr.Head.Ref, prefix) {
					count++
				}
			}
			if olderReached || len(prs) < pageSize && !hasNextPage(header) {
				complete = true
				break
			}
		} else {
			var mrs []struct {
				CreatedAt       string `json:"created_at"`
				SourceBranch    string `json:"source_branch"`
				SourceProjectID int64  `json:"source_project_id"`
				TargetProjectID int64  `json:"target_project_id"`
			}
			q := url.Values{
				"state":    {"all"},
				"order_by": {"created_at"},
				"sort":     {"desc"},
				"per_page": {fmt.Sprint(pageSize)},
				"page":     {fmt.Sprint(page)},
			}
			header, err := c.send(ctx, http.MethodGet, c.repoPath("/merge_requests"), q, nil, &mrs)
			if err != nil {
				return decision, err
			}
			olderReached := false
			for _, mr := range mrs {
				if mr.SourceProjectID != 0 && mr.TargetProjectID != 0 && mr.SourceProjectID != mr.TargetProjectID {
					continue
				}
				createdAt, err := parseForgeTime(mr.CreatedAt)
				if err != nil {
					return decision, fmt.Errorf("rate limit check: invalid MR created_at %q: %w", mr.CreatedAt, err)
				}
				if createdAt.Before(cutoff) {
					olderReached = true
					continue
				}
				if strings.HasPrefix(mr.SourceBranch, prefix) {
					count++
				}
			}
			if olderReached || len(mrs) < pageSize && !hasNextPage(header) {
				complete = true
				break
			}
		}
	}

	if !complete && count < WeeklyFixPRLimit {
		return decision, fmt.Errorf("rate limit check: the pull request list does not end within %d pages, so fewer than %d recent fix PRs cannot be confirmed", maxPages, WeeklyFixPRLimit)
	}
	decision.CreatedLast7Days = count
	decision.Allowed = count < WeeklyFixPRLimit
	return decision, nil
}

// hasNextPage reports whether GitHub or GitLab says that the list goes on,
// which a server with smaller pages than asked for does after a short one.
func hasNextPage(h http.Header) bool {
	return strings.Contains(h.Get("Link"), `rel="next"`) || h.Get("X-Next-Page") != ""
}

func parseForgeTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	return t.UTC(), err
}

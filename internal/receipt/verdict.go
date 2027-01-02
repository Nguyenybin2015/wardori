// Package receipt implements fail-closed coverage verdicts, input digest
// pinning, and in-toto Statement v1 coverage receipts for Wardori scans.
package receipt

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

// Verdict is the fail-closed decision for a scan.
type Verdict string

const (
	Pass              Verdict = "PASS"               // exit 0
	FailFindings      Verdict = "FAIL_FINDINGS"      // exit 1
	UnknownIncomplete Verdict = "UNKNOWN_INCOMPLETE" // exit 2
)

// ExitCode maps Verdict to the CLI exit code. Unknown or empty verdicts fail closed to 2.
func (v Verdict) ExitCode() int {
	switch v {
	case Pass:
		return 0
	case FailFindings:
		return 1
	default:
		return 2
	}
}

// Machine-readable reason codes recorded in coverage receipts and SARIF notifications.
const (
	ReasonScannerError   = "SCANNER_ERROR"
	ReasonScannerSkipped = "SCANNER_SKIPPED"
	ReasonUnreadable     = "UNREADABLE"
	ReasonUnlocked       = "UNLOCKED"
	ReasonKindUncovered  = "KIND_UNCOVERED"
	ReasonPolicyInvalid  = "POLICY_INVALID"
	ReasonNoCommit       = "NO_COMMIT"
	ReasonEmptyTarget    = "EMPTY_TARGET"
	ReasonNoneRan        = "NONE_RAN"
	ReasonDigestFailed   = "DIGEST_FAILED"
	ReasonPartialMode    = "PARTIAL_MODE"
)

// Reason describes a single coverage or trust gap.
type Reason struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Decision is the fail-closed outcome of Decide.
type Decision struct {
	Verdict    Verdict  `json:"verdict"`
	Complete   bool     `json:"complete"`
	Reasons    []Reason `json:"reasons"`
	Violations int      `json:"violations"`
}

// DecideOptions configures fail-closed coverage evaluation.
type DecideOptions struct {
	Requested     map[model.Kind]bool
	Partial       bool
	PolicyInvalid bool
	RequireCommit bool
	EmptyTarget   bool
	ExtraReasons  []Reason
}

// Decide evaluates a scan report, coverage walk, and violation count under
// fail-closed semantics:
//  1. Policy violations always yield FAIL_FINDINGS (exit 1) so real findings
//     are never masked; Complete is still set to false if any coverage gap exists.
//  2. Otherwise any coverage or trust gap yields UNKNOWN_INCOMPLETE (exit 2).
//  3. Otherwise PASS (exit 0).
func Decide(r *model.Report, cov scanner.Coverage, violations int, o DecideOptions) Decision {
	reasons := []Reason{}
	add := func(code, detail string) {
		reasons = append(reasons, Reason{
			Code:   sanitize(code),
			Detail: truncate(sanitize(detail), 200),
		})
	}

	hasNoCommit := false
	for _, er := range o.ExtraReasons {
		code := er.Code
		if code == "" {
			code = ReasonDigestFailed
		}
		if code == ReasonNoCommit {
			hasNoCommit = true
		}
		add(code, er.Detail)
	}

	if o.PolicyInvalid {
		add(ReasonPolicyInvalid, "policy file is invalid or unreadable")
	}

	requireCommit := o.RequireCommit || (r != nil && r.TargetType == scanner.TargetDirectory)
	if r == nil {
		if requireCommit && !hasNoCommit {
			add(ReasonNoCommit, "git commit could not be resolved")
		}
		add(ReasonNoneRan, "no scan report produced")
	} else {
		if requireCommit && !hasNoCommit && !gitCommitRe.MatchString(strings.ToLower(strings.TrimSpace(r.Commit))) {
			add(ReasonNoCommit, "git commit could not be resolved")
		}

		anyRan := false
		for _, s := range r.Scanners {
			if s.IsEnrichment() {
				continue
			}
			if s.Name == "coverage" {
				if s.Status == "error" && len(cov.Unreadable) == 0 {
					add(ReasonUnreadable, "coverage check failed")
				} else if s.Status == "ok" && s.Error != "" && len(cov.Unlocked) == 0 {
					add(ReasonUnlocked, "dependencies not fully covered by lockfiles")
				}
				continue
			}
			switch s.Status {
			case "ok":
				if len(s.Kinds) > 0 {
					anyRan = true
				}
				if s.Error != "" {
					add(ReasonScannerError, "scanner "+sanitize(s.Name)+" completed with gaps")
				}
			case "skipped":
				if skippedAffectsRequested(s.Kinds, o.Requested) {
					add(ReasonScannerSkipped, "scanner "+sanitize(s.Name)+" was skipped")
				}
			default: // "error" or unknown status
				add(ReasonScannerError, "scanner "+sanitize(s.Name)+" failed")
			}
		}

		if !anyRan {
			add(ReasonNoneRan, "no scanner completed")
		}

		if len(o.Requested) > 0 {
			req := make([]model.Kind, 0, len(o.Requested))
			for k, want := range o.Requested {
				if want {
					req = append(req, k)
				}
			}
			slices.Sort(req)
			for _, k := range req {
				if !r.Complete(k) {
					add(ReasonKindUncovered, "kind "+sanitize(string(k))+" was not completely scanned")
				}
			}
		}
	}

	if len(cov.Unreadable) > 0 {
		add(ReasonUnreadable, fmt.Sprintf("%d unreadable path(s)", len(cov.Unreadable)))
	}
	if len(cov.Unlocked) > 0 {
		add(ReasonUnlocked, fmt.Sprintf("%d manifest(s) without lockfile", len(cov.Unlocked)))
	}
	if o.EmptyTarget || (cov.Walked && cov.Files == 0) {
		add(ReasonEmptyTarget, "zero files analyzed")
	}
	if o.Partial {
		add(ReasonPartialMode, "allow-partial enabled; coverage cannot be certified as PASS")
	}

	complete := len(reasons) == 0
	verdict := Pass
	switch {
	case violations > 0:
		verdict = FailFindings
	case !complete:
		verdict = UnknownIncomplete
	}

	return Decision{
		Verdict:    verdict,
		Complete:   complete,
		Reasons:    reasons,
		Violations: violations,
	}
}

func skippedAffectsRequested(scannerKinds []model.Kind, requested map[model.Kind]bool) bool {
	if len(scannerKinds) == 0 {
		return false
	}
	if len(requested) == 0 {
		return true
	}
	for _, k := range scannerKinds {
		if requested[k] {
			return true
		}
	}
	return false
}

var ansiRe = regexp.MustCompile("(?:\x1b\\[|\u009b)[0-?]*[ -/]*[@-~]|(?:\x1b[\\]PX^_]|\u009d)[^\x07\x1b]*(?:\x07|\x1b\\\\)?|\x1b.?")

// sanitize strips ANSI escapes, control chars, and bidi overrides, collapsing
// whitespace into single spaces.
func sanitize(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if strings.ContainsAny(s, "\x1b\u009b\u009d") {
		s = ansiRe.ReplaceAllString(s, "")
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return strings.TrimSpace(string(r[:maxLen-1])) + "..."
}

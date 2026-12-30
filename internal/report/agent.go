package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// AgentFinding is a token-minimal representation of a finding designed for AI
// coding agents (Claude Code, Cursor, Codex, Gemini CLI).
type AgentFinding struct {
	File         string `json:"file,omitempty"`
	Line         int    `json:"line,omitempty"`
	Commit       string `json:"commit,omitempty"`
	RuleID       string `json:"ruleId"`
	Severity     string `json:"severity"`
	Score        int    `json:"score"`
	Gate         string `json:"gate,omitempty"` // "fails", or "passes: " and why; empty if not known
	Reachability string `json:"reachability"`
	Uses         string `json:"uses,omitempty"` // what the code uses of the package, and where
	Why          string `json:"why"`
	ExactFix     string `json:"exactFix"`
}

// AgentReport is the compact JSON envelope emitted by --format agent.
type AgentReport struct {
	Status     string         `json:"status"` // "clean", "findings", "incomplete"
	Incomplete bool           `json:"incomplete,omitempty"`
	Errors     []string       `json:"errors,omitempty"`
	Gaps       []string       `json:"gaps,omitempty"`
	Notes      []string       `json:"notes,omitempty"`
	Known      int            `json:"known,omitempty"`
	Truncated  bool           `json:"truncated,omitempty"`
	Findings   []AgentFinding `json:"findings"`
}

// ToAgentFinding converts a model.Finding into its token-minimal AgentFinding form.
func ToAgentFinding(f model.Finding) AgentFinding {
	file := clean(f.Location.File)
	if file == "" && f.Package != nil {
		file = clean(f.Package.File)
	}
	reach := clean(string(f.Reachability))
	if reach == "" {
		reach = string(model.ReachUnknown)
	}
	return AgentFinding{
		File:         file,
		Line:         f.Location.StartLine,
		Commit:       clean(f.Location.Commit),
		RuleID:       clean(f.RuleID),
		Severity:     clean(string(f.Severity)),
		Score:        f.Score,
		Reachability: reach,
		Uses:         usesText(f.Uses),
		Why:          agentWhy(&f),
		ExactFix:     agentExactFix(&f),
	}
}

// BuildAgentReport converts a model.Report into a compact, fail-closed AgentReport.
func BuildAgentReport(r *model.Report, opt Options) AgentReport {
	s := summarize(r)
	out := AgentReport{
		Status:     "clean",
		Incomplete: s.incomplete(),
		Known:      opt.Known,
		Findings:   []AgentFinding{},
	}
	for _, run := range s.Failed {
		out.Errors = append(out.Errors, clean(run.Name)+": "+scannerError(run))
	}
	if s.NoneRan && len(out.Errors) == 0 {
		out.Errors = append(out.Errors, "no scanner completed")
	}
	for _, run := range s.Partial {
		out.Gaps = append(out.Gaps, clean(run.Name)+": "+scannerError(run))
		if run.Name == "coverage" && run.Error != "" {
			out.Incomplete = true
		}
	}
	for _, note := range r.Notes {
		if n := clean(note); n != "" {
			out.Notes = append(out.Notes, n)
		}
	}

	shown := s.Active
	if opt.Passes != nil { // a limit must not cut what fails
		shown = slices.Clone(shown)
		slices.SortStableFunc(shown, func(a, b model.Finding) int {
			return cmp.Compare(min(len(opt.Passes(a)), 1), min(len(opt.Passes(b)), 1))
		})
	}
	if opt.Limit > 0 && len(shown) > opt.Limit {
		shown = shown[:opt.Limit]
		out.Truncated = true
	}
	out.Findings = make([]AgentFinding, 0, len(shown))
	for _, f := range shown {
		af := ToAgentFinding(f)
		if opt.Passes != nil {
			af.Gate = "fails"
			if why := opt.Passes(f); why != "" {
				af.Gate = "passes: " + why
			}
		}
		out.Findings = append(out.Findings, af)
	}

	switch {
	case out.Incomplete:
		out.Status = "incomplete"
	case len(out.Findings) > 0:
		out.Status = "findings"
	case len(out.Gaps) > 0:
		out.Status = "incomplete"
	default:
		out.Status = "clean"
	}
	return out
}

func writeAgent(w io.Writer, r *model.Report, opt Options) error {
	ar := BuildAgentReport(r, opt)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(ar)
}

func usesText(uses []model.Use) string {
	if len(uses) == 0 {
		return ""
	}
	return "Used in code: " + model.UsesText(uses, clean)
}

func agentWhy(f *model.Finding) string {
	base := firstSentence(clean(f.Title))
	if base == "" {
		base = firstSentence(clean(f.Description))
	}
	if base == "" {
		base = clean(f.RuleID)
	}
	if f.Package != nil && clean(f.Package.Name) != "" {
		pkg := clean(f.Package.Name)
		if ver := clean(f.Package.Version); ver != "" {
			pkg += "@" + ver
		}
		if !strings.Contains(strings.ToLower(base), strings.ToLower(clean(f.Package.Name))) {
			base = pkg + ": " + base
		}
	}
	var tags []string
	if f.KEV {
		tags = append(tags, "CISA KEV")
	}
	if f.EPSS >= 0.1 {
		tags = append(tags, fmt.Sprintf("EPSS %.0f%%", f.EPSS*100))
	}
	if k := keyText(f.KeyCheck); k != "" {
		tags = append(tags, k)
	}
	if f.Test {
		tags = append(tags, "test code")
	}
	if len(tags) > 0 {
		base = strings.TrimSuffix(base, ".") + " (" + strings.Join(tags, ", ") + ")."
	} else if !strings.HasSuffix(base, ".") {
		base += "."
	}
	return truncate(base, 160)
}

func agentExactFix(f *model.Finding) string {
	if f.Package != nil {
		if fixed := firstFixedVersion(clean(f.Package.FixedVersion)); fixed != "" {
			return truncate(upgradeCommand(f.Package, fixed), 160)
		}
	}
	// The advice of Wardori's own rules is ours to send in full. Text from elsewhere is cut to one sentence.
	if strings.HasPrefix(f.RuleID, "wdr-") {
		if rem := clean(f.Remediation); rem != "" {
			return truncate(rem, 1000)
		}
	}
	if rem := firstSentence(clean(f.Remediation)); rem != "" {
		return truncate(rem, 160)
	}
	switch f.Kind {
	case model.KindSecret:
		return "Revoke and rotate the exposed credential, then remove it from source and git history."
	case model.KindLicense:
		return "Replace the package with a policy-compliant licence or add an approved ignore entry in .wardori.yml."
	case model.KindIaC:
		return "Update the infrastructure configuration to satisfy " + clean(f.RuleID) + "."
	default:
		if f.Package != nil && clean(f.Package.Name) != "" {
			return "No fixed version published for " + clean(f.Package.Name) + "; mitigate, replace, or isolate."
		}
		return "Fix the issue at the reported location per rule " + clean(f.RuleID) + "."
	}
}

func firstFixedVersion(s string) string {
	if s == "" {
		return ""
	}
	part, _, _ := strings.Cut(s, ",")
	part = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), ">="))
	return part
}

func upgradeCommand(p *model.Package, fixed string) string {
	name := clean(p.Name)
	file := clean(p.File)
	base := path.Base(file)
	eco := strings.ToLower(clean(p.Ecosystem))
	switch eco {
	case "go":
		v := fixed
		if !strings.HasPrefix(v, "v") && strings.HasPrefix(clean(p.Version), "v") {
			v = "v" + v
		}
		return fmt.Sprintf("go get %s@%s && go mod tidy", name, v)
	case "npm":
		switch base {
		case "pnpm-lock.yaml":
			return fmt.Sprintf("pnpm up %s@%s", name, fixed)
		case "yarn.lock":
			return fmt.Sprintf("yarn up %s@%s", name, fixed)
		default:
			return fmt.Sprintf("npm install %s@%s", name, fixed)
		}
	case "pypi":
		switch base {
		case "uv.lock":
			return fmt.Sprintf("uv add %q", name+">="+fixed)
		case "poetry.lock":
			return fmt.Sprintf("poetry add %q", name+">="+fixed)
		default:
			if file != "" {
				return fmt.Sprintf("Upgrade %s to >=%s in %s", name, fixed, file)
			}
			return fmt.Sprintf("pip install %q", name+">="+fixed)
		}
	case "cargo":
		return fmt.Sprintf("cargo update -p %s --precise %s", name, fixed)
	case "rubygems":
		return fmt.Sprintf("bundle update %s # >= %s", name, fixed)
	case "composer":
		return fmt.Sprintf("composer require %s:^%s", name, fixed)
	default:
		if file != "" {
			return fmt.Sprintf("Upgrade %s to %s in %s", name, fixed, file)
		}
		return fmt.Sprintf("Upgrade %s to %s", name, fixed)
	}
}

func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if i := strings.Index(s, ". "); i > 0 {
		return strings.TrimSpace(s[:i+1])
	}
	return s
}

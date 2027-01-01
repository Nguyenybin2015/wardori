// Package report renders a model.Report for people and for other tools. Every
// string in a report comes from scanned code or a vulnerability database and is
// treated as hostile: see clean, safeURL and the escaping in each format.
package report

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Nguyenybin2015/wardori/internal/keycheck"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

// Formats lists the values Write accepts.
var Formats = []string{"table", "json", "sarif", "html", "markdown", "agent"}

type Options struct {
	Color bool // ANSI colours, table only
	// Verbose adds descriptions, links, ignored findings and scanner details to
	// the table, and lifts its default limit.
	Verbose bool
	// Limit caps the findings listed per kind in a table, or in total in
	// markdown and agent. 0 picks a default. The other formats are always complete.
	Limit int
	// Known is the number of open findings left out because a baseline has them.
	Known int
	// Passes tells why a finding does not fail the policy, "" if it does. Only
	// agent uses it. nil: not known.
	Passes func(model.Finding) string
}

// PassingLine counts the open findings that do not fail the policy, by reason,
// so that a relaxed policy hides nothing. It is empty if there are none.
func PassingLine(fs []model.Finding, passes func(model.Finding) string) string {
	counts, total := map[string]int{}, 0
	for _, f := range fs {
		if why := passes(f); why != "" && !f.Ignored {
			counts[why]++
			total++
		}
	}
	if total == 0 {
		return ""
	}
	reasons := slices.SortedFunc(maps.Keys(counts), func(a, b string) int {
		return cmp.Or(cmp.Compare(counts[b], counts[a]), cmp.Compare(a, b))
	})
	for i, why := range reasons {
		reasons[i] = fmt.Sprintf("%d %s", counts[why], why)
	}
	return fmt.Sprintf("%d open finding(s) do not violate the policy: %s", total, strings.Join(reasons, ", "))
}

// Write renders r in one of Formats.
func Write(w io.Writer, format string, r *model.Report, opt Options) error {
	var buf bytes.Buffer
	var err error
	switch format {
	case "table":
		writeTable(&buf, r, opt)
	case "json":
		err = writeJSON(&buf, r)
	case "sarif":
		err = writeSARIF(&buf, r)
	case "html":
		err = writeHTML(&buf, r)
	case "markdown":
		writeMarkdown(&buf, r, opt)
	case "agent":
		err = writeAgent(&buf, r, opt)
	default:
		return fmt.Errorf("unknown report format %q, use one of %s", format, strings.Join(Formats, ", "))
	}
	if err != nil {
		return fmt.Errorf("%s report: %w", format, err)
	}
	_, err = buf.WriteTo(w)
	return err
}

func writeJSON(w io.Writer, r *model.Report) error {
	out := *r
	// Consumers expect arrays, not null.
	out.Scanners = append([]model.ScannerRun{}, r.Scanners...)
	out.Packages = append([]model.Package{}, r.Packages...)
	out.Findings = append([]model.Finding{}, r.Findings...)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

var severities = []model.Severity{model.Critical, model.High, model.Medium, model.Low, model.Unknown}

var kinds = []struct {
	Kind  model.Kind
	Title string
}{
	{model.KindSCA, "Dependencies"},
	{model.KindContainer, "Container packages"},
	{model.KindCode, "Code"},
	{model.KindSecret, "Secrets"},
	{model.KindIaC, "Infrastructure as code"},
	{model.KindLicense, "Licences"},
}

func kindTitle(k model.Kind) string {
	for _, e := range kinds {
		if e.Kind == k {
			return e.Title
		}
	}
	return clean(string(k))
}

type group struct {
	Title    string
	Findings []model.Finding
}

type summary struct {
	Active            []model.Finding // by score, highest first
	Ignored           []model.Finding
	Counts            map[model.Severity]int
	KEV               int
	Fixable           int
	Upgrades          int // packages to upgrade for all of Fixable
	Failed            []model.ScannerRun
	Skipped           []model.ScannerRun
	NoneRan           bool               // no scanner completed
	Partial           []model.ScannerRun // completed, but could not check everything
	ReceiptIncomplete bool               // attached coverage receipt marked incomplete
	CoverageGap       bool               // coverage step reported gaps (e.g. unlocked manifests)
}

func summarize(r *model.Report) summary {
	s := summary{
		Counts:            map[model.Severity]int{},
		NoneRan:           true,
		ReceiptIncomplete: r.Receipt != nil && !r.Receipt.Complete,
	}
	upgrades := map[[3]string]bool{}
	for _, f := range r.Findings {
		if f.Ignored {
			s.Ignored = append(s.Ignored, f)
			continue
		}
		s.Active = append(s.Active, f)
		s.Counts[normalSeverity(f.Severity)]++
		if f.KEV {
			s.KEV++
		}
		if fixedVersion(&f) != "" {
			s.Fixable++
			upgrades[[3]string{f.Package.Ecosystem, f.Package.Name, f.Package.Version}] = true
		}
	}
	s.Upgrades = len(upgrades)
	for _, run := range r.Scanners {
		switch run.Status {
		case "ok":
			// Enrichment and coverage steps have no kinds: they check nothing.
			s.NoneRan = s.NoneRan && len(run.Kinds) == 0
			if run.Error != "" {
				s.Partial = append(s.Partial, run)
				if run.Name == "coverage" {
					s.CoverageGap = true
				}
			}
		case "skipped":
			s.Skipped = append(s.Skipped, run)
		case "error":
			// Only enrichment helpers (intel, reach) degrade ranking without hiding findings.
			if run.IsEnrichment() {
				if run.Error == "" {
					run.Error = "failed"
				}
				s.Partial = append(s.Partial, run)
			} else {
				s.Failed = append(s.Failed, run)
			}
		default: // an unknown status is not a success
			s.Failed = append(s.Failed, run)
		}
	}
	byScore := func(a, b model.Finding) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(b.Severity.Rank(), a.Severity.Rank()),
			cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Location.File, b.Location.File))
	}
	slices.SortStableFunc(s.Active, byScore)
	slices.SortStableFunc(s.Ignored, byScore)
	return s
}

// FixableText counts packages too: one upgrade often fixes many findings.
func (s summary) FixableText() string {
	return fmt.Sprintf("%d fixable by upgrading %s", s.Fixable, plural(s.Upgrades, "package"))
}

func (s *summary) incomplete() bool {
	return len(s.Failed) > 0 || s.NoneRan || s.ReceiptIncomplete || s.CoverageGap
}

func (s *summary) groups() []group {
	byKind := map[model.Kind][]model.Finding{}
	var order []model.Kind
	for _, k := range kinds {
		order = append(order, k.Kind)
	}
	for _, f := range s.Active {
		if !slices.Contains(order, f.Kind) {
			order = append(order, f.Kind)
		}
		byKind[f.Kind] = append(byKind[f.Kind], f)
	}
	var out []group
	for _, k := range order {
		if len(byKind[k]) > 0 {
			out = append(out, group{kindTitle(k), byKind[k]})
		}
	}
	return out
}

func normalSeverity(s model.Severity) model.Severity {
	if slices.Contains(severities, s) {
		return s
	}
	return model.Unknown
}

func countText(counts map[model.Severity]int) string {
	var parts []string
	for _, s := range severities {
		if n := counts[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	return strings.Join(parts, ", ")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

func fixedVersion(f *model.Finding) string {
	if f.Package == nil {
		return ""
	}
	return clean(f.Package.FixedVersion)
}

func packageText(p *model.Package) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(clean(p.Name) + " " + clean(p.Version))
}

func locationText(f *model.Finding) string {
	file := f.Location.File
	if file == "" && f.Package != nil {
		file = f.Package.File
	}
	s := clean(file)
	if s != "" && f.Location.StartLine > 0 {
		s += ":" + strconv.Itoa(f.Location.StartLine)
	}
	if res := clean(f.Location.Resource); res != "" {
		s = strings.TrimSpace(s + " (" + res + ")")
	}
	if c := clean(f.Location.ShortCommit()); c != "" {
		s = strings.TrimSpace(s + " (commit " + c + ")")
	}
	return s
}

// pathText shows how a transitive dependency gets in, or "" for a direct one.
func pathText(p *model.Package) string {
	if p == nil || len(p.Path) < 2 {
		return ""
	}
	parts := make([]string, len(p.Path))
	for i, s := range p.Path {
		parts[i] = clean(s)
	}
	if n := len(parts); n > 5 {
		parts = slices.Concat(parts[:2], []string{fmt.Sprintf("(%d more)", n-4)}, parts[n-2:])
	}
	return strings.Join(parts, " > ")
}

func epssText(p float64) string {
	switch {
	case p <= 0:
		return ""
	case p < 0.001:
		return "EPSS <0.1%"
	case p < 0.1:
		return fmt.Sprintf("EPSS %.1f%%", p*100)
	}
	return fmt.Sprintf("EPSS %.0f%%", p*100)
}

func reachText(r model.Reachability) string {
	switch r {
	case model.ReachCalled:
		return "vulnerable code is called"
	case model.ReachImported:
		return "imported by your code"
	case model.ReachNotImported:
		return "no import found"
	case model.ReachNotCalled:
		return "no call found"
	}
	return ""
}

func keyText(k *model.KeyCheck) string {
	switch {
	case k == nil:
		return ""
	case k.Status == keycheck.Active:
		return "key still works"
	case k.Status == keycheck.Refused:
		return "key refused by " + clean(k.Host)
	}
	return ""
}

// NoiseReductionLine formats a NoiseSummary into a single concise summary line,
// e.g. "84 raw -> 5 actionable (58 unreachable, 17 deduplicated, 4 low-risk/no-fix)".
func NoiseReductionLine(ns *model.NoiseSummary) string {
	if ns == nil || ns.Raw <= 0 {
		return ""
	}
	var reasons []string
	if ns.Unreachable > 0 {
		reasons = append(reasons, fmt.Sprintf("%d unreachable", ns.Unreachable))
	}
	if ns.Unverified > 0 {
		reasons = append(reasons, fmt.Sprintf("%d unverified reachability", ns.Unverified))
	}
	if ns.Deduplicated > 0 {
		reasons = append(reasons, fmt.Sprintf("%d deduplicated", ns.Deduplicated))
	}
	if ns.LowRiskNoFix > 0 {
		reasons = append(reasons, fmt.Sprintf("%d low-risk/no-fix", ns.LowRiskNoFix))
	}
	if ns.Test > 0 {
		reasons = append(reasons, fmt.Sprintf("%d in test code", ns.Test))
	}
	if ns.Ignored > 0 {
		reasons = append(reasons, fmt.Sprintf("%d ignored", ns.Ignored))
	}
	base := fmt.Sprintf("%d raw -> %d actionable", ns.Raw, ns.Actionable)
	if len(reasons) == 0 {
		return base
	}
	return fmt.Sprintf("%s (%s)", base, strings.Join(reasons, ", "))
}

func scannerError(run model.ScannerRun) string {
	return cmp.Or(clean(run.Error), "status "+strconv.Quote(clean(run.Status)))
}

func kindList(ks []model.Kind) string {
	var out []string
	for _, k := range ks {
		out = append(out, strings.ToLower(kindTitle(k)))
	}
	return strings.Join(out, ", ")
}

func revision(r *model.Report) string {
	commit := clean(r.Commit)
	if len(commit) > 12 {
		commit = strings.ToValidUTF8(commit[:12], "")
	}
	return strings.Trim(clean(r.Branch)+"@"+commit, "@")
}

func duration(r *model.Report) string {
	d := r.FinishedAt.Sub(r.StartedAt)
	if r.StartedAt.IsZero() || d <= 0 {
		return ""
	}
	return d.Round(100 * time.Millisecond).String()
}

var ansi = regexp.MustCompile("(?:\x1b\\[|\u009b)[0-?]*[ -/]*[@-~]|(?:\x1b[\\]PX^_]|\u009d)[^\x07\x1b]*(?:\x07|\x1b\\\\)?|\x1b.?")

// clean makes s safe for one line of output: no escape sequences, control
// characters or invisible formatting such as bidirectional overrides.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if strings.ContainsAny(s, "\x1b\u009b\u009d") {
		s = ansi.ReplaceAllString(s, "")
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

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return strings.TrimSpace(string(r[:n-1])) + "…"
}

// safeURL returns a normalised http(s) address, or "". Credentials are removed.
func safeURL(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || len(s) > 1000 {
		return ""
	}
	u.User = nil
	var b strings.Builder
	for _, c := range []byte(u.String()) {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.IndexByte("-._~:/?#&=%+,;@[]", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func links(refs []string) []string {
	var out []string
	for _, ref := range refs {
		if u := safeURL(ref); u != "" && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

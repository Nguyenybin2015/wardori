package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/keycheck"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

const tableLimit = 10

type painter bool

func (p painter) paint(code, s string) string {
	if !p || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p painter) bold(s string) string { return p.paint("1", s) }
func (p painter) dim(s string) string  { return p.paint("2", s) }

var severityCodes = map[model.Severity]string{
	model.Critical: "1;97;41", model.High: "1;31", model.Medium: "33", model.Low: "34", model.Unknown: "2",
}

func (p painter) severity(s model.Severity) string {
	s = normalSeverity(s)
	// Pad outside the colour so a background covers only the word.
	word := strings.ToUpper(string(s))
	return p.paint(severityCodes[s], word) + strings.Repeat(" ", 8-len(word))
}

func writeTable(w io.Writer, r *model.Report, opt Options) {
	p := painter(opt.Color)
	s := summarize(r)
	line := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }

	head := []string{p.bold("Wardori " + clean(r.ToolVersion))}
	for _, part := range []string{clean(r.Project), clean(r.Target), revision(r), duration(r)} {
		if part != "" && !strings.HasSuffix(head[len(head)-1], part) {
			head = append(head, part)
		}
	}
	line("%s", strings.Join(head, "  "))
	line("")
	writeFailures(line, p, &s)

	limit := opt.Limit
	if limit <= 0 && !opt.Verbose {
		limit = tableLimit
	}
	for _, g := range s.groups() {
		counts := map[model.Severity]int{}
		for _, f := range g.Findings {
			counts[normalSeverity(f.Severity)]++
		}
		line("%s  %s", p.bold(strings.ToUpper(g.Title)), p.dim(fmt.Sprintf("%d (%s)", len(g.Findings), countText(counts))))
		shown := g.Findings
		if limit > 0 && len(shown) > limit {
			shown = shown[:limit]
		}
		for _, f := range shown {
			writeTableFinding(line, p, &f, opt.Verbose)
		}
		if hidden := len(g.Findings) - len(shown); hidden > 0 {
			line("  %s", p.dim(fmt.Sprintf("... and %d more with a lower score", hidden)))
		}
		line("")
	}

	if opt.Verbose && len(s.Ignored) > 0 {
		line("%s  %s", p.bold("IGNORED"), p.dim(fmt.Sprint(len(s.Ignored))))
		for _, f := range s.Ignored {
			where := packageText(f.Package)
			if where == "" {
				where = locationText(&f)
			}
			line("  %s  %s  %s", clean(f.RuleID), where, p.dim("reason: "+clean(f.IgnoreReason)))
		}
		line("")
	}
	if opt.Verbose {
		line("%s", p.bold("SCANNERS"))
		for _, run := range r.Scanners {
			line("  %-8s %s %s  %s  %.1fs", clean(run.Status), clean(run.Name), clean(run.Version), p.dim(kindList(run.Kinds)), float64(run.Duration)/1000)
		}
		line("")
	}
	writeTableSummary(line, p, r, &s, opt)
}

func writeFailures(line func(string, ...any), p painter, s *summary) {
	if !s.incomplete() {
		return
	}
	line("%s", p.paint("1;97;41", " SCAN INCOMPLETE ")+" "+p.paint("1;31", "Findings may be missing from this report."))
	for _, run := range s.Failed {
		line("  %s %s: %s", p.paint("1;31", "FAILED"), p.bold(clean(run.Name)), truncate(scannerError(run), 300))
		if len(run.Kinds) > 0 {
			line("         not checked: %s", kindList(run.Kinds))
		}
	}
	if s.NoneRan {
		line("  No scanner completed.")
	}
	line("")
}

func writeTableFinding(line func(string, ...any), p painter, f *model.Finding, verbose bool) {
	const indent = "                  "
	title := truncate(clean(f.Title), 110)
	where := locationText(f)
	subject := clean(f.RuleID)
	if pkg := packageText(f.Package); pkg != "" {
		subject += "  " + pkg
		if fix := fixedVersion(f); fix != "" {
			subject += p.paint("32", " -> "+fix)
		} else if f.Kind == model.KindSCA || f.Kind == model.KindContainer {
			subject += p.dim("  no fix yet")
		}
	} else if where != "" {
		subject, where = where+"  "+p.dim(subject), ""
	}
	line("  %4d  %s  %s", f.Score, p.severity(f.Severity), subject)
	if title != "" && title != clean(f.RuleID) {
		line("%s%s", indent, title)
	}

	var facts []string
	if f.KEV {
		facts = append(facts, p.paint("1;31", "KNOWN EXPLOITED (KEV)"))
	}
	if e := epssText(f.EPSS); e != "" {
		facts = append(facts, e)
	}
	if reach := reachText(f.Reachability); reach != "" {
		if f.Reachability == model.ReachCalled {
			reach = p.paint("1;33", reach)
		}
		facts = append(facts, reach)
	}
	if k := keyText(f.KeyCheck); k != "" {
		if f.KeyCheck.Status == keycheck.Active {
			k = p.paint("1;31", k)
		}
		facts = append(facts, k)
	}
	if f.Package != nil && f.Package.Dev {
		facts = append(facts, "dev dependency")
	}
	if f.Test {
		facts = append(facts, "test code")
	}
	if where != "" {
		facts = append(facts, p.dim(where))
	}
	if len(facts) > 0 {
		line("%s%s", indent, strings.Join(facts, " | "))
	}
	if via := pathText(f.Package); via != "" {
		line("%s%s", indent, p.dim("via "+truncate(via, 200)))
	}
	if !verbose {
		return
	}
	if d := clean(f.Description); d != "" && d != title {
		line("%s%s", indent, truncate(d, 500))
	}
	if d := clean(f.Remediation); d != "" {
		line("%sFix: %s", indent, truncate(d, 300))
	}
	for i, u := range links(f.References) {
		if i == 3 {
			break
		}
		line("%s%s", indent, p.dim(u))
	}
}

func writeTableSummary(line func(string, ...any), p painter, r *model.Report, s *summary, opt Options) {
	if len(s.Active) == 0 {
		if s.incomplete() {
			line("%s", p.paint("1;31", "No findings reported, but the scan is incomplete. Do not read this as a pass."))
		} else {
			text, code := "No open findings", "1;32"
			if opt.Known > 0 {
				text, code = fmt.Sprintf("No new findings. %d known from the baseline still open", opt.Known), "1;33"
			}
			if len(s.Partial) > 0 {
				text, code = text+", but not everything was checked", "1;33"
			}
			line("%s", p.paint(code, text+"."))
		}
	} else {
		parts := make([]string, 0, len(severities))
		for _, sev := range severities {
			if n := s.Counts[sev]; n > 0 {
				parts = append(parts, p.paint(severityCodes[sev], fmt.Sprintf("%d %s", n, sev)))
			}
		}
		word := "finding"
		if opt.Known > 0 {
			word = "new finding"
			parts = append(parts, fmt.Sprintf("(%d more known from the baseline)", opt.Known))
		}
		line("%s  %s", p.bold(plural(len(s.Active), word)+":"), strings.Join(parts, "  "))
	}
	var extra []string
	if s.KEV > 0 {
		extra = append(extra, p.paint("1;31", fmt.Sprintf("%d known exploited", s.KEV)))
	}
	if s.Fixable > 0 {
		extra = append(extra, s.FixableText())
	}
	if n := len(s.Ignored); n > 0 {
		extra = append(extra, fmt.Sprintf("%d ignored", n))
	}
	if n := len(r.Packages); n > 0 {
		extra = append(extra, plural(n, "package")+" checked")
	}
	if len(extra) > 0 {
		line("%s", strings.Join(extra, " | "))
	}
	if nr := NoiseReductionLine(r.NoiseSummary); nr != "" {
		line("%s %s", p.bold("Noise reduction:"), nr)
	}
	for _, run := range s.Partial {
		line("%s %s: %s", p.paint("1;33", "WARNING"), clean(run.Name), truncate(clean(run.Error), 300))
	}
	for _, note := range r.Notes {
		line("%s", p.dim("Note: "+truncate(clean(note), 300)))
	}
	for _, run := range s.Skipped {
		reason := ""
		if run.Error != "" {
			reason = ": " + truncate(clean(run.Error), 200)
		}
		line("%s", p.dim("Skipped "+clean(run.Name)+reason))
	}
	if len(s.Failed) > 0 {
		var names []string
		for _, run := range s.Failed {
			names = append(names, clean(run.Name))
		}
		line("%s", p.paint("1;31", plural(len(names), "scanner")+" failed: "+strings.Join(names, ", ")))
	}
}

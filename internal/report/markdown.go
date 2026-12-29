package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	markdownLimit = 25
	// GitHub rejects comments above 65536 characters. The footer adds at most
	// a few thousand to this, which keeps the total below 60000.
	markdownRows = 50000
)

func writeMarkdown(w io.Writer, r *model.Report, opt Options) {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	s := summarize(r)

	switch {
	case len(s.Active) > 0 && opt.Known > 0:
		line("## Wardori: %s (%s)", plural(len(s.Active), "new finding"), countText(s.Counts))
	case len(s.Active) > 0:
		line("## Wardori: %s (%s)", plural(len(s.Active), "finding"), countText(s.Counts))
	case s.incomplete():
		line("## Wardori: scan incomplete")
	case opt.Known > 0:
		line("## Wardori: no new findings")
	case len(s.Partial) > 0:
		line("## Wardori: no open findings in what was checked")
	default:
		line("## Wardori: no open findings")
	}
	line("")
	if opt.Known > 0 {
		line("%s known from the baseline still open.", plural(opt.Known, "finding"))
		line("")
	}
	if s.incomplete() {
		line("> [!CAUTION]")
		line("> **The scan is incomplete. Findings may be missing.**")
		for i, run := range s.Failed {
			if i == 10 {
				line("> - and %d more", len(s.Failed)-i)
				break
			}
			line("> - %s failed: %s", mdCode(run.Name, 60), mdText(scannerError(run), 200))
		}
		if s.NoneRan {
			line("> - No scanner completed.")
		}
		line("")
	}

	if len(s.Partial)+len(r.Notes) > 0 {
		line("> [!WARNING]")
		line("> **Not everything was checked.**")
		for i, run := range s.Partial {
			if i == 10 {
				break
			}
			line("> - %s: %s", mdCode(run.Name, 60), mdText(run.Error, 300))
		}
		for i, note := range r.Notes {
			if i == 5 {
				break
			}
			line("> - %s", mdText(note, 300))
		}
		line("")
	}

	var facts []string
	if s.KEV > 0 {
		facts = append(facts, fmt.Sprintf("**%d known exploited**", s.KEV))
	}
	if s.Fixable > 0 {
		facts = append(facts, s.FixableText())
	}
	if n := len(s.Ignored); n > 0 {
		facts = append(facts, fmt.Sprintf("%d ignored by policy", n))
	}
	if len(facts) > 0 {
		line("%s", strings.Join(facts, " · "))
		line("")
	}
	if nr := NoiseReductionLine(r.NoiseSummary); nr != "" {
		line("**Noise reduction:** %s", nr)
		line("")
	}

	limit := opt.Limit
	if limit <= 0 {
		limit = markdownLimit
	}
	shown := 0
	for i := range s.Active {
		if shown == limit {
			break
		}
		row := markdownRow(&s.Active[i])
		if b.Len()+len(row) > markdownRows {
			break
		}
		if shown == 0 {
			line("| Score | Severity | Issue | Where | Fix |")
			line("| ---: | --- | --- | --- | --- |")
		}
		line("%s", row)
		shown++
	}
	if hidden := len(s.Active) - shown; hidden > 0 {
		line("")
		line("%d more with a lower score not shown.", hidden)
	}
	var footer []string
	for _, run := range r.Scanners {
		if run.Status == "ok" && len(footer) < 12 {
			footer = append(footer, mdText(run.Name+" "+run.Version, 60))
		}
	}
	if len(footer) > 0 {
		line("")
		line("<sub>Checked with %s</sub>", strings.Join(footer, ", "))
	}
	io.WriteString(w, b.String())
}

func markdownRow(f *model.Finding) string {
	issue := mdCode(f.RuleID, 80)
	if refs := links(f.References); len(refs) > 0 && len(refs[0]) <= 300 {
		issue = `<a href="` + strings.NewReplacer("&", "&amp;", "_", "%5F", "[", "%5B", "]", "%5D", "~", "%7E").Replace(refs[0]) + `">` + issue + `</a>`
	}
	if title := clean(f.Title); title != "" && title != clean(f.RuleID) {
		issue += "<br>" + mdText(title, 120)
	}
	var facts []string
	if f.KEV {
		facts = append(facts, "**known exploited**")
	}
	if e := epssText(f.EPSS); e != "" {
		facts = append(facts, strings.ReplaceAll(e, "<", "&lt;"))
	}
	if reach := reachText(f.Reachability); reach != "" {
		facts = append(facts, reach)
	}
	if k := keyText(f.KeyCheck); k != "" {
		facts = append(facts, mdText(k, 160))
	}
	if len(facts) > 0 {
		issue += "<br>" + strings.Join(facts, " · ")
	}

	var where []string
	if pkg := packageText(f.Package); pkg != "" {
		where = append(where, mdCode(pkg, 120))
	}
	if loc := locationText(f); loc != "" {
		where = append(where, mdCode(loc, 160))
	}
	if via := pathText(f.Package); via != "" {
		where = append(where, "via "+mdCode(via, 200))
	}
	fix := ""
	if v := fixedVersion(f); v != "" {
		fix = mdCode(v, 60)
	}
	return fmt.Sprintf("| %d | %s | %s | %s | %s |", f.Score, normalSeverity(f.Severity), issue, strings.Join(where, "<br>"), fix)
}

// mdText turns s into literal text. All punctuation becomes character
// references, so no Markdown, HTML or table syntax survives. The empty comment
// after @ and # stops forges from turning them into mentions and issue links,
// which they look for after Markdown has been rendered.
func mdText(s string, max int) string { return mdEscape(truncate(clean(s), max), "<!-- -->") }

// mdCode needs no such comment: forges leave code elements alone.
func mdCode(s string, max int) string {
	s = truncate(clean(s), max)
	if s == "" {
		return ""
	}
	return "<code>" + mdEscape(s, "") + "</code>"
}

func mdEscape(s, separator string) string {
	var b strings.Builder
	for i, c := range s {
		switch {
		case c == '@' || c == '#':
			fmt.Fprintf(&b, "&#%d;%s", c, separator)
		case c == '.' && i >= 3 && strings.EqualFold(s[i-3:i], "www"):
			b.WriteString("&#46;")
		case c < 0x80 && strings.ContainsRune("!\"$%&'*+/:;<=>?[\\]^_`{|}~", c):
			fmt.Fprintf(&b, "&#%d;", c)
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

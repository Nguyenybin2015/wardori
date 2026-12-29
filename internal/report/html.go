package report

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/keycheck"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

var (
	//go:embed report.html.tmpl
	htmlSource string
	//go:embed report.css
	htmlCSS string
	//go:embed report.js
	htmlJS string

	htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
		"clean": clean, "kindTitle": kindTitle, "kindList": kindList, "scannerError": scannerError,
	}).Parse(htmlSource))
)

type htmlFinding struct {
	ID, Title, Kind, KindTitle, Severity, Score         string
	Package, Fix, Location, Via, EPSS, CVSS, Reach, Key string
	Description, Remediation, Snippet, Aliases, CWE     string
	Sources, Fingerprint, IgnoreReason, Licenses        string
	Links                                               []string
	KEV, KeyWorks, Ignored, Dev                         bool
}

type htmlCount struct {
	Severity model.Severity
	N        int
}

func writeHTML(w io.Writer, r *model.Report) error {
	s := summarize(r)
	var rows []htmlFinding
	for _, list := range [][]model.Finding{s.Active, s.Ignored} {
		for i := range list {
			rows = append(rows, newHTMLFinding(&list[i]))
		}
	}
	var present []model.Kind
	for _, k := range kinds {
		if slices.ContainsFunc(r.Findings, func(f model.Finding) bool { return f.Kind == k.Kind }) {
			present = append(present, k.Kind)
		}
	}
	var counts []htmlCount
	for _, sev := range severities {
		counts = append(counts, htmlCount{sev, s.Counts[sev]})
	}
	hash := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	finished := ""
	if !r.FinishedAt.IsZero() {
		finished = r.FinishedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	return htmlTemplate.Execute(w, map[string]any{
		// Even if escaping failed somewhere, injected markup could not run or load anything.
		"CSP":        fmt.Sprintf("default-src 'none'; base-uri 'none'; form-action 'none'; style-src %s; script-src %s", hash(htmlCSS), hash(htmlJS)),
		"CSS":        template.CSS(htmlCSS),
		"JS":         template.JS(htmlJS),
		"Report":     r,
		"Summary":    &s,
		"Incomplete": s.incomplete(),
		"Counts":     counts,
		"Kinds":      present,
		"Rows":       rows,
		"Revision":   revision(r),
		"Finished":   finished,
		"Duration":   duration(r),
	})
}

func newHTMLFinding(f *model.Finding) htmlFinding {
	list := func(ss []string) string {
		out := make([]string, len(ss))
		for i, s := range ss {
			out[i] = clean(s)
		}
		return strings.Join(out, ", ")
	}
	h := htmlFinding{
		ID: clean(f.RuleID), Title: clean(f.Title), Kind: clean(string(f.Kind)), KindTitle: kindTitle(f.Kind),
		Severity: string(normalSeverity(f.Severity)), Score: fmt.Sprint(f.Score),
		Package: packageText(f.Package), Fix: fixedVersion(f), Location: locationText(f), Via: pathText(f.Package),
		EPSS: epssText(f.EPSS), Reach: reachText(f.Reachability), Key: keyText(f.KeyCheck), KeyWorks: f.KeyCheck != nil && f.KeyCheck.Status == keycheck.Active,
		Description: cleanLines(f.Description), Remediation: cleanLines(f.Remediation), Snippet: cleanLines(f.Location.Snippet),
		Aliases: list(f.Aliases), CWE: list(f.CWE), Sources: list(f.Sources), Fingerprint: clean(f.Fingerprint),
		Links: links(f.References), KEV: f.KEV, Ignored: f.Ignored, IgnoreReason: clean(f.IgnoreReason),
	}
	if h.Title == "" {
		h.Title = h.ID
	}
	if f.CVSS > 0 {
		h.CVSS = fmt.Sprintf("%.1f", f.CVSS)
	}
	if f.Package != nil {
		h.Dev, h.Licenses = f.Package.Dev, list(f.Package.Licenses)
	}
	return h
}

// cleanLines is clean for text whose line breaks and indentation matter.
func cleanLines(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, l := range lines {
		body := strings.TrimLeft(l, " \t")
		lines[i] = strings.ReplaceAll(l[:len(l)-len(body)], "\t", "    ") + clean(body)
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n ")
}

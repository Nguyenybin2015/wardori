package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/rules"
)

func runOpengrep(ctx context.Context, j *job) error {
	dir := j.path("rules")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	ruleDir, err := rules.Materialize(dir, j.opts.Languages...)
	if err != nil {
		return fmt.Errorf("write rules: %w", err)
	}
	if j.opts.Rules != nil {
		all := ruleDir
		ruleDir = j.path("selected-rules")
		if err := rules.Select(all, ruleDir, j.opts.Rules...); err != nil {
			return err
		}
	}
	return j.opengrep(ctx, ruleDir)
}

func (j *job) opengrep(ctx context.Context, ruleDir string) error {
	r, out, err := j.runOpengrep(ctx, ruleDir, "opengrep.json")
	if err != nil {
		return err
	}
	var viaTests map[resultKey]bool
	if !j.opts.NoTestFlows {
		viaTests = j.markTestFlows(ctx, ruleDir, r)
	}
	j.parseOpengrep(r, viaTests)
	return j.opengrepErrors(r, out)
}

func (j *job) runOpengrep(ctx context.Context, ruleDir, name string, extra ...string) (*opengrepReport, output, error) {
	report := j.path(name)
	args := []string{
		"scan", "--config=" + ruleDir, "--no-rewrite-rule-ids", "--json", "--quiet", "--dataflow-traces", "--output=" + report,
		"--jobs=" + strconv.Itoa(j.opts.Jobs), "--taint-intrafile",
		// Only .wardori.yml may hide findings: it leaves a visible, explained
		// trace. The --x- flag also turns off a built-in list that skips tests.
		"--project-root=" + j.opts.Target, "--no-git-ignore", "--x-ignore-semgrepignore-files", "--disable-nosem",
		"--max-target-bytes=0", "--exclude=*.min.js", "--exclude-minified-files", // build output takes minutes and repeats first-party code
	}
	bracket := strings.NewReplacer("[", `\[`, "]", `\]`)
	if j.opts.Files == nil {
		// No interfile depth limit: the default stops taint chains at depth 3
		// and reports the truncation as a warning, which --strict rightly
		// treats as unchecked. The timeout still bounds the search.
		args = append(args, "--enable-interfile", "--interfile-timeout=300", "--interfile-depth=-1")
	}
	literal := strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`, "*", `\*`, "?", `\?`)
	for _, f := range j.opts.Files {
		args = append(args, "--include=/"+literal.Replace(f))
	}
	for _, p := range dirGlobs(thirdPartyDirs(j.opts.Target), j.opts.Exclude) {
		args = append(args, "--exclude=/"+bracket.Replace(p)+"/")
	}
	for _, p := range fileGlobs(j.opts.Target, j.opts.Exclude) {
		args = append(args, "--exclude=/"+p)
	}
	out, err := j.exec(ctx, nil, slices.Concat(args, extra, []string{"--", j.opts.Target})...)
	if err != nil {
		return nil, out, err
	}
	var r opengrepReport
	if err := decode(report, &r); err != nil {
		if out.code != 0 {
			return nil, out, j.failExit(out)
		}
		return nil, out, err
	}
	return &r, out, nil
}

// markTestFlows returns the results in shipped code that exist only because
// test code passes data to it. Opengrep shows one flow per result, so a flow
// that starts in a test may hide one that does not: a second scan without the
// tests tells them apart. It runs only the rules in question, since each rule
// adds to its time. Results stay as they are when it saw less.
func (j *job) markTestFlows(ctx context.Context, ruleDir string, r *opengrepReport) map[resultKey]bool {
	viaTests := map[resultKey]bool{}
	var ids []string
	for i := range r.Results {
		m := &r.Results[i]
		if IsTestPath(j.rel(m.Path)) {
			continue
		}
		if m.Extra.Trace.any(func(file string) bool { return IsTestPath(j.rel(file)) }) {
			viaTests[m.key()] = true
			ids = append(ids, m.CheckID)
		}
	}
	if len(viaTests) == 0 {
		return nil
	}
	few := j.path("rules-via-tests")
	if err := rules.Select(ruleDir, few, ids...); err != nil {
		return nil
	}
	without, out, err := j.runOpengrep(ctx, few, "opengrep-without-tests.json", testExcludes()...)
	if err != nil || out.code != 0 || len(without.Paths.Scanned) == 0 {
		return nil
	}
	known := map[opengrepError]bool{}
	for _, e := range r.Errors {
		known[e] = true
	}
	for _, e := range without.Errors {
		if !known[e] {
			return nil
		}
	}
	scanned := map[string]bool{}
	for _, p := range without.Paths.Scanned {
		scanned[p] = true
	}
	for k := range viaTests {
		if !scanned[k.path] {
			delete(viaTests, k)
		}
	}
	for i := range without.Results {
		delete(viaTests, without.Results[i].key())
	}
	return viaTests
}

type opengrepReport struct {
	Results []opengrepResult
	Errors  []opengrepError
	Paths   struct{ Scanned []string }
}

type opengrepResult struct {
	CheckID    string `json:"check_id"`
	Path       string
	Start, End struct{ Line, Col int }
	Extra      struct {
		Message, Severity, Lines string
		Metadata                 struct {
			Title, Confidence, Severity, Remediation string
			CWE, References                          stringList
		}
		Trace flowTrace `json:"dataflow_trace"`
	}
}

type resultKey struct {
	rule, path                           string
	startLine, startCol, endLine, endCol int
}

func (m *opengrepResult) key() resultKey {
	return resultKey{m.CheckID, m.Path, m.Start.Line, m.Start.Col, m.End.Line, m.End.Col}
}

// flowTrace lists the steps from the source of the data to its use.
type flowTrace []struct {
	Location struct{ Path string }
	Children flowTrace
}

func (t flowTrace) any(match func(file string) bool) bool {
	for _, step := range t {
		if match(step.Location.Path) || step.Children.any(match) {
			return true
		}
	}
	return false
}

type opengrepError struct {
	Code          int
	Level         string
	Message, Path string
	RuleID        string `json:"rule_id"`
}

var (
	cweID          = regexp.MustCompile(`(?i)^CWE-\d+`)
	credentialCWEs = []string{"CWE-798", "CWE-259", "CWE-321", "CWE-522", "CWE-547"}
)

func (j *job) parseOpengrep(r *opengrepReport, viaTests map[resultKey]bool) {
	for _, m := range r.Results {
		meta := m.Extra.Metadata
		var cwes []string
		for _, c := range meta.CWE {
			if id := cweID.FindString(c); id != "" {
				cwes = append(cwes, strings.ToUpper(id))
			}
		}
		clean := redact
		if slices.ContainsFunc(cwes, func(c string) bool { return slices.Contains(credentialCWEs, c) }) {
			clean = redactLiterals
		}
		// The message may quote matched code.
		message := strings.TrimSpace(clean(m.Extra.Message))
		title := meta.Title
		if title == "" {
			title, _, _ = strings.Cut(message, "\n")
			title = truncate(title, 120)
		}
		j.findings = append(j.findings, model.Finding{
			Kind: model.KindCode, RuleID: m.CheckID, Title: title, Description: message, Remediation: meta.Remediation,
			Severity: codeSeverity(m.Extra.Severity, meta.Severity, meta.Confidence), CWE: cwes, References: meta.References,
			Test: viaTests[m.key()],
			Location: model.Location{
				File: j.rel(m.Path), StartLine: m.Start.Line, EndLine: m.End.Line, Snippet: snippet(clean(m.Extra.Lines)),
			},
		})
	}
}

// codeSeverity uses the rule's own rating, or its level; doubtful matches count one step less.
func codeSeverity(level, rated, confidence string) model.Severity {
	sev := severity(rated)
	if sev == model.Unknown {
		switch strings.ToUpper(level) {
		case "ERROR":
			sev = model.High
		case "WARNING":
			sev = model.Medium
		case "INFO":
			sev = model.Low
		default:
			sev = severity(level)
		}
		if strings.EqualFold(confidence, "low") {
			switch sev {
			case model.Critical:
				sev = model.High
			case model.High:
				sev = model.Medium
			case model.Medium:
				sev = model.Low
			}
		}
	}
	return sev
}

// opengrepErrors separates an engine or rule failure from source files that
// could only be analysed in part.
func (j *job) opengrepErrors(r *opengrepReport, out output) error {
	var files, fatal, warnings []string
	for _, e := range r.Errors {
		if e.Path != "" && e.RuleID == "" || e.Level != "error" {
			if e.Path != "" {
				files = append(files, j.rel(e.Path))
			} else if msg := strings.TrimSpace(e.Message); msg != "" {
				warnings = append(warnings, j.errorText(msg))
			}
			continue
		}
		fatal = append(fatal, e.Message)
	}
	files = uniq(files)
	warnings = uniq(warnings)
	const unparsable = 3 // exit status
	switch {
	case len(fatal) > 0:
		return j.fail(output{stderr: strings.Join(fatal, "\n")}, "engine error")
	case out.code > 1 && out.code != unparsable:
		return j.failExit(out)
	case out.code == unparsable && len(files) == 0:
		return j.failExit(out)
	case len(files) > 0 && len(files) >= len(r.Paths.Scanned) && len(files) > 3:
		return errors.New("no source file could be fully analysed")
	}
	j.noteUnparsed(files)
	if len(warnings) > 0 {
		msg := truncate(strings.Join(warnings[:min(3, len(warnings))], "; "), maxErrorText)
		if j.note != "" {
			j.note += "; " + msg
		} else {
			j.note = msg
		}
	}
	return nil
}

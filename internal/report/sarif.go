package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

type (
	sarifMessage struct {
		Text     string `json:"text"`
		Markdown string `json:"markdown,omitempty"`
	}
	sarifRule struct {
		ID         string         `json:"id"`
		Short      sarifMessage   `json:"shortDescription"`
		Full       sarifMessage   `json:"fullDescription"`
		HelpURI    string         `json:"helpUri,omitempty"`
		Help       sarifMessage   `json:"help"`
		Default    sarifLevel     `json:"defaultConfiguration"`
		Properties map[string]any `json:"properties"`

		rank int
	}
	sarifLevel struct {
		Level string `json:"level"`
	}
	sarifRegion struct {
		StartLine int `json:"startLine"`
		EndLine   int `json:"endLine,omitempty"`
	}
	sarifArtifact struct {
		URI       string `json:"uri"`
		URIBaseID string `json:"uriBaseId"`
	}
	sarifPhysical struct {
		Artifact sarifArtifact `json:"artifactLocation"`
		Region   sarifRegion   `json:"region"`
	}
	sarifLocation struct {
		Physical sarifPhysical `json:"physicalLocation"`
	}
	sarifSuppression struct {
		Kind          string `json:"kind"`
		Status        string `json:"status"`
		Justification string `json:"justification,omitempty"`
	}
	sarifResult struct {
		RuleID              string             `json:"ruleId"`
		RuleIndex           int                `json:"ruleIndex"`
		Level               string             `json:"level"`
		Message             sarifMessage       `json:"message"`
		Locations           []sarifLocation    `json:"locations"`
		PartialFingerprints map[string]string  `json:"partialFingerprints,omitempty"`
		Suppressions        []sarifSuppression `json:"suppressions"`
		Properties          map[string]any     `json:"properties"`
	}
	sarifDescriptorRef struct {
		ID string `json:"id"`
	}
	sarifNotification struct {
		Level      string              `json:"level"`
		Message    sarifMessage        `json:"message"`
		Descriptor *sarifDescriptorRef `json:"descriptor,omitempty"`
	}
)

// MarshalJSON ensures suppressions is always emitted as a JSON array ([]),
// never null or omitted, per SARIF 2.1.0.
func (r sarifResult) MarshalJSON() ([]byte, error) {
	type alias sarifResult
	if r.Suppressions == nil {
		r.Suppressions = []sarifSuppression{}
	}
	return json.Marshal(alias(r))
}

func writeSARIF(w io.Writer, r *model.Report) error {
	s := summarize(r)
	index := map[string]int{}
	rules := []*sarifRule{}
	results := []sarifResult{}
	for _, f := range slices.Concat(s.Active, s.Ignored) {
		id := clean(f.RuleID)
		if id == "" {
			id = "unknown"
		}
		i, ok := index[id]
		if !ok {
			i = len(rules)
			index[id] = i
			rules = append(rules, newSARIFRule(id, &f))
		}
		rules[i].raise(&f)
		results = append(results, newSARIFResult(r, id, i, &f))
	}

	notifications := []sarifNotification{}
	for _, run := range s.Failed {
		descID := "SCANNER_ERROR"
		if run.Name == "coverage" {
			descID = "UNREADABLE"
		}
		notifications = append(notifications, sarifNotification{
			Level:      "error",
			Message:    sarifMessage{Text: "Scanner " + clean(run.Name) + " failed, results are incomplete: " + scannerError(run)},
			Descriptor: &sarifDescriptorRef{ID: descID},
		})
	}
	if r.Receipt != nil {
		for _, reason := range r.Receipt.Reasons {
			id := clean(reason.Code)
			if id == "" {
				id = "INCOMPLETE"
			}
			text := clean(reason.Detail)
			if text == "" {
				text = id
			}
			notifications = append(notifications, sarifNotification{
				Level:      "error",
				Message:    sarifMessage{Text: text},
				Descriptor: &sarifDescriptorRef{ID: id},
			})
		}
	}
	for _, run := range s.Partial {
		if run.Name == "coverage" && run.Error != "" && r.Receipt == nil {
			notifications = append(notifications, sarifNotification{
				Level:      "error",
				Message:    sarifMessage{Text: clean(run.Name) + ": " + clean(run.Error)},
				Descriptor: &sarifDescriptorRef{ID: "UNLOCKED"},
			})
			continue
		}
		notifications = append(notifications, sarifNotification{
			Level:   "warning",
			Message: sarifMessage{Text: clean(run.Name) + ": " + clean(run.Error)},
		})
	}
	for _, note := range r.Notes {
		notifications = append(notifications, sarifNotification{
			Level:   "note",
			Message: sarifMessage{Text: clean(note)},
		})
	}
	for _, run := range s.Skipped {
		notifications = append(notifications, sarifNotification{
			Level:   "note",
			Message: sarifMessage{Text: "Scanner " + clean(run.Name) + " was skipped. " + clean(run.Error)},
		})
	}

	repo := safeURL(r.SourceRepo)
	commit := clean(r.Commit)
	if repo == "" && commit != "" {
		notifications = append(notifications, sarifNotification{
			Level:      "note",
			Message:    sarifMessage{Text: "versionControlProvenance omitted: repository URI is not available"},
			Descriptor: &sarifDescriptorRef{ID: "NO_VCS"},
		})
	}

	invocation := map[string]any{
		"executionSuccessful":        !s.incomplete(),
		"toolExecutionNotifications": notifications,
	}
	if !r.StartedAt.IsZero() {
		invocation["startTimeUtc"] = r.StartedAt.UTC().Format(time.RFC3339)
	}
	if !r.FinishedAt.IsZero() {
		invocation["endTimeUtc"] = r.FinishedAt.UTC().Format(time.RFC3339)
	}

	driver := map[string]any{"name": "Wardori", "rules": rules}
	if v := clean(r.ToolVersion); v != "" {
		driver["version"] = v
	}
	run := map[string]any{
		"tool":       map[string]any{"driver": driver},
		"results":    results,
		"columnKind": "utf16CodeUnits",
		"originalUriBaseIds": map[string]any{
			"%SRCROOT%": map[string]any{"description": sarifMessage{Text: "The root of the scanned directory."}},
		},
		"invocations": []any{invocation},
	}
	if commit != "" {
		short := commit
		if len(short) > 12 {
			short = short[:12]
		}
		run["automationDetails"] = map[string]any{"id": "wardori/" + short}
	}
	if repo != "" {
		vcs := map[string]any{"repositoryUri": repo}
		if commit != "" {
			vcs["revisionId"] = commit
		}
		if r.Branch != "" {
			vcs["branch"] = clean(r.Branch)
		}
		if r.Receipt != nil && clean(r.Receipt.DiffHash) != "" {
			vcs["properties"] = map[string]any{"diffHash": clean(r.Receipt.DiffHash)}
		}
		run["versionControlProvenance"] = []any{vcs}
	}
	if r.Receipt != nil {
		rc := map[string]any{
			"verdict":  clean(r.Receipt.Verdict),
			"exitCode": r.Receipt.ExitCode,
			"complete": r.Receipt.Complete,
		}
		if pd := clean(r.Receipt.PredicateDigest); pd != "" {
			rc["predicateDigest"] = pd
		}
		run["properties"] = map[string]any{"wardoriReceipt": rc}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs":    []any{run},
	})
}

func newSARIFRule(id string, f *model.Finding) *sarifRule {
	title := clean(f.Title)
	if title == "" {
		title = id
	}
	full := clean(f.Description)
	if full == "" {
		full = title
	}
	refs := links(f.References)
	help := full
	if fix := clean(f.Remediation); fix != "" {
		help += "\n\nHow to fix: " + fix
	}
	helpMD := mdText(full, 4000)
	if fix := clean(f.Remediation); fix != "" {
		helpMD += "\n\n**How to fix:** " + mdText(fix, 2000)
	}
	for i, u := range refs {
		if i == 10 {
			break
		}
		help += "\n" + u
		helpMD += "\n- <" + u + ">"
	}
	if len(refs) > 0 {
		helpMD = strings.Replace(helpMD, "\n- <", "\n\n- <", 1)
	}
	tags := []string{"security", string(f.Kind)}
	for _, cwe := range f.CWE {
		num, ok := strings.CutPrefix(strings.ToUpper(clean(cwe)), "CWE-")
		n, err := strconv.Atoi(num)
		if ok && err == nil && len(tags) < 20 { // GitHub's limit
			tags = append(tags, fmt.Sprintf("external/cwe/cwe-%03d", n))
		}
	}
	rule := &sarifRule{
		ID:    id,
		Short: sarifMessage{Text: truncate(title, 1000)},
		Full:  sarifMessage{Text: truncate(full, 1000)},
		Help:  sarifMessage{Text: help, Markdown: helpMD},
		Properties: map[string]any{
			"tags": slices.Compact(tags),
		},
		rank: -1,
	}
	if len(refs) > 0 {
		rule.HelpURI = refs[0]
	}
	return rule
}

// raise gives the rule the highest severity among its results, because GitHub
// shows one severity per rule.
func (r *sarifRule) raise(f *model.Finding) {
	if rank := f.Severity.Rank(); rank > r.rank {
		r.rank = rank
		r.Default.Level = sarifLevelOf(f.Severity)
		if score := securitySeverity(f); score != "" {
			r.Properties["security-severity"] = score
		}
	}
}

func sarifLevelOf(s model.Severity) string {
	switch s {
	case model.Critical, model.High:
		return "error"
	case model.Low:
		return "note"
	}
	return "warning"
}

// securitySeverity returns the CVSS score when it agrees with the finding's
// severity, else a value from the matching band, so GitHub shows our severity.
func securitySeverity(f *model.Finding) string {
	bands := map[model.Severity][3]float64{ // low, high, default
		model.Critical: {9.0, 10, 9.5}, model.High: {7.0, 8.9, 8.0}, model.Medium: {4.0, 6.9, 5.5}, model.Low: {0.1, 3.9, 2.0},
	}
	band, ok := bands[f.Severity]
	if !ok {
		return ""
	}
	score := band[2]
	if f.CVSS >= band[0] && f.CVSS <= band[1] {
		score = f.CVSS
	}
	return strconv.FormatFloat(score, 'f', 1, 64)
}

func newSARIFResult(r *model.Report, id string, index int, f *model.Finding) sarifResult {
	text := clean(f.Title)
	if text == "" {
		text = id
	}
	if pkg := packageText(f.Package); pkg != "" {
		text = pkg + ": " + text
		if fix := fixedVersion(f); fix != "" {
			text += ". Fixed in " + fix + "."
		}
		if via := pathText(f.Package); via != "" {
			text += " Introduced through " + via + "."
		}
	}
	if f.KEV {
		text += " This vulnerability is known to be exploited."
	}
	if c := clean(f.Location.ShortCommit()); c != "" {
		text += " Found in commit " + c + "."
	}
	region := sarifRegion{StartLine: max(1, f.Location.StartLine)}
	if f.Location.EndLine > region.StartLine {
		region.EndLine = f.Location.EndLine
	}
	res := sarifResult{
		RuleID: id, RuleIndex: index, Level: sarifLevelOf(f.Severity),
		// Brackets are link syntax in SARIF messages.
		Message:      sarifMessage{Text: strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`).Replace(text)},
		Locations:    []sarifLocation{{sarifPhysical{sarifArtifact{sarifURI(r, f), "%SRCROOT%"}, region}}},
		Suppressions: []sarifSuppression{},
		Properties:   map[string]any{"kind": f.Kind, "score": f.Score, "severity": normalSeverity(f.Severity)},
	}
	if f.Fingerprint != "" {
		// GitHub tracks alerts by primaryLocationLineHash only. Its own value
		// would be equal for every finding in the same lockfile.
		res.PartialFingerprints = map[string]string{
			"wardori/v1":              f.Fingerprint,
			"wardori/receipt/v1":      f.Fingerprint,
			"primaryLocationLineHash": f.Fingerprint,
		}
	}
	if f.Reachability != "" {
		res.Properties["reachability"] = f.Reachability
	}
	if f.KeyCheck != nil {
		res.Properties["keyCheck"] = f.KeyCheck.Status
	}
	if f.EPSS > 0 {
		res.Properties["epss"] = f.EPSS
	}
	if f.Ignored {
		res.Suppressions = append(res.Suppressions, sarifSuppression{"external", "accepted", clean(f.IgnoreReason)})
	}
	return res
}

// sarifURI returns a relative URI. GitHub drops results without a location, so
// findings without a file point at the target itself.
func sarifURI(r *model.Report, f *model.Finding) string {
	file := f.Location.File
	if file == "" && f.Package != nil {
		file = f.Package.File
	}
	if file == "" {
		file = r.Target
	}
	file = strings.TrimPrefix(path.Clean("/"+strings.ToValidUTF8(file, "_")), "/")
	if file == "" {
		file = "unknown"
	}
	segments := strings.Split(file, "/")
	for i, s := range segments {
		segments[i] = strings.ReplaceAll(url.PathEscape(s), ":", "%3A")
	}
	return strings.Join(segments, "/")
}

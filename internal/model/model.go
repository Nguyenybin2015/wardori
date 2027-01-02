// Package model holds the types shared by every part of Wardori.
package model

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Unknown  Severity = "unknown"
)

// Rank orders severities; higher is worse.
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

type Kind string

const (
	KindSCA       Kind = "sca"       // vulnerable open source dependency
	KindCode      Kind = "code"      // SAST
	KindContainer Kind = "container" // vulnerable package in an image
	KindIaC       Kind = "iac"
	KindSecret    Kind = "secret"
	KindLicense   Kind = "license"
)

type Reachability string

const (
	ReachUnknown     Reachability = "unknown"
	ReachCalled      Reachability = "called"       // call graph proves the vulnerable symbol is called
	ReachImported    Reachability = "imported"     // package is imported by first-party code
	ReachNotImported Reachability = "not_imported" // direct dependency with no import found
	ReachNotCalled   Reachability = "not_called"   // call graph found no call
)

type Package struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Ecosystem    string   `json:"ecosystem"` // canonical: npm pypi go maven cargo rubygems composer nuget deb apk rpm, else lower-case source name
	FixedVersion string   `json:"fixedVersion,omitempty"`
	Direct       bool     `json:"direct"`
	Dev          bool     `json:"dev"`
	Licenses     []string `json:"licenses,omitempty"`
	Path         []string `json:"path,omitempty"` // "name@version", from direct dependency to this one
	File         string   `json:"file,omitempty"` // manifest or lockfile, relative to target
}

type Location struct {
	File      string `json:"file"` // slash-separated, relative to the scan target
	StartLine int    `json:"startLine,omitempty"`
	EndLine   int    `json:"endLine,omitempty"`
	Snippet   string `json:"snippet,omitempty"` // never contains a secret value
	Resource  string `json:"resource,omitempty"`
	Commit    string `json:"commit,omitempty"` // set when only this earlier commit has it
}

// ShortCommit is the commit as people write it, or "".
func (l Location) ShortCommit() string { return l.Commit[:min(7, len(l.Commit))] }

type Finding struct {
	Fingerprint  string       `json:"fingerprint"` // stable across scans; set by engine
	Kind         Kind         `json:"kind"`
	RuleID       string       `json:"ruleId"` // canonical: CVE when known, else GHSA/rule id
	Aliases      []string     `json:"aliases,omitempty"`
	Title        string       `json:"title"`
	Description  string       `json:"description,omitempty"`
	Remediation  string       `json:"remediation,omitempty"`
	Severity     Severity     `json:"severity"`
	CVSS         float64      `json:"cvss,omitempty"`
	EPSS         float64      `json:"epss,omitempty"` // probability 0..1
	KEV          bool         `json:"kev,omitempty"`  // in CISA Known Exploited Vulnerabilities
	CWE          []string     `json:"cwe,omitempty"`  // "CWE-79"
	References   []string     `json:"references,omitempty"`
	Package      *Package     `json:"package,omitempty"`
	Location     Location     `json:"location"`
	Sources      []string     `json:"sources"` // scanners that reported it
	Reachability Reachability `json:"reachability,omitempty"`
	Uses         []Use        `json:"uses,omitempty"`     // what the code uses of an imported package, at most 10
	Score        int          `json:"score"`              // priority 0..1000
	Test         bool         `json:"test,omitempty"`     // code or infrastructure finding that is in test code, or needs it
	KeyCheck     *KeyCheck    `json:"keyCheck,omitempty"` // of a secret, when somebody asked for it
	Ignored      bool         `json:"ignored,omitempty"`
	IgnoreReason string       `json:"ignoreReason,omitempty"`
	IgnoreUntil  *time.Time   `json:"ignoreUntil,omitempty"`
	Related      []string     `json:"-"` // CVEs that an advisory calls related, but not the same flaw
	SecretTag    string       `json:"-"` // tells secrets in the same place apart; part of the fingerprint
	SecretSum    [32]byte     `json:"-"` // hash of the whole secret, to compare secrets within one scan; never written anywhere
}

// Use is a place in first-party code that uses a package.
type Use struct {
	Name       string `json:"name,omitempty"` // as the package calls it; empty for an import
	File       string `json:"file"`
	Line       int    `json:"line"`
	InAdvisory bool   `json:"inAdvisory,omitempty"` // the advisory mentions the name, which proves nothing
}

// UsesText lists uses in one line. text makes names and paths safe for the output.
func UsesText(uses []Use, text func(string) string) string {
	parts := make([]string, 0, len(uses))
	for _, u := range uses {
		name, place := "imported", text(u.File)
		if u.Name != "" {
			name = text(u.Name)
		}
		if u.Line > 0 {
			place += ":" + strconv.Itoa(u.Line)
		}
		if u.InAdvisory {
			place += ", named in the advisory"
		}
		parts = append(parts, name+" ("+place+")")
	}
	return strings.Join(parts, ", ")
}

// KeyCheck is what the issuer of a leaked key said about it.
type KeyCheck struct {
	Status string    `json:"status"` // keycheck.Active or keycheck.Refused
	Host   string    `json:"host"`   // who was asked
	At     time.Time `json:"at"`
}

// HistoryScanner looks for secrets in earlier commits.
const HistoryScanner = "gitleaks-history"

// ScannerRun records what one scanner did. Findings of a Kind may only be
// treated as "gone" when every run covering that Kind succeeded.
type ScannerRun struct {
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Kinds    []Kind `json:"kinds"`
	Status   string `json:"status"`          // ok | error | skipped
	Error    string `json:"error,omitempty"` // with status ok: what was not fully checked
	Duration int64  `json:"durationMs"`
}

// IsEnrichment reports whether this run is a ranking/enrichment helper whose
// failure degrades priority scoring but hides no findings.
func (s ScannerRun) IsEnrichment() bool {
	return len(s.Kinds) == 0 && (s.Name == "intel" || s.Name == "reach" || s.Name == "key-check")
}

// NoiseSummary records how raw scanner findings were narrowed to actionable ones.
type NoiseSummary struct {
	Raw          int `json:"raw"`
	Actionable   int `json:"actionable"`
	Deduplicated int `json:"deduplicated,omitempty"`
	Unreachable  int `json:"unreachable,omitempty"`
	Unverified   int `json:"unverified,omitempty"`
	LowRiskNoFix int `json:"lowRiskNoFix,omitempty"`
	Test         int `json:"test,omitempty"`
	Ignored      int `json:"ignored,omitempty"`
}

// ReceiptReason explains why a scan could not be certified complete.
type ReceiptReason struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// ReceiptInfo summarizes the coverage receipt decision attached to a report.
type ReceiptInfo struct {
	Verdict         string          `json:"verdict"`
	ExitCode        int             `json:"exitCode"`
	Complete        bool            `json:"complete"`
	Reasons         []ReceiptReason `json:"reasons"`
	DiffHash        string          `json:"diffHash,omitempty"`
	PredicateDigest string          `json:"predicateDigest,omitempty"`
}

type Report struct {
	SchemaVersion int           `json:"schemaVersion"` // 1
	ToolVersion   string        `json:"toolVersion"`
	Project       string        `json:"project"`
	Target        string        `json:"target"`                // display name, not an absolute path
	TargetType    string        `json:"targetType"`            // directory | image
	Environment   string        `json:"environment,omitempty"` // development, staging, production, ...
	Branch        string        `json:"branch,omitempty"`
	Commit        string        `json:"commit,omitempty"`
	StartedAt     time.Time     `json:"startedAt"`
	FinishedAt    time.Time     `json:"finishedAt"`
	Scanners      []ScannerRun  `json:"scanners"`
	Packages      []Package     `json:"packages"`
	Findings      []Finding     `json:"findings"`
	NoiseSummary  *NoiseSummary `json:"noiseSummary,omitempty"`
	SourceRepo    string        `json:"sourceRepo,omitempty"`
	Notes         []string      `json:"notes,omitempty"` // what the policy or a flag kept out of the scan
	Receipt       *ReceiptInfo  `json:"receipt,omitempty"`
}

// Complete reports whether k was scanned and nothing covering it failed or
// reported incomplete coverage. The history of a repository says nothing about
// the code as it is now, so it does not count.
func (r *Report) Complete(k Kind) bool {
	covered := false
	for _, s := range r.Scanners {
		if s.Name == "coverage" {
			if s.Status != "ok" || s.Error != "" {
				if (len(s.Kinds) == 0 && (k == KindSCA || k == KindLicense)) || slices.Contains(s.Kinds, k) {
					return false
				}
			}
			continue
		}
		if s.Name == HistoryScanner {
			continue
		}
		for _, sk := range s.Kinds {
			if sk != k {
				continue
			}
			if s.Status != "ok" || s.Error != "" {
				return false
			}
			covered = true
		}
	}
	return covered
}

// EffectiveSources normalises a finding's scanner provenance for completeness
// checks. Derived license findings from "policy" depend on "trivy".
func EffectiveSources(sources []string, k Kind) []string {
	var out []string
	for _, src := range sources {
		if src == "" {
			continue
		}
		if k == KindLicense && src == "policy" {
			src = "trivy"
		}
		if !slices.Contains(out, src) {
			out = append(out, src)
		}
	}
	return out
}

// CompleteSources reports whether every scanner in sources completed k cleanly.
// Legacy findings without recorded sources fall back to Complete(k).
func (r *Report) CompleteSources(sources []string, k Kind) bool {
	if !r.Complete(k) {
		return false
	}
	srcs := EffectiveSources(sources, k)
	if len(srcs) == 0 {
		return true
	}
	ok := make(map[string]bool, len(r.Scanners))
	for _, s := range r.Scanners {
		if s.Name != "coverage" && s.Status == "ok" && s.Error == "" && slices.Contains(s.Kinds, k) {
			ok[s.Name] = true
		}
	}
	for _, src := range srcs {
		if !ok[src] {
			return false
		}
	}
	return true
}

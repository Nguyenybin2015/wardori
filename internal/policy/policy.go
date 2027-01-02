// Package policy reads .wardori.yml and decides which findings are ignored
// and which ones fail a build.
package policy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// FileName is the policy file looked up in the root of a scanned directory.
const FileName = ".wardori.yml"

// FailNever as FailOn disables build failures.
const FailNever model.Severity = "none"

const (
	maxFileSize = 1 << 20
	dateLayout  = "2006-01-02"
)

var optInScanners = []string{"checkov", "grype", model.HistoryScanner}

type Policy struct {
	Version int            `yaml:"version"`
	FailOn  model.Severity `yaml:"fail_on"`
	// FailOnFixableOnly limits failures of vulnerable packages to those with a
	// fixed version. Other kinds have no such notion and are not affected.
	FailOnFixableOnly bool `yaml:"fail_on_fixable_only"`
	// FailOnReachableOnly skips SCA failures only when proven not_called or
	// not_imported; unknown reachability fails closed. Secrets, SAST, IaC and
	// other kinds still fail per fail_on.
	FailOnReachableOnly bool `yaml:"fail_on_reachable_only"`
	// FailOnTests makes code and infrastructure findings in test code fail
	// like any other. Secrets always do: real ones are often in tests.
	FailOnTests bool `yaml:"fail_on_tests"`
	// VerifyCmd is the build/test command run by `wardori fix --apply --verify`
	// to validate dependency upgrades before keeping them.
	VerifyCmd string `yaml:"verify_cmd"`
	// BuildCmd and TestCmd are the separate build and test commands required by
	// the Gate 4 verified fix PR gate (`wardori fix --pr` and `--update --pr`).
	BuildCmd string       `yaml:"build_cmd"`
	TestCmd  string       `yaml:"test_cmd"`
	Ignore   []IgnoreRule `yaml:"ignore"`
	Licenses Licenses     `yaml:"licenses"`
	Exclude  []string     `yaml:"exclude"`
	Scanners []string     `yaml:"scanners"`
	Admit    Admit        `yaml:"admit"`
}

// Admit configures `wardori admit`. Allow and Deny hold "ecosystem:name";
// Deny wins.
type Admit struct {
	Allow              []string `yaml:"allow"`
	Deny               []string `yaml:"deny"`
	MinAgeDays         int      `yaml:"min_age_days"`
	MinWeeklyDownloads int64    `yaml:"min_weekly_downloads"`
	Strict             bool     `yaml:"strict"`
}

// IgnoreRule ignores the findings that match every matcher that is set.
type IgnoreRule struct {
	ID      string `yaml:"id"`      // fingerprint, rule id or alias
	Path    string `yaml:"path"`    // glob, see MatchGlob
	Package string `yaml:"package"` // glob on name, or name@version
	Reason  string `yaml:"reason"`
	Expires string `yaml:"expires"` // YYYY-MM-DD, the last day (UTC) the rule applies
}

// Licenses holds SPDX ids, which may contain * wildcards. Deny wins over
// Allow. A non-empty Allow denies every other identified licence.
type Licenses struct {
	Deny  []string `yaml:"deny"`
	Allow []string `yaml:"allow"`
}

func Default() *Policy {
	return &Policy{Version: 1, FailOn: model.High}
}

// Load reads the policy file in dir. A missing file gives the defaults.
func Load(dir string) (*Policy, error) {
	name := filepath.Join(dir, FileName)
	// Lstat: a link in an untrusted repo could point at a private file, whose
	// content would then show up in a parse error.
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(filepath.Join(dir, ".wardori.yaml")); err == nil {
			return nil, fmt.Errorf("found .wardori.yaml: rename it to %s", FileName)
		}
		return Default(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", FileName)
	}
	if info.Size() > maxFileSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", FileName, maxFileSize)
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	defer f.Close()
	p, err := parse(io.LimitReader(f, maxFileSize))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	return p, nil
}

func parse(r io.Reader) (*Policy, error) {
	p := Default()
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(p); err != nil {
		if errors.Is(err, io.EOF) {
			return Default(), nil
		}
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("only one YAML document is allowed")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Policy) validate() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if p.Version != 1 {
		fail("version %d is not supported, use 1", p.Version)
	}
	p.FailOn = model.Severity(strings.ToLower(string(p.FailOn)))
	switch p.FailOn {
	case model.Critical, model.High, model.Medium, model.Low, model.Unknown, FailNever:
	default:
		fail("fail_on: %q is not one of critical, high, medium, low, unknown, none", p.FailOn)
	}
	for i := range p.Ignore {
		r := &p.Ignore[i]
		r.ID, r.Path, r.Package = strings.TrimSpace(r.ID), strings.TrimSpace(r.Path), strings.TrimSpace(r.Package)
		if r.ID == "" && r.Path == "" && r.Package == "" {
			fail("ignore[%d]: needs at least one of id, path, package", i)
		}
		if strings.TrimSpace(r.Reason) == "" {
			fail("ignore[%d]: reason is required", i)
		}
		if r.Expires != "" {
			if _, err := time.Parse(dateLayout, r.Expires); err != nil {
				fail("ignore[%d]: expires %q is not a YYYY-MM-DD date", i, r.Expires)
			}
		}
		if r.Path != "" {
			if err := checkGlob(r.Path); err != nil {
				fail("ignore[%d]: path: %w", i, err)
			}
		}
	}
	for i, g := range p.Exclude {
		if err := checkGlob(g); err != nil {
			fail("exclude[%d]: %w", i, err)
		}
	}
	for _, l := range slices.Concat(p.Licenses.Deny, p.Licenses.Allow) {
		if strings.TrimSpace(l) == "" {
			fail("licenses: empty entry")
		}
	}
	for i, s := range p.Scanners {
		if !slices.Contains(optInScanners, s) {
			fail("scanners[%d]: %q is not one of %s", i, s, strings.Join(optInScanners, ", "))
		}
	}
	p.VerifyCmd = strings.TrimSpace(p.VerifyCmd)
	if strings.ContainsAny(p.VerifyCmd, "\x00\r\n") {
		fail("verify_cmd: must be a single-line command without control characters")
	}
	p.BuildCmd = strings.TrimSpace(p.BuildCmd)
	if strings.ContainsAny(p.BuildCmd, "\x00\r\n") {
		fail("build_cmd: must be a single-line command without control characters")
	}
	p.TestCmd = strings.TrimSpace(p.TestCmd)
	if strings.ContainsAny(p.TestCmd, "\x00\r\n") {
		fail("test_cmd: must be a single-line command without control characters")
	}
	for _, e := range slices.Concat(p.Admit.Allow, p.Admit.Deny) {
		eco, name, _ := strings.Cut(e, ":")
		if !slices.Contains([]string{"npm", "pypi", "go", "cargo"}, eco) || name == "" {
			fail("admit: %q is not npm:, pypi:, go: or cargo: followed by a name", e)
		}
	}
	if p.Admit.MinAgeDays < 0 || p.Admit.MinWeeklyDownloads < 0 {
		fail("admit: thresholds cannot be negative")
	}
	return errors.Join(errs...)
}

// Apply returns fs with ignore rules applied and licence findings added.
// Ignored findings are kept and marked. fs itself is not changed.
func (p *Policy) Apply(fs []model.Finding, pkgs []model.Package, now time.Time) []model.Finding {
	out := slices.Clone(fs)
	seen := map[string]bool{}
	for _, f := range fs {
		if f.Kind == model.KindLicense {
			seen[f.Fingerprint] = true
		}
	}
	for _, f := range p.Licenses.check(pkgs) {
		if !seen[f.Fingerprint] {
			seen[f.Fingerprint] = true
			out = append(out, f)
		}
	}
	for _, r := range p.Ignore {
		if !r.active(now) {
			continue
		}
		for i := range out {
			if !out[i].Ignored && r.matches(&out[i]) {
				out[i].Ignored = true
				out[i].IgnoreReason = r.Reason
				out[i].IgnoreUntil = r.until()
			}
		}
	}
	return out
}

// Violations returns the findings that must fail the build.
func (p *Policy) Violations(fs []model.Finding) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if p.Passes(f) == "" {
			out = append(out, f)
		}
	}
	return out
}

// Passes tells why a finding does not violate the policy, or returns "" if it does.
func (p *Policy) Passes(f model.Finding) string {
	threshold := p.FailOn
	if threshold == "" {
		threshold = model.High
	}
	vulnerablePackage := f.Kind == model.KindSCA || f.Kind == model.KindContainer
	switch {
	case f.Ignored:
		return "ignored"
	case p.FailOn == FailNever:
		return "fail_on is none"
	case !f.KEV && f.Severity.Rank() < threshold.Rank():
		return "below " + string(threshold)
	case f.Test && !p.FailOnTests:
		return "in test code"
	case p.FailOnFixableOnly && vulnerablePackage && (f.Package == nil || f.Package.FixedVersion == ""):
		return "no fixed version"
	case p.FailOnReachableOnly && f.Kind == model.KindSCA && f.Reachability == model.ReachNotCalled:
		return "the vulnerable function is not called"
	case p.FailOnReachableOnly && f.Kind == model.KindSCA && f.Reachability == model.ReachNotImported:
		return "the package is not imported"
	}
	return ""
}

func (r IgnoreRule) until() *time.Time {
	if r.Expires == "" {
		return nil
	}
	last, err := time.Parse(dateLayout, r.Expires)
	if err != nil {
		return nil
	}
	end := last.UTC().AddDate(0, 0, 1)
	return &end
}

func (r IgnoreRule) active(now time.Time) bool {
	if r.Expires == "" {
		return true
	}
	last, err := time.Parse(dateLayout, r.Expires)
	return err == nil && now.Before(last.AddDate(0, 0, 1))
}

func (r IgnoreRule) matches(f *model.Finding) bool {
	if r.ID == "" && r.Path == "" && r.Package == "" {
		return false
	}
	if r.ID != "" {
		same := func(s string) bool { return strings.EqualFold(s, r.ID) }
		if !same(f.Fingerprint) && !same(f.RuleID) && !slices.ContainsFunc(f.Aliases, same) {
			return false
		}
	}
	if r.Path != "" {
		inManifest := f.Package != nil && MatchGlob(r.Path, f.Package.File)
		if !inManifest && !MatchGlob(r.Path, f.Location.File) {
			return false
		}
	}
	if r.Package != "" {
		if f.Package == nil {
			return false
		}
		want, name := strings.ToLower(r.Package), strings.ToLower(f.Package.Name)
		if !wildcard(want, name) && !wildcard(want, name+"@"+strings.ToLower(f.Package.Version)) {
			return false
		}
	}
	return true
}

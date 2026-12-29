package scanner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

const osvNoPackages = 128

// osv-scanner exits with 0, 1 or 128 even when it could not read a lockfile.
var osvProblem = regexp.MustCompile(`(?im)^.*\b(error|failed|could not|unable)\b.*$`)

func runOSV(ctx context.Context, j *job) error {
	// An explicit config replaces every osv-scanner.toml found in the target.
	config, err := j.write("osv-scanner.toml", "")
	if err != nil {
		return err
	}
	report := j.path("osv.json")
	args := []string{
		"scan", "source", "--recursive", "--no-ignore", "--config=" + config,
		"--no-resolve",           // results would depend on what a registry serves today
		"--no-call-analysis=all", // runs the target's build
		"--all-packages", "--verbosity=error", "--format=json", "--output-file=" + report,
	}
	switch {
	case j.opts.updateDB:
		args = append(args, "--offline-vulnerabilities", "--download-offline-databases")
	case j.opts.Offline:
		args = append(args, "--offline")
	}
	// Directory patterns are matched against the path without its leading slash.
	root := regexp.QuoteMeta(strings.Trim(slashPath(j.opts.Target), "/"))
	for _, p := range dirGlobs([]string{"**/node_modules/", "**/.git/"}, j.opts.Exclude) {
		args = append(args, `--x-exclude=r:^`+root+`/`+globExpr(p)+`(?:/.*)?$`)
	}
	out, err := j.exec(ctx, nil, append(args, "--", j.opts.Target)...)
	if err != nil {
		return err
	}
	if out.code == osvNoPackages && !osvProblem.MatchString(out.stderr) {
		return nil
	}
	if out.code <= 1 {
		var r osvReport
		if err := decode(report, &r); err != nil {
			return err
		}
		j.parseOSV(&r)
	}
	switch {
	case j.opts.Offline && strings.Contains(out.stderr, "no offline version of the OSV database"):
		return errors.New("offline: no OSV database on this machine; run `wardori tools update-db <dir>` online first")
	case out.code > 1:
		return j.failExit(out)
	case osvProblem.MatchString(out.stderr):
		return j.fail(out, "incomplete scan")
	}
	return nil
}

// UpdateOSV downloads the OSV databases that an offline scan of target needs:
// one for each package ecosystem found in it.
func UpdateOSV(ctx context.Context, target string) error {
	target, err := checkTarget(target, TargetDirectory)
	if err != nil {
		return err
	}
	bin, _, err := tools.Find("osv-scanner")
	if err != nil {
		return err
	}
	j, err := newJob(bin, Options{Target: target, TargetType: TargetDirectory, updateDB: true})
	if err != nil {
		return err
	}
	defer j.close()
	if err := runOSV(ctx, j); err != nil {
		return fmt.Errorf("osv-scanner: %w", err)
	}
	return nil
}

type osvReport struct {
	Results []struct {
		Source   struct{ Path string }
		Packages []osvPackage
	}
}

type osvPackage struct {
	Package          struct{ Name, Version, Ecosystem string }
	DependencyGroups []string `json:"dependency_groups"`
	Groups           []struct {
		IDs         []string `json:"ids"`
		Aliases     []string `json:"aliases"`
		MaxSeverity string   `json:"max_severity"`
	}
	Vulnerabilities []osvVuln
}

type osvVuln struct {
	ID, Summary, Details string
	Related              []string
	Affected             []struct {
		Package struct{ Name, Ecosystem string }
		Ranges  []struct {
			Type   string
			Events []struct{ Fixed string }
		}
	}
	References       []struct{ URL string }
	DatabaseSpecific struct {
		Severity any      // a string in GHSA, free-form elsewhere
		CWEs     []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

func (j *job) parseOSV(r *osvReport) {
	for _, res := range r.Results {
		file := j.rel(res.Source.Path)
		for _, p := range res.Packages {
			eco := Ecosystem(p.Package.Ecosystem)
			pkg := model.Package{
				Name: p.Package.Name, Version: displayVersion(eco, p.Package.Version), Ecosystem: eco,
				Dev: devOnly(p.DependencyGroups), File: file,
			}
			j.packages = append(j.packages, pkg)
			for _, g := range p.Groups {
				if len(g.IDs) == 0 {
					continue
				}
				ids := slices.Concat(g.IDs, g.Aliases)
				f := model.Finding{
					Kind: model.KindSCA, RuleID: CanonicalID(ids), Aliases: ids,
					Location: model.Location{File: file},
				}
				fpkg := pkg
				f.Package = &fpkg
				f.CVSS, _ = strconv.ParseFloat(g.MaxSeverity, 64)
				f.Severity = cvssSeverity(f.CVSS)
				for _, v := range p.Vulnerabilities {
					if slices.Contains(g.IDs, v.ID) {
						v.addTo(&f, p.Package.Version)
					}
				}
				j.findings = append(j.findings, f)
			}
		}
	}
}

func (v *osvVuln) addTo(f *model.Finding, installed string) {
	// GitHub advisories have the best titles and texts.
	ghsa := strings.HasPrefix(v.ID, "GHSA-")
	if v.Summary != "" && (f.Title == "" || ghsa) {
		f.Title = v.Summary
	}
	if v.Details != "" && (f.Description == "" || ghsa) {
		f.Description = v.Details
	}
	for _, id := range v.Related {
		if strings.HasPrefix(id, "CVE-") { // distributions list dozens of their own
			f.Related = append(f.Related, id)
		}
	}
	f.CWE = append(f.CWE, v.DatabaseSpecific.CWEs...)
	f.References = append(f.References, "https://osv.dev/vulnerability/"+v.ID)
	for _, r := range v.References {
		f.References = append(f.References, r.URL)
	}
	if f.CVSS == 0 {
		s, _ := v.DatabaseSpecific.Severity.(string)
		if strings.HasPrefix(v.ID, "MAL-") { // malicious package, never scored
			s = "critical"
		}
		if sev := severity(s); sev.Rank() > f.Severity.Rank() {
			f.Severity = sev
		}
	}
	var fixes []string
	for _, a := range v.Affected {
		eco := Ecosystem(a.Package.Ecosystem)
		if eco != f.Package.Ecosystem || NormalizeName(eco, a.Package.Name) != NormalizeName(eco, f.Package.Name) {
			continue
		}
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				continue
			}
			for _, e := range r.Events {
				fixes = append(fixes, e.Fixed)
			}
		}
	}
	// Advisories for the same flaw may disagree; the higher fix satisfies all.
	if fix := fixedVersion(f.Package.Ecosystem, installed, fixes); fix != "" && (f.Package.FixedVersion == "" || CompareVersions(fix, f.Package.FixedVersion) > 0) {
		f.Package.FixedVersion = fix
	}
}

func devOnly(groups []string) bool {
	for _, g := range groups {
		g = strings.ToLower(g)
		if !strings.Contains(g, "dev") && !strings.Contains(g, "test") {
			return false
		}
	}
	return len(groups) > 0
}

// CanonicalID picks the id to show for a flaw with several: a CVE, then a
// GHSA, then whatever sorts first.
func CanonicalID(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	return slices.MinFunc(ids, func(a, b string) int {
		return cmp.Or(cmp.Compare(idRank(a), idRank(b)), cmp.Compare(a, b))
	})
}

func idRank(id string) int {
	switch {
	case strings.HasPrefix(id, "CVE-"):
		return 0
	case strings.HasPrefix(id, "GHSA-"):
		return 1
	}
	return 2
}

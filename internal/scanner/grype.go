package scanner

import (
	"context"
	"errors"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// anchoreSources restricts grype and syft to image stores.
func anchoreSources(offline bool) []string {
	args := []string{"--from=docker", "--from=podman"}
	if !offline {
		args = append(args, "--from=registry")
	}
	return args
}

func runGrype(ctx context.Context, j *job) error {
	report := j.path("grype.json")
	env := []string{"GRYPE_CHECK_FOR_APP_UPDATE=false"}
	if j.opts.Offline {
		env = append(env, "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_VALIDATE_AGE=false")
	}
	args := append(anchoreSources(j.opts.Offline), "--output=json", "--file="+report, "--", j.opts.Target)
	out, err := j.exec(ctx, env, args...)
	if err != nil {
		return err
	}
	if out.code != 0 {
		if j.opts.Offline && strings.Contains(out.stderr, "database does not exist") {
			return errors.New("offline: no grype vulnerability database on this machine; run `grype db update` online first")
		}
		return j.failExit(out)
	}
	var r grypeReport
	if err := decode(report, &r); err != nil {
		return err
	}
	j.parseGrype(&r)
	return nil
}

type grypeVuln struct {
	ID, DataSource, Severity, Description string
	URLs                                  []string
	CVSS                                  []struct {
		Version string
		Type    string
		Metrics struct{ BaseScore float64 }
	}
	CWEs []struct{ CWE string }
	Fix  struct{ Versions []string }
}

type grypeReport struct {
	Matches []struct {
		Vulnerability grypeVuln
		Related       []grypeVuln `json:"relatedVulnerabilities"`
		Artifact      struct {
			Name, Version, Type, PURL string
			Locations                 []struct{ Path string }
			Licenses                  []string
		}
	}
	Distro struct{ Name, Version string }
}

func (j *job) parseGrype(r *grypeReport) {
	for _, m := range r.Matches {
		v, a := m.Vulnerability, m.Artifact
		eco := Ecosystem(a.Type)
		if a.PURL != "" {
			eco = Ecosystem(purlType(a.PURL))
		}
		pkg := model.Package{Name: a.Name, Version: displayVersion(eco, a.Version), Ecosystem: eco, Licenses: a.Licenses}
		if eco == "maven" { // the artifact name lacks the group id
			if n := purlName(a.PURL); n != "" {
				pkg.Name = n
			}
		}
		pkg.FixedVersion = fixedVersion(eco, a.Version, v.Fix.Versions)

		f := model.Finding{
			Kind: model.KindContainer, RuleID: v.ID, Severity: severity(v.Severity), Description: v.Description,
			References: append([]string{v.DataSource}, v.URLs...), Package: &pkg,
		}
		switch eco {
		case "apk", "deb", "rpm":
			f.Location.Resource = strings.TrimSpace(r.Distro.Name + " " + r.Distro.Version)
		default:
			if len(a.Locations) > 0 {
				pkg.File = j.rel(a.Locations[0].Path)
			}
			f.Location.File = pkg.File
		}
		// A distribution advisory relates to every CVE it fixes; only a single
		// relation means the same flaw.
		if len(m.Related) == 1 {
			rel := m.Related[0]
			f.Aliases = []string{v.ID, rel.ID}
			f.RuleID = CanonicalID(f.Aliases)
			if f.Description == "" {
				f.Description = rel.Description
			}
			f.References = append(append(f.References, rel.DataSource), rel.URLs...)
		}
		f.CVSS = v.score()
		for _, rel := range m.Related {
			if f.CVSS == 0 {
				f.CVSS = rel.score()
			}
		}
		for _, c := range v.CWEs {
			f.CWE = append(f.CWE, c.CWE)
		}
		j.findings = append(j.findings, f)
	}
}

// score prefers CVSS v3 to v4 and those to v2, and primary to secondary sources.
func (v *grypeVuln) score() float64 {
	best, rank := 0.0, 0
	for _, c := range v.CVSS {
		r := map[byte]int{'3': 5, '4': 3, '2': 1}[(c.Version + " ")[0]]
		if c.Type == "Primary" {
			r++
		}
		if r > rank || r == rank && c.Metrics.BaseScore > best {
			best, rank = c.Metrics.BaseScore, r
		}
	}
	return best
}

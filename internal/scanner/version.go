package scanner

import (
	"cmp"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

var ecosystems = map[string]string{
	"golang": "go", "gem": "rubygems", "crates.io": "cargo", "packagist": "composer",
	"python": "pypi", "pip": "pypi", "gomod": "go", "gobinary": "go",
	"alpine": "apk", "debian": "deb", "ubuntu": "deb",
}

// Ecosystem maps the names used by scanners to the canonical one.
func Ecosystem(s string) string {
	s = strings.ToLower(s)
	s, _, _ = strings.Cut(s, ":") // "Debian:12"
	if e, ok := ecosystems[s]; ok {
		return e
	}
	return s
}

func purlType(purl string) string {
	t, _, _ := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	return t
}

// purlName returns the ecosystem's own spelling of a purl's name.
func purlName(purl string) string {
	s := strings.TrimPrefix(purl, "pkg:")
	s, _, _ = strings.Cut(s, "?")
	s, _, _ = strings.Cut(s, "#")
	typ, s, ok := strings.Cut(s, "/")
	if !ok {
		return ""
	}
	if i := strings.LastIndexByte(s, '@'); i > 0 {
		s = s[:i]
	}
	if u, err := url.PathUnescape(s); err == nil {
		s = u
	}
	if typ == "maven" {
		s = strings.Replace(s, "/", ":", 1)
	}
	return s
}

var pep503 = regexp.MustCompile(`[-_.]+`)

// NormalizeName folds spellings that mean the same package.
func NormalizeName(ecosystem, name string) string {
	switch ecosystem {
	case "pypi":
		return pep503.ReplaceAllString(strings.ToLower(name), "-")
	case "composer", "nuget":
		return strings.ToLower(name)
	}
	return name
}

// displayVersion writes Go versions the way go.mod does.
func displayVersion(ecosystem, v string) string {
	if ecosystem == "go" && v != "" && v[0] >= '0' && v[0] <= '9' {
		return "v" + v
	}
	return v
}

// CompareVersions orders versions of any ecosystem well enough to pick an
// upgrade: numeric parts numerically, pre-releases before their release.
func CompareVersions(a, b string) int {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" && b == "" {
		return 0
	}
	if a == "" {
		return -1
	}
	if b == "" {
		return 1
	}
	ea, a := epoch(a)
	eb, b := epoch(b)
	if c := cmp.Compare(ea, eb); c != 0 {
		return c
	}
	x, y := versionParts(a), versionParts(b)
	for i := range max(len(x), len(y)) {
		if c := comparePart(part(x, i), part(y, i)); c != 0 {
			return c
		}
	}
	return 0
}

func epoch(v string) (int, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if e, rest, ok := strings.Cut(v, ":"); ok {
		if n, err := strconv.Atoi(e); err == nil {
			return n, rest
		}
	}
	return 0, v
}

var versionPart = regexp.MustCompile(`\d+|[a-z]+|~`)

func versionParts(v string) []string {
	v = strings.ToLower(v)
	idx := versionPart.FindAllStringIndex(v, -1)
	parts := make([]string, 0, len(idx))
	for _, m := range idx {
		p := v[m[0]:m[1]]
		// "1.0b1" is a beta, but "1.1.1b" and Debian's "1.1-2+b1" are not.
		numbered := m[1] < len(v) && v[m[1]] >= '0' && v[m[1]] <= '9'
		if full := shortPre[p]; full != "" && numbered && (m[0] == 0 || v[m[0]-1] != '+') {
			p = full
		}
		if p[0] < '0' || p[0] > '9' {
			parts = trimZeros(parts)
		}
		parts = append(parts, p)
	}
	return trimZeros(parts)
}

// trimZeros makes 1.0.0-rc.1 comparable to 1.0rc1.
func trimZeros(parts []string) []string {
	for len(parts) > 0 && strings.Trim(parts[len(parts)-1], "0") == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

var shortPre = map[string]string{"a": "alpha", "b": "beta", "c": "rc", "m": "milestone"}

func part(parts []string, i int) string {
	if i < len(parts) {
		return parts[i]
	}
	return ""
}

func comparePart(a, b string) int {
	ra, rb := partRank(a), partRank(b)
	if ra != rb {
		return cmp.Compare(ra, rb)
	}
	if ra == rankNumber {
		a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		if c := cmp.Compare(len(a), len(b)); c != 0 {
			return c
		}
	}
	return strings.Compare(a, b)
}

const (
	rankTilde = iota
	rankPre
	rankEnd
	rankWord
	rankNumber
)

func partRank(p string) int {
	switch {
	case p == "":
		return rankEnd
	case p == "~":
		return rankTilde
	case preRelease[p]:
		return rankPre
	case p[0] >= '0' && p[0] <= '9':
		return rankNumber
	}
	return rankWord
}

var preRelease = map[string]bool{"alpha": true, "beta": true, "rc": true, "cr": true,
	"dev": true, "pre": true, "preview": true, "snapshot": true, "milestone": true, "canary": true, "next": true}

func isPreRelease(v string) bool {
	for _, p := range versionParts(v) {
		if preRelease[p] {
			return true
		}
	}
	return false
}

// fixedVersion picks the smallest candidate above installed, a stable one if possible.
func fixedVersion(ecosystem, installed string, candidates []string) string {
	best := ""
	for _, c := range candidates {
		// The npm advisories in trivy's database hold ranges such as ">=1.2.3".
		c = strings.TrimLeft(strings.TrimSpace(c), ">=^~ ")
		if c == "" || strings.ContainsAny(c, "<>| ") || CompareVersions(c, installed) <= 0 {
			continue
		}
		if best == "" || isPreRelease(best) && !isPreRelease(c) ||
			isPreRelease(best) == isPreRelease(c) && CompareVersions(c, best) < 0 {
			best = c
		}
	}
	return displayVersion(ecosystem, best)
}

func severity(s string) model.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return model.Critical
	case "high", "important":
		return model.High
	case "medium", "moderate":
		return model.Medium
	case "low", "negligible", "minor":
		return model.Low
	}
	return model.Unknown
}

// cvssSeverity uses the CVSS v3 qualitative scale.
func cvssSeverity(score float64) model.Severity {
	switch {
	case score >= 9:
		return model.Critical
	case score >= 7:
		return model.High
	case score >= 4:
		return model.Medium
	case score > 0:
		return model.Low
	}
	return model.Unknown
}

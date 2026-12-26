package fix

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// version is a parsed version of any ecosystem. Exactly one of sem and pep is
// set, so only versions parsed for the same ecosystem may be compared.
type version struct {
	raw string // normalised spelling, without a leading "v" or "="
	sem string // "v" + semver
	pep *pepVersion

	epoch, major, minor, patch int
	pre                        bool
}

var (
	semverRE  = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	numericRE = regexp.MustCompile(`^\d+(\.\d+)*$`)
	pepRE     = regexp.MustCompile(`^(?:(\d+)!)?(\d+(?:\.\d+)*)` +
		`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?` +
		`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?` +
		`(?:[-_.]?(dev)[-_.]?(\d*))?` +
		`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)
)

func parseVersion(ecosystem, s string) (version, bool) {
	s = strings.TrimSpace(s)
	switch ecosystem {
	case "npm", "cargo", "go":
		s = strings.TrimPrefix(strings.TrimPrefix(s, "="), "v")
		sem := "v" + s
		if !semverRE.MatchString(s) || !semver.IsValid(sem) {
			return version{}, false
		}
		parts := strings.SplitN(s, ".", 3)
		major, err1 := strconv.Atoi(parts[0])
		minor, err2 := strconv.Atoi(parts[1])
		patchStr := parts[2]
		if i := strings.IndexAny(patchStr, "-+"); i >= 0 {
			patchStr = patchStr[:i]
		}
		patch, err3 := strconv.Atoi(patchStr)
		if err1 != nil || err2 != nil || err3 != nil {
			return version{}, false
		}
		// A Go pseudo-version is the normal way to name an untagged release.
		pre := semver.Prerelease(sem) != "" && !(ecosystem == "go" && module.IsPseudoVersion(sem))
		return version{raw: s, sem: sem, major: major, minor: minor, patch: patch, pre: pre}, true
	case "pypi":
		return parsePEP440(s)
	default:
		// These ecosystems are never edited; plain dotted numbers are enough to
		// recommend a version, and anything else is reported verbatim.
		s = strings.TrimPrefix(s, "v")
		if !numericRE.MatchString(s) {
			return version{}, false
		}
		return parsePEP440(s)
	}
}

func (v version) compare(w version) int {
	if v.pep != nil && w.pep != nil {
		return v.pep.compare(w.pep)
	}
	return semver.Compare(v.sem, w.sem)
}

func (v version) sameMajor(w version) bool { return v.epoch == w.epoch && v.major == w.major }
func (v version) sameMinor(w version) bool { return v.sameMajor(w) && v.minor == w.minor }

// breaking reports whether going from v to w may break callers. npm and cargo
// treat the minor number of a 0.x release as the breaking one.
func (v version) breaking(ecosystem string, w version) bool {
	if !v.sameMajor(w) {
		return true
	}
	return (ecosystem == "npm" || ecosystem == "cargo") && v.major == 0 && v.minor != w.minor
}

// pepVersion holds the PEP 440 sort key. Absent pre, post and dev segments are
// mapped to numbers that sort where the specification puts them.
type pepVersion struct {
	epoch                      int
	release                    []int
	preKind, preNum, post, dev int
	local                      []string
}

const maxInt = int(^uint(0) >> 1)

func parsePEP440(s string) (version, bool) {
	s = strings.TrimPrefix(strings.ToLower(s), "v")
	m := pepRE.FindStringSubmatch(s)
	if m == nil {
		return version{}, false
	}
	ok := true
	num := func(s string) int {
		if s == "" {
			return 0
		}
		n, err := strconv.Atoi(s)
		ok = ok && err == nil
		return n
	}
	p := &pepVersion{epoch: num(m[1]), post: -1, dev: maxInt}
	for part := range strings.SplitSeq(m[2], ".") {
		p.release = append(p.release, num(part))
	}
	hasPost := m[5] != "" || m[6] != ""
	if hasPost {
		p.post = num(m[5] + m[7])
	}
	if m[8] != "" {
		p.dev = num(m[9])
	}
	switch m[3] {
	case "a", "alpha":
		p.preKind = 1
	case "b", "beta":
		p.preKind = 2
	case "c", "rc", "pre", "preview":
		p.preKind = 3
	default:
		p.preKind = 4 // final release
		if !hasPost && m[8] != "" {
			p.preKind = 0 // 1.0.dev1 sorts before 1.0a1
		}
	}
	p.preNum = num(m[4])
	if m[10] != "" {
		p.local = strings.FieldsFunc(m[10], func(r rune) bool { return strings.ContainsRune("-_.", r) })
	}
	if !ok {
		return version{}, false
	}
	v := version{raw: s, pep: p, epoch: p.epoch, major: p.release[0], pre: m[3] != "" || m[8] != ""}
	if len(p.release) > 1 {
		v.minor = p.release[1]
	}
	for n := len(p.release); n > 1 && p.release[n-1] == 0; n-- {
		p.release = p.release[:n-1]
	}
	return v, true
}

func (p *pepVersion) compare(q *pepVersion) int {
	return cmp.Or(
		cmp.Compare(p.epoch, q.epoch),
		slices.Compare(p.release, q.release),
		cmp.Compare(p.preKind, q.preKind),
		cmp.Compare(p.preNum, q.preNum),
		cmp.Compare(p.post, q.post),
		cmp.Compare(p.dev, q.dev),
		slices.CompareFunc(p.local, q.local, compareLocal),
	)
}

func compareLocal(a, b string) int {
	x, errX := strconv.Atoi(a)
	y, errY := strconv.Atoi(b)
	switch {
	case errX == nil && errY == nil:
		return cmp.Compare(x, y)
	case errX == nil:
		return 1
	case errY == nil:
		return -1
	}
	return strings.Compare(a, b)
}

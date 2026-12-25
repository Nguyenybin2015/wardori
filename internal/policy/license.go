package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// Engine base score for a high severity finding, and its dev dependency factor.
const (
	licenseScore    = 540
	licenseDevScore = licenseScore * 6 / 10
)

type verdict int // ordered from best to worst

const (
	licenseOK verdict = iota
	licenseUnknown
	licenseBad
)

func (l Licenses) check(pkgs []model.Package) []model.Finding {
	if len(l.Deny) == 0 && len(l.Allow) == 0 {
		return nil
	}
	var out []model.Finding
	seen := map[string]bool{}
	for _, pkg := range pkgs {
		var bad []string
		for _, expr := range pkg.Licenses { // several entries: all of them apply
			if l.eval(expr) == licenseBad {
				bad = append(bad, strings.TrimSpace(expr))
			}
		}
		if len(bad) == 0 {
			continue
		}
		slices.Sort(bad)
		bad = slices.Compact(bad)
		names := strings.Join(bad, ", ")
		fp := licenseFingerprint(pkg, names)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		score := licenseScore
		if pkg.Dev {
			score = licenseDevScore
		}
		out = append(out, model.Finding{
			Fingerprint: fp,
			Kind:        model.KindLicense,
			RuleID:      "license-not-allowed",
			Title:       pkg.Name + " uses a licence your policy does not allow: " + names,
			Description: "The package " + pkg.Name + "@" + pkg.Version + " is distributed under " + names +
				", which the licence policy in " + FileName + " does not accept.",
			Remediation:  "Replace the package, obtain another licence, or record an exception under ignore in " + FileName + ".",
			Severity:     model.High,
			Package:      &pkg,
			Location:     model.Location{File: pkg.File},
			Sources:      []string{"policy"},
			Reachability: model.ReachUnknown,
			Score:        score,
		})
	}
	return out
}

// UnknownLicenses returns the packages whose licence the policy cannot judge.
func (p *Policy) UnknownLicenses(pkgs []model.Package) []string {
	l := p.Licenses
	if len(l.Deny) == 0 && len(l.Allow) == 0 {
		return nil
	}
	var out []string
	for _, pkg := range pkgs {
		if len(pkg.Licenses) == 0 || slices.ContainsFunc(pkg.Licenses, func(e string) bool { return l.eval(e) == licenseUnknown }) {
			out = append(out, pkg.Name+"@"+pkg.Version)
		}
	}
	return out
}

// The version is left out so an upgrade does not reopen a triaged finding.
func licenseFingerprint(p model.Package, licenses string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		string(model.KindLicense), p.Ecosystem, strings.ToLower(p.Name), p.File, strings.ToLower(licenses),
	}, "\x00")))
	return hex.EncodeToString(h[:])
}

func (l Licenses) eval(expr string) verdict {
	expr = strings.TrimSpace(expr)
	// Free text such as "Apache License 2.0" only matches as a whole.
	if listed(l.Deny, expr) {
		return licenseBad
	}
	if listed(l.Allow, expr) {
		return licenseOK
	}
	if len(expr) > 4096 {
		return licenseUnknown
	}
	p := exprParser{licenses: l, tokens: strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(expr))}
	v, ok := p.or()
	if !ok || len(p.tokens) > 0 {
		return licenseUnknown
	}
	return v
}

// exprParser evaluates "MIT OR (GPL-2.0-only WITH Classpath-exception-2.0 AND BSD-3-Clause)".
type exprParser struct {
	licenses Licenses
	tokens   []string
}

func (p *exprParser) accept(word string) bool {
	if len(p.tokens) > 0 && strings.EqualFold(p.tokens[0], word) {
		p.tokens = p.tokens[1:]
		return true
	}
	return false
}

func (p *exprParser) or() (verdict, bool) {
	v, ok := p.and()
	for ok && p.accept("OR") {
		var next verdict
		next, ok = p.and()
		v = min(v, next)
	}
	return v, ok
}

func (p *exprParser) and() (verdict, bool) {
	v, ok := p.term()
	for ok && p.accept("AND") {
		var next verdict
		next, ok = p.term()
		v = max(v, next)
	}
	return v, ok
}

func (p *exprParser) term() (verdict, bool) {
	if p.accept("(") {
		v, ok := p.or()
		return v, ok && p.accept(")")
	}
	id, ok := p.id()
	if !ok {
		return 0, false
	}
	if p.accept("WITH") {
		exception, ok := p.id()
		if !ok {
			return 0, false
		}
		full := id + " WITH " + exception
		switch {
		case listed(p.licenses.Deny, full):
			return licenseBad, true
		case listed(p.licenses.Allow, full):
			return licenseOK, true
		}
	}
	// Old Cargo manifests write "MIT/Apache-2.0" for OR.
	best := licenseBad
	for alt := range strings.SplitSeq(id, "/") {
		best = min(best, p.licenses.one(alt))
	}
	return best, true
}

func (p *exprParser) id() (string, bool) {
	if len(p.tokens) == 0 {
		return "", false
	}
	t := p.tokens[0]
	switch strings.ToUpper(t) {
	case "(", ")", "AND", "OR", "WITH":
		return "", false
	}
	p.tokens = p.tokens[1:]
	return t, true
}

func (l Licenses) one(id string) verdict {
	switch {
	case listed(l.Deny, id):
		return licenseBad
	case listed(l.Allow, id):
		return licenseOK
	}
	switch strings.ToUpper(id) {
	case "", "NOASSERTION", "NONE", "UNKNOWN", "NON-STANDARD":
		return licenseUnknown
	}
	if len(l.Allow) > 0 {
		return licenseBad
	}
	return licenseOK
}

// listed matches case-insensitively. "GPL-3.0" in a list also covers the
// "-only", "-or-later" and "+" forms; a list entry with a suffix is exact.
func listed(list []string, id string) bool {
	id = strings.ToLower(id)
	if base, ok := strings.CutSuffix(id, "+"); ok {
		id = base + "-or-later"
	}
	base := strings.TrimSuffix(strings.TrimSuffix(id, "-only"), "-or-later")
	for _, entry := range list {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if b, ok := strings.CutSuffix(entry, "+"); ok {
			entry = b + "-or-later"
		}
		// The bare id is the deprecated spelling of "-only".
		if wildcard(entry, id) || wildcard(entry, base) || entry == id+"-only" {
			return true
		}
	}
	return false
}

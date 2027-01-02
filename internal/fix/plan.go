// Package fix turns vulnerable dependency findings into an upgrade plan and
// applies it to the manifests and lockfiles of a repository.
package fix

import (
	"cmp"
	"context"
	"fmt"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/module"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

var lookPath = exec.LookPath

type Upgrade struct {
	Ecosystem, Name, From, To, File string
	Direct, Major                   bool
	Fixes                           []string // rule ids, sorted
	Reason                          string   `json:"reason,omitempty"`
}

// Plan lists upgrades in a stable order. Manual holds those for which no
// automatic edit is available; their To may be empty or a raw scanner value.
type Plan struct {
	Upgrades []Upgrade
	Manual   []Upgrade
}

type group struct {
	Upgrade
	findings []fixable
}

type fixable struct {
	id    string
	fixed string // FixedVersion of the finding
}

// BuildPlan picks, for every installed package version, the lowest version
// that fixes all of its findings. When that needs a new major version and
// allowMajor is not set, the plan upgrades within the current major as far as
// that helps and lists the remaining findings as Manual.
func BuildPlan(r *model.Report, allowMajor bool) Plan {
	groups := map[[4]string]*group{}
	jsLocksByDir := map[string]map[string]bool{}
	unsupportedJSDir := map[string]bool{}
	note := func(p *model.Package) {
		if p == nil || p.File == "" {
			return
		}
		base := path.Base(p.File)
		dir := path.Dir(p.File)
		if unsupportedJSLocks[base] {
			unsupportedJSDir[dir] = true
		}
		if jsLockfiles[base] {
			if jsLocksByDir[dir] == nil {
				jsLocksByDir[dir] = map[string]bool{}
			}
			jsLocksByDir[dir][base] = true
		}
	}
	for i := range r.Packages {
		note(&r.Packages[i])
	}
	for _, f := range r.Findings {
		note(f.Package)
		if f.Kind != model.KindSCA || f.Ignored || f.Package == nil || strings.TrimSpace(f.Package.FixedVersion) == "" {
			continue
		}
		p := f.Package
		file := cmp.Or(p.File, f.Location.File)
		name := p.Name
		if p.Ecosystem == "pypi" {
			name = normalizePyPI(name)
		}
		key := [4]string{p.Ecosystem, name, file, p.Version}
		g := groups[key]
		if g == nil {
			g = &group{Upgrade: Upgrade{Ecosystem: p.Ecosystem, Name: p.Name, From: p.Version, File: file}}
			groups[key] = g
		}
		g.Name = min(g.Name, p.Name)
		g.Direct = g.Direct || p.Direct
		g.findings = append(g.findings, fixable{f.RuleID, p.FixedVersion})
	}

	var plan Plan
	for _, g := range groups {
		slices.SortFunc(g.findings, func(a, b fixable) int {
			return cmp.Or(strings.Compare(a.fixed, b.fixed), strings.Compare(a.id, b.id))
		})
		editable := func(u Upgrade) bool {
			if r.TargetType == "image" || !automatic(u) {
				return false
			}
			if u.Ecosystem == "npm" {
				dir := path.Dir(u.File)
				if unsupportedJSDir[dir] || len(jsLocksByDir[dir]) > 1 {
					return false
				}
			}
			return true
		}
		u, ok := g.resolve()
		if ok && (allowMajor || !u.Major) && editable(u) {
			plan.Upgrades = append(plan.Upgrades, u)
			continue
		}
		if ok && u.Major {
			// Take what the current major offers; only the rest needs a person.
			if safe, rest, found := g.withinMajor(); found && editable(safe) {
				plan.Upgrades = append(plan.Upgrades, safe)
				u.From, u.Fixes = safe.To, rest
			}
		}
		plan.Manual = append(plan.Manual, u)
	}
	slices.SortFunc(plan.Upgrades, compareUpgrades)
	slices.SortFunc(plan.Manual, compareUpgrades)
	return plan
}

func compareUpgrades(a, b Upgrade) int {
	return cmp.Or(
		strings.Compare(a.Ecosystem, b.Ecosystem),
		strings.Compare(a.File, b.File),
		strings.Compare(a.Name, b.Name),
		strings.Compare(a.From, b.From),
	)
}

// resolve fills To and Major. It returns false when no trustworthy target
// version could be determined.
func (g *group) resolve() (Upgrade, bool) {
	u := g.Upgrade
	u.Fixes = ids(g.findings)
	from, ok := parseVersion(u.Ecosystem, u.From)
	if !ok {
		u.To = g.findings[len(g.findings)-1].fixed
		return u, false
	}
	var perFinding [][]version
	var candidates []version
	for _, f := range g.findings {
		fixes := parseFixes(u.Ecosystem, f.fixed)
		if len(fixes) == 0 {
			u.To = f.fixed
			return u, false
		}
		perFinding = append(perFinding, fixes)
		candidates = append(candidates, fixes...)
	}
	slices.SortStableFunc(candidates, version.compare)

	var best *version
	for i, c := range candidates {
		if c.compare(from) <= 0 || (c.pre && !from.pre) ||
			slices.ContainsFunc(perFinding, func(fixes []version) bool { return !fixedBy(c, fixes) }) {
			continue
		}
		if !from.breaking(u.Ecosystem, c) {
			best = &candidates[i]
			break
		}
		if best == nil {
			best = &candidates[i]
		}
	}
	if best == nil {
		return u, false
	}
	u.To = best.raw
	if u.Ecosystem == "go" && strings.HasPrefix(u.From, "v") {
		u.To = "v" + u.To
	}
	u.Major = from.breaking(u.Ecosystem, *best)
	return u, true
}

// Target picks the version that a plan would upgrade a package to, given the
// FixedVersion of each of its findings. ok is false when none can be trusted.
func Target(ecosystem, name, from string, fixes []string) (to string, major, ok bool) {
	g := group{Upgrade: Upgrade{Ecosystem: ecosystem, Name: name, From: from}}
	for _, f := range fixes {
		g.findings = append(g.findings, fixable{fixed: f})
	}
	u, ok := g.resolve()
	return u.To, u.Major, ok
}

// parseFixes returns the sorted versions in a comma-separated list.
func parseFixes(ecosystem, list string) []version {
	var fixes []version
	for part := range strings.SplitSeq(list, ",") {
		part = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), ">="))
		if v, ok := parseVersion(ecosystem, part); ok {
			fixes = append(fixes, v)
		}
	}
	slices.SortFunc(fixes, version.compare)
	return fixes
}

func ids(fs []fixable) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.id
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// withinMajor picks the lowest version without breaking changes that fixes the
// most findings, and returns the ids it leaves open.
func (g *group) withinMajor() (u Upgrade, rest []string, ok bool) {
	from, ok := parseVersion(g.Ecosystem, g.From)
	if !ok {
		return u, nil, false
	}
	fixes := make([][]version, len(g.findings))
	var candidates []version
	for i, f := range g.findings {
		fixes[i] = parseFixes(g.Ecosystem, f.fixed)
		candidates = append(candidates, fixes[i]...)
	}
	slices.SortStableFunc(candidates, version.compare)
	var best version
	var done, open []fixable
	for _, c := range candidates {
		if c.compare(from) <= 0 || (c.pre && !from.pre) || from.breaking(g.Ecosystem, c) {
			continue
		}
		var yes, no []fixable
		for i, f := range g.findings {
			if fixedBy(c, fixes[i]) {
				yes = append(yes, f)
			} else {
				no = append(no, f)
			}
		}
		if len(yes) > len(done) {
			best, done, open = c, yes, no
		}
	}
	if len(done) == 0 {
		return u, nil, false
	}
	u = g.Upgrade
	u.To, u.Fixes = best.raw, ids(done)
	if u.Ecosystem == "go" && strings.HasPrefix(u.From, "v") {
		u.To = "v" + u.To
	}
	return u, ids(open), true
}

// fixedBy reports whether v contains the fix, given the (sorted) first fixed
// version of every release line. With fixes 1.2.5 and 1.3.3, version 1.3.0 is
// newer than 1.2.5 but still vulnerable.
func fixedBy(v version, fixes []version) bool {
	next, _ := slices.BinarySearchFunc(fixes, v, version.compare)
	if next < len(fixes) && fixes[next].compare(v) == 0 {
		return true
	}
	if next == 0 {
		return false
	}
	prev := fixes[next-1]
	return next == len(fixes) || v.sameMinor(prev) || (v.sameMajor(prev) && !v.sameMajor(fixes[next]))
}

var (
	jsLockfiles        = map[string]bool{"package-lock.json": true, "npm-shrinkwrap.json": true, "pnpm-lock.yaml": true, "yarn.lock": true, "bun.lock": true}
	unsupportedJSLocks = map[string]bool{"bun.lockb": true}
	npmNameRE          = regexp.MustCompile(`^(@[A-Za-z0-9~_][A-Za-z0-9._~-]*/)?[A-Za-z0-9~_][A-Za-z0-9._~-]*$`)
	pypiNameRE         = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	pypiSepRE          = regexp.MustCompile(`[-_.]+`)
	requirementsRE     = regexp.MustCompile(`^requirements[A-Za-z0-9._-]*\.txt$`)
)

func normalizePyPI(name string) string {
	return strings.ToLower(pypiSepRE.ReplaceAllString(name, "-"))
}

// RequiredTool returns the ecosystem CLI binary needed to apply u, or empty
// if u is applied purely in-process without spawning an external tool.
func RequiredTool(u Upgrade) string {
	base := path.Base(u.File)
	switch u.Ecosystem {
	case "npm":
		switch base {
		case "package-lock.json", "npm-shrinkwrap.json":
			return "npm"
		case "pnpm-lock.yaml":
			return "pnpm"
		case "yarn.lock":
			return "yarn"
		case "bun.lock":
			return "bun"
		}
	case "go":
		if base == "go.mod" {
			return "go"
		}
	case "pypi":
		switch base {
		case "poetry.lock":
			return "poetry"
		case "uv.lock":
			return "uv"
		}
	}
	return ""
}

// FilterAvailableTools fails closed for automatic upgrades whose ecosystem CLI
// is not available on PATH (or lacks safe lockfile-only --ignore-scripts
// support for Bun), moving them to Manual with an explicit Reason.
func FilterAvailableTools(p Plan) Plan {
	var kept []Upgrade
	manual := slices.Clone(p.Manual)
	for _, u := range p.Upgrades {
		if tool := RequiredTool(u); tool != "" {
			if _, err := resolveTool(tool); err != nil {
				u.Reason = fmt.Sprintf("%s is not installed on PATH", tool)
				manual = append(manual, u)
				continue
			}
			if tool == "bun" {
				if reason := checkBunCapability(); reason != "" {
					u.Reason = reason
					manual = append(manual, u)
					continue
				}
			}
		}
		kept = append(kept, u)
	}
	slices.SortFunc(kept, compareUpgrades)
	slices.SortFunc(manual, compareUpgrades)
	return Plan{Upgrades: kept, Manual: manual}
}

func checkBunCapability() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := run(ctx, "", nil, "bun", "--version")
	if err != nil {
		return "bun version check failed; upgrade manually"
	}
	ver := strings.TrimSpace(string(out))
	if !bunSupportsSafeRelockVersion(ver) {
		return fmt.Sprintf("bun %s does not support lockfile-only --ignore-scripts", ver)
	}
	return ""
}

// automatic reports whether Apply supports u, and that every field of it,
// which may come from an untrusted repository, is well formed.
func automatic(u Upgrade) bool {
	from, okFrom := parseVersion(u.Ecosystem, u.From)
	to, okTo := parseVersion(u.Ecosystem, u.To)
	if !okFrom || !okTo || to.compare(from) <= 0 || !cleanPath(u.File) {
		return false
	}
	base := path.Base(u.File)
	switch u.Ecosystem {
	case "npm":
		return jsLockfiles[base] && npmNameRE.MatchString(u.Name)
	case "go":
		_, ok := goQuery(u)
		return base == "go.mod" && ok
	case "pypi":
		// A local version such as 1.10.0+cu111 names a special build.
		return (requirementsRE.MatchString(base) || base == "pyproject.toml" || base == "poetry.lock" || base == "uv.lock") &&
			pypiNameRE.MatchString(u.Name) && !strings.Contains(u.From+u.To, "+")
	}
	return false
}

func cleanPath(file string) bool {
	if file == "" || strings.ContainsAny(file, "\\\x00\r\n") || path.Clean(file) != file || !filepath.IsLocal(file) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(file, "/"), func(part string) bool {
		return part == ".git" || part == "node_modules" || part == "vendor"
	})
}

// goQuery returns the module@version argument for go get.
func goQuery(u Upgrade) (string, bool) {
	to, ok := parseVersion("go", u.To)
	if !ok {
		return "", false
	}
	v := to.sem
	if _, major, ok := module.SplitPathVersion(u.Name); ok && major == "" && to.major >= 2 &&
		strings.HasSuffix(u.From, "+incompatible") && !strings.HasSuffix(v, "+incompatible") {
		v += "+incompatible"
	}
	// Also rejects the pseudo packages "stdlib" and "toolchain", whose paths
	// have no dot in the first element.
	if module.Check(u.Name, v) != nil {
		return "", false
	}
	return u.Name + "@" + v, true
}

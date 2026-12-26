package engine

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

// Merge joins reports of the same flaw by different scanners and gives every
// finding a stable, unique fingerprint.
func Merge(in []model.Finding) []model.Finding {
	out := make([]model.Finding, 0, len(in))
	groups := map[packageKey][]model.Finding{}
	var order []packageKey
	for _, f := range in {
		if f.Package == nil || f.Kind != model.KindSCA && f.Kind != model.KindContainer {
			out = append(out, f)
			continue
		}
		k := keyOf(f.Package)
		k.kind = f.Kind
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], f)
	}
	for _, k := range order {
		for _, same := range byAlias(groups[k]) {
			out = append(out, join(same))
		}
	}
	for i := range out {
		f := &out[i]
		if f.Title == "" {
			f.Title = f.RuleID
			if f.Package != nil {
				f.Title += " in " + f.Package.Name
			}
		}
		if f.Sources == nil {
			f.Sources = []string{}
		}
	}
	hideSecretLines(out)
	setFingerprints(out)
	return out
}

type packageKey struct {
	kind                           model.Kind
	ecosystem, name, version, file string
}

func keyOf(p *model.Package) packageKey {
	return packageKey{
		ecosystem: p.Ecosystem, name: scanner.NormalizeName(p.Ecosystem, p.Name),
		version: strings.TrimPrefix(p.Version, "v"), file: p.File,
	}
}

func ids(f *model.Finding) []string { return append([]string{f.RuleID}, f.Aliases...) }

// byAlias groups findings that share an id, directly or through others. An
// advisory may cover several CVEs that another scanner reports one by one.
// Those stay apart: each has its own fix, and ignoring one must not hide the
// others.
func byAlias(fs []model.Finding) [][]model.Finding {
	parent := make([]int, len(fs))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	// Primary rule ids that each scanner reported as separate findings, by group.
	primary := make([]map[string]string, len(fs)) // source -> rule id
	for i := range fs {
		primary[i] = map[string]string{}
		if len(fs[i].Sources) > 0 && fs[i].RuleID != "" {
			primary[i][fs[i].Sources[0]] = fs[i].RuleID
		}
	}
	unite := func(a, b int) {
		if a, b = min(a, b), max(a, b); a == b {
			return
		}
		for source, cve := range primary[b] {
			if other, ok := primary[a][source]; ok && other != cve {
				return
			}
		}
		maps.Copy(primary[a], primary[b])
		parent[b] = a
	}
	// Pass 1: unite findings sharing a primary RuleID first, so a secondary
	// alias on a combined advisory cannot preempt the standalone match.
	primaryOwner := map[string]int{}
	for i := range fs {
		if id := fs[i].RuleID; id != "" {
			if o, ok := primaryOwner[id]; ok {
				unite(find(o), find(i))
			} else {
				primaryOwner[id] = i
			}
		}
	}
	// Pass 2: unite remaining findings that share any id (RuleID or alias).
	owner := map[string]int{}
	for i := range fs {
		for _, id := range ids(&fs[i]) {
			if id == "" {
				continue
			}
			if o, ok := owner[id]; ok {
				unite(find(o), find(i))
			} else {
				owner[id] = i
			}
		}
	}
	members := map[int][]model.Finding{}
	for i := range fs {
		r := find(i)
		members[r] = append(members[r], fs[i])
	}
	// An id that names one group must not remain as an alias or RuleID of another.
	// Groups owning a single primary id claim it first so combined advisories
	// cannot shadow the standalone finding for that id.
	named := map[string]int{}
	groupIDs := make([][]string, len(fs))
	for i := range fs {
		if members[i] == nil {
			continue
		}
		for _, id := range primary[i] {
			if id != "" && !slices.Contains(groupIDs[i], id) {
				groupIDs[i] = append(groupIDs[i], id)
			}
		}
		slices.Sort(groupIDs[i])
		if len(groupIDs[i]) == 1 {
			if _, exists := named[groupIDs[i][0]]; !exists {
				named[groupIDs[i][0]] = i
			}
		}
	}
	for i := range fs {
		if members[i] == nil {
			continue
		}
		for _, id := range groupIDs[i] {
			if _, exists := named[id]; !exists {
				named[id] = i
			}
		}
	}
	var out [][]model.Finding
	for i := range fs {
		m := members[i]
		if m == nil {
			continue
		}
		foreign := func(id string) bool { at, ok := named[id]; return ok && at != i }
		hasLocal := false
		for n := range m {
			m[n].Aliases = slices.DeleteFunc(slices.Clone(m[n].Aliases), foreign)
			if (m[n].RuleID != "" && !foreign(m[n].RuleID)) || len(m[n].Aliases) > 0 {
				hasLocal = true
			}
		}
		if hasLocal {
			for n := range m {
				if foreign(m[n].RuleID) {
					m[n].RuleID = ""
				}
			}
		}
		out = append(out, m)
	}
	return out
}

// textRank orders scanners by the quality of their titles and descriptions.
var textRank = map[string]int{"trivy": 0, "osv-scanner": 1, "grype": 2}

func join(fs []model.Finding) model.Finding {
	slices.SortStableFunc(fs, func(a, b model.Finding) int { return cmp.Compare(sourceRank(a), sourceRank(b)) })
	out := fs[0]
	pkg := *fs[0].Package
	out.Package = &pkg
	var all []string
	out.Aliases, out.Sources, out.References, out.CWE, out.Related = nil, nil, nil, nil, nil
	for i := range fs {
		f := &fs[i]
		all = union(all, ids(f))
		out.Sources = union(out.Sources, f.Sources)
		out.References = union(out.References, f.References)
		out.CWE = union(out.CWE, f.CWE)
		out.Related = union(out.Related, f.Related)
		out.Title = cmp.Or(out.Title, f.Title)
		out.Description = cmp.Or(out.Description, f.Description)
		out.Remediation = cmp.Or(out.Remediation, f.Remediation)
		out.CVSS = max(out.CVSS, f.CVSS)
		if f.Severity.Rank() > out.Severity.Rank() {
			out.Severity = f.Severity
		}
		if out.Location.StartLine == 0 {
			out.Location.StartLine, out.Location.EndLine = f.Location.StartLine, f.Location.EndLine
		}
		out.Location.Resource = cmp.Or(out.Location.Resource, f.Location.Resource)
		complete(&pkg, f.Package)
		// When advisories disagree the higher version fixes the flaw by all accounts.
		if f.Package.FixedVersion != "" && (pkg.FixedVersion == "" || scanner.CompareVersions(f.Package.FixedVersion, pkg.FixedVersion) > 0) {
			pkg.FixedVersion = f.Package.FixedVersion
		}
	}
	out.RuleID = scanner.CanonicalID(all)
	out.Aliases = slices.DeleteFunc(all, func(id string) bool { return id == out.RuleID })
	return out
}

func sourceRank(f model.Finding) int {
	if len(f.Sources) == 0 {
		return len(textRank)
	}
	if r, ok := textRank[f.Sources[0]]; ok {
		return r
	}
	return len(textRank)
}

// complete adds what other knows about the same package.
func complete(p, other *model.Package) {
	p.Direct = p.Direct || other.Direct
	p.Dev = p.Dev || other.Dev
	p.Licenses = union(p.Licenses, other.Licenses)
	if len(p.Path) == 0 {
		p.Path = other.Path
	}
}

func union(a, b []string) []string {
	out := slices.Clip(a)
	for _, s := range b {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func mergePackages(in []model.Package) []model.Package {
	out := []model.Package{}
	index := map[packageKey]int{}
	for i := range in {
		k := keyOf(&in[i])
		if at, ok := index[k]; ok {
			complete(&out[at], &in[i])
			continue
		}
		index[k] = len(out)
		out = append(out, in[i])
	}
	slices.SortStableFunc(out, func(a, b model.Package) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name),
			scanner.CompareVersions(a.Version, b.Version), cmp.Compare(a.File, b.File))
	})
	return out
}

// setFingerprints hashes what identifies a finding across scans: not the
// version of a package, nor a line number. Findings that agree on all of it are
// told apart by their position among each other.
func setFingerprints(fs []model.Finding) {
	groups := map[string][]*model.Finding{}
	for i := range fs {
		k := identity(&fs[i])
		groups[k] = append(groups[k], &fs[i])
	}
	for k, g := range groups {
		slices.SortStableFunc(g, func(a, b *model.Finding) int {
			var c int
			if a.Package != nil && b.Package != nil {
				c = cmp.Or(scanner.CompareVersions(a.Package.Version, b.Package.Version), cmp.Compare(a.Package.Version, b.Package.Version))
			}
			return cmp.Or(c, cmp.Compare(a.Location.StartLine, b.Location.StartLine), cmp.Compare(a.Location.EndLine, b.Location.EndLine))
		})
		for i, f := range g {
			sum := sha256.Sum256([]byte(k + strconv.Itoa(i)))
			f.Fingerprint = hex.EncodeToString(sum[:16])
		}
	}
}

func identity(f *model.Finding) string {
	parts := []string{string(f.Kind), f.RuleID}
	switch {
	case f.Package != nil:
		k := keyOf(f.Package)
		parts = append(parts, k.ecosystem, k.name, k.file)
	case f.Kind == model.KindIaC:
		parts = append(parts, f.Location.File, f.Location.Resource)
	default:
		parts = append(parts, f.Location.File, strings.Join(strings.Fields(f.Location.Snippet), " "))
		if f.SecretTag != "" {
			parts = append(parts, f.SecretTag)
		}
	}
	b, _ := json.Marshal(parts) // unambiguous, unlike joining with a separator
	return string(b)
}

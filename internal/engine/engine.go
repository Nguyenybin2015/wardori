// Package engine runs a scan: it calls the scanners, merges their findings,
// adds context, applies the policy and ranks the result.
package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/intel"
	"github.com/Nguyenybin2015/wardori/internal/keycheck"
	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
	"github.com/Nguyenybin2015/wardori/internal/reach"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

type Config struct {
	scanner.Options
	Project, Environment, Branch, Commit, SourceRepo, ToolVersion string
	// Policy decides about ignores and licences; nil = defaults. Its Exclude and
	// Scanners must already be part of Options.
	Policy    *policy.Policy
	DeepReach bool
	// Skip leaves kinds out of the report of a directory. Unlike with
	// Options.Kinds, secrets are still searched for, to hide them in excerpts.
	Skip []model.Kind
	// CheckKeys sends leaked keys to who issued them, to learn whether they
	// still work. Only the person who starts the scan may turn it on.
	CheckKeys bool
	KeyClient *http.Client // nil = default
}

// Scan returns an error only when no report could be made. A scanner that
// failed is recorded in the report.
func Scan(ctx context.Context, cfg Config) (*model.Report, error) {
	started := time.Now().UTC()
	pol := cfg.Policy
	if pol == nil {
		pol = policy.Default()
	}
	opts := cfg.Options

	if len(cfg.Skip) > 0 {
		opts.Kinds = map[model.Kind]bool{}
		for _, k := range []model.Kind{model.KindSCA, model.KindCode, model.KindIaC, model.KindSecret, model.KindLicense} {
			opts.Kinds[k] = k == model.KindSecret || !slices.Contains(cfg.Skip, k)
		}
	}
	opts.KeepSecrets = cfg.CheckKeys && !opts.Offline
	results := scanner.Run(ctx, opts)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return nil, errors.New("no scanner covers the requested kinds for this target")
	}

	display := opts.Target
	if opts.TargetType == scanner.TargetDirectory {
		display = filepath.Base(opts.Target)
	}
	r := &model.Report{
		SchemaVersion: 1, ToolVersion: cfg.ToolVersion, Project: cmp.Or(cfg.Project, display), Target: display, TargetType: opts.TargetType,
		Environment: cfg.Environment, Branch: cfg.Branch, Commit: cfg.Commit, SourceRepo: cfg.SourceRepo, StartedAt: started, Scanners: []model.ScannerRun{},
	}
	var found []model.Finding
	var pkgs []model.Package
	secrets := map[[32]byte]string{}
	for _, res := range results {
		r.Scanners = append(r.Scanners, res.Run)
		found = append(found, res.Findings...)
		pkgs = append(pkgs, res.Packages...)
		maps.Copy(secrets, res.Secrets)
	}
	found = pastSecrets(found, r.Scanners)
	r.Packages = mergePackages(pkgs)
	skipped := func(f model.Finding) bool { return slices.Contains(cfg.Skip, f.Kind) }
	rawCount := 0
	for _, f := range found {
		if !skipped(f) {
			rawCount++
		}
	}
	fs := slices.DeleteFunc(Merge(found), skipped) // merging hides the secrets first
	r.Scanners = skipRuns(r.Scanners, cfg.Skip)
	deduplicated := max(0, rawCount-len(fs))
	fillPackages(fs, r.Packages)

	wanted := opts.Kinds == nil || opts.Kinds[model.KindSecret]
	if cfg.CheckKeys && wanted && !slices.Contains(cfg.Skip, model.KindSecret) {
		r.Scanners = append(r.Scanners, step("key-check", opts.Offline, func() error { return checkKeys(ctx, cfg.KeyClient, fs, secrets) }))
	}
	if opts.TargetType == scanner.TargetDirectory {
		r.Scanners = append(r.Scanners, coverage(ctx, opts, r))
	}
	r.Scanners = append(r.Scanners, step("intel", opts.Offline, func() error { return intel.Enrich(ctx, fs) }))
	if opts.TargetType == scanner.TargetDirectory {
		deep := cfg.DeepReach && !opts.Offline && !opts.Untrusted
		r.Scanners = append(r.Scanners, step("reach", false, func() error {
			return reach.Analyze(ctx, opts.Target, r.Packages, fs, deep)
		}))
		if cfg.DeepReach && (opts.Offline || opts.Untrusted) { // govulncheck may download modules or invoke cgo
			reason := "offline"
			if opts.Untrusted {
				reason = "untrusted"
			}
			r.Scanners = append(r.Scanners, model.ScannerRun{Name: "reach-deep", Kinds: []model.Kind{}, Status: "skipped", Error: reason})
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	for i := range fs {
		if k := fs[i].Kind; opts.TargetType == scanner.TargetDirectory && (k == model.KindCode || k == model.KindIaC) {
			fs[i].Test = fs[i].Test || scanner.IsTestPath(fs[i].Location.File)
		}
		fs[i].Score = score(&fs[i])
	}
	pkgsForPolicy := r.Packages
	if opts.Kinds != nil && !opts.Kinds[model.KindLicense] {
		pkgsForPolicy = nil
	}
	mergedCount := len(fs)
	fs = pol.Apply(fs, pkgsForPolicy, time.Now()) // licence findings come with a score
	if added := len(fs) - mergedCount; added > 0 {
		rawCount += added
	}
	if names := pol.UnknownLicenses(r.Packages); len(names) > 0 && r.Complete(model.KindLicense) {
		r.Scanners = append(r.Scanners, model.ScannerRun{Name: "licences", Kinds: []model.Kind{}, Status: "ok",
			Error: fmt.Sprintf("licence unknown for %d of %d packages, not checked against the policy, for example %s", len(names), len(r.Packages), names[0])})
	}
	slices.SortStableFunc(fs, func(a, b model.Finding) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(b.Severity.Rank(), a.Severity.Rank()),
			cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Location.File, b.Location.File),
			cmp.Compare(a.Location.StartLine, b.Location.StartLine), cmp.Compare(a.Fingerprint, b.Fingerprint))
	})
	if fs == nil {
		fs = []model.Finding{}
	}
	r.Findings = fs
	r.NoiseSummary = computeNoiseSummary(rawCount, deduplicated, fs, pol)
	r.FinishedAt = time.Now().UTC()
	return r, nil
}

// skipRuns takes the skipped kinds out of the runs and says that they were
// skipped. A run that failed stays: its secrets may not be hidden.
func skipRuns(runs []model.ScannerRun, skip []model.Kind) []model.ScannerRun {
	if len(skip) == 0 {
		return runs
	}
	out := []model.ScannerRun{}
	for _, run := range runs {
		if run.Status == "ok" && len(run.Kinds) > 0 {
			run.Kinds = slices.DeleteFunc(slices.Clone(run.Kinds), func(k model.Kind) bool { return slices.Contains(skip, k) })
			if len(run.Kinds) == 0 {
				continue
			}
		}
		out = append(out, run)
	}
	for _, k := range skip {
		out = append(out, model.ScannerRun{Name: string(k), Kinds: []model.Kind{}, Status: "skipped", Error: "turned off by a feature flag"})
	}
	return out
}

// computeNoiseSummary partitions all raw scanner findings into actionable vs.
// reduced buckets (deduplicated, unreachable, unverified, low-risk/no-fix,
// test code, ignored) so that the buckets sum to Raw.
func computeNoiseSummary(raw, deduplicated int, fs []model.Finding, pol *policy.Policy) *model.NoiseSummary {
	ns := &model.NoiseSummary{
		Raw:          raw,
		Deduplicated: deduplicated,
	}
	threshold := model.High
	if pol != nil && pol.FailOn != "" {
		threshold = pol.FailOn
	}
	for _, f := range fs {
		switch {
		case f.Ignored:
			ns.Ignored++
		case f.Kind == model.KindSCA && (f.Reachability == model.ReachNotImported || f.Reachability == model.ReachNotCalled):
			ns.Unreachable++
		case !f.KEV && threshold != policy.FailNever && f.Severity.Rank() < threshold.Rank():
			ns.LowRiskNoFix++
		case (f.Kind == model.KindSCA || f.Kind == model.KindContainer) && (f.Package == nil || f.Package.FixedVersion == ""):
			ns.LowRiskNoFix++
		case f.Test && (pol == nil || !pol.FailOnTests):
			ns.Test++
		default:
			ns.Actionable++
		}
	}
	return ns
}

// coverage records what the scanners could not see, and what they were told to skip.
func coverage(ctx context.Context, opts scanner.Options, r *model.Report) model.ScannerRun {
	c, err := scanner.Cover(ctx, opts)
	var kinds []model.Kind
	for _, run := range r.Scanners {
		for _, k := range run.Kinds {
			if !slices.Contains(kinds, k) {
				kinds = append(kinds, k)
			}
		}
	}
	if err != nil {
		return model.ScannerRun{Name: "coverage", Kinds: kinds, Status: "error", Error: "cannot walk the target: " + err.Error()}
	}
	if c.Excluded > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d file(s) excluded by: %s", c.Excluded, strings.Join(opts.Exclude, ", ")))
	}
	return c.Run(kinds)
}

// step runs an enrichment. It covers no Kind, so its failure is a warning that
// does not make the scan incomplete.
func step(name string, skip bool, run func() error) model.ScannerRun {
	res := model.ScannerRun{Name: name, Kinds: []model.Kind{}, Status: "ok"}
	if skip {
		res.Status, res.Error = "skipped", "offline"
		return res
	}
	start := time.Now()
	if err := run(); err != nil {
		res.Status, res.Error = "error", err.Error()
	}
	res.Duration = time.Since(start).Milliseconds()
	return res
}

// fillPackages copies what the inventory knows into findings, whose own
// scanner may not have seen the dependency graph.
func fillPackages(fs []model.Finding, pkgs []model.Package) {
	index := make(map[packageKey]*model.Package, len(pkgs))
	for i := range pkgs {
		index[keyOf(&pkgs[i])] = &pkgs[i]
	}
	for i := range fs {
		if p := fs[i].Package; p != nil {
			if known := index[keyOf(p)]; known != nil {
				complete(p, known)
			}
		}
	}
}

// pastSecrets keeps a secret of an earlier commit only when the code no longer
// has it. When the code was not fully checked, nobody can tell.
func pastSecrets(fs []model.Finding, runs []model.ScannerRun) []model.Finding {
	i := slices.IndexFunc(runs, func(r model.ScannerRun) bool { return r.Name == model.HistoryScanner })
	if i < 0 {
		return fs
	}
	known := (&model.Report{Scanners: runs}).Complete(model.KindSecret)
	if !known && runs[i].Status == "ok" {
		runs[i].Status, runs[i].Error = "error", "the secrets of the current code are not known, so the ones that are gone from it are not either"
	}
	current := map[[32]byte]bool{}
	for _, f := range fs {
		if f.Kind == model.KindSecret && f.Location.Commit == "" {
			current[f.SecretSum] = true
		}
	}
	return slices.DeleteFunc(fs, func(f model.Finding) bool {
		return f.Location.Commit != "" && (!known || current[f.SecretSum])
	})
}

// hideSecretLines drops code excerpts that overlap a detected secret. The
// per-snippet redaction works by pattern and could have missed it.
func hideSecretLines(fs []model.Finding) {
	secrets := map[string][]model.Location{}
	for _, f := range fs {
		if f.Kind == model.KindSecret && f.Location.Commit == "" {
			secrets[f.Location.File] = append(secrets[f.Location.File], f.Location)
		}
	}
	for i := range fs {
		l := &fs[i].Location
		if fs[i].Kind == model.KindSecret || l.Snippet == "" {
			continue
		}
		for _, s := range secrets[l.File] {
			if l.StartLine <= max(s.EndLine, s.StartLine) && s.StartLine <= max(l.EndLine, l.StartLine) {
				l.Snippet = ""
				break
			}
		}
	}
}

func score(f *model.Finding) int {
	s := f.CVSS * 70
	if f.CVSS <= 0 {
		s = map[model.Severity]float64{model.Critical: 680, model.High: 540, model.Medium: 350, model.Low: 150}[f.Severity]
		if s == 0 {
			s = 200
		}
	}
	if f.KEV {
		s += 150
	}
	s += 150 * f.EPSS
	if f.Package != nil && f.Package.FixedVersion != "" {
		s += 50
	}
	switch f.Reachability {
	case model.ReachCalled:
		s += 100
	case model.ReachImported:
		s += 40
	case model.ReachNotCalled:
		s *= 0.5
	case model.ReachNotImported:
		s *= 0.7
	}
	if f.KeyCheck != nil && f.KeyCheck.Status == keycheck.Active {
		s += 300
	}
	if f.Package != nil && f.Package.Dev {
		s *= 0.6
	}
	if f.Test {
		s *= 0.5
	}
	return int(math.Round(min(max(s, 0), 1000)))
}

// Diff compares two reports of the same project. Ignored findings are never
// reported as added. A finding counts as fixed only if head really looked for it.
func Diff(base, head *model.Report) (added, fixed []model.Finding) {
	known := map[string]bool{}
	for _, f := range base.Findings {
		known[f.Fingerprint] = known[f.Fingerprint] || !f.Ignored
	}
	present := map[string]bool{}
	for _, f := range head.Findings {
		present[f.Fingerprint] = true
		if !f.Ignored && !known[f.Fingerprint] {
			added = append(added, f)
		}
	}
	for _, f := range base.Findings {
		if !f.Ignored && !present[f.Fingerprint] && head.CompleteSources(f.Sources, f.Kind) {
			fixed = append(fixed, f)
		}
	}
	return added, fixed
}

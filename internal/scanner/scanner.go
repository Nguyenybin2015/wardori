// Package scanner runs third-party scanners as separate processes and turns
// their output into the shared finding model.
package scanner

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

const (
	TargetDirectory = "directory"
	TargetImage     = "image"

	statusOK      = "ok"
	statusError   = "error"
	statusSkipped = "skipped"
)

type Options struct {
	Target      string              // absolute directory, or image reference
	TargetType  string              // directory | image
	Offline     bool                // no database updates and no network
	Untrusted   bool                // target may be hostile: never contact hosts it names
	Kinds       map[model.Kind]bool // nil = all
	Extra       map[string]bool     // opt-in scanners: checkov, grype, gitleaks-history
	Languages   []string            // only the code rules for these, see rules.Materialize; nil = all
	Rules       []string            // only the code rules with these ids; nil = all
	NoTestFlows bool                // leave Finding.Test unset for flows that start in tests, which takes a second scan
	Files       []string            // code rules look only at these, each by itself, relative to Target; nil = all, together
	Exclude     []string            // globs relative to target, see policy.MatchGlob
	Jobs        int                 // 0 = DefaultJobs()

	KeepSecrets bool // fill Result.Secrets

	updateDB bool // osv-scanner: download the databases of an offline scan
}

type Result struct {
	Run      model.ScannerRun
	Findings []model.Finding
	Packages []model.Package
	Secrets  map[[32]byte]string // the text of secrets by SecretSum; only in memory, never to be printed
}

type adapter struct {
	name       string // shown in reports
	tool       string // binary
	targetType string
	kinds      []model.Kind
	optIn      bool
	// run fills j.findings, j.packages and j.note. What it found is kept even
	// when it returns an error: partial results are still worth showing.
	run func(ctx context.Context, j *job) error
}

// Licence findings are derived by policy from the packages trivy reports, so
// trivy is the run that vouches for them.
var adapters = []adapter{
	{name: "trivy", tool: "trivy", targetType: TargetDirectory, kinds: []model.Kind{model.KindSCA, model.KindLicense}, run: runTrivyFS},
	{name: "trivy", tool: "trivy", targetType: TargetImage, kinds: []model.Kind{model.KindContainer, model.KindLicense}, run: runTrivyImage},
	{name: "osv-scanner", tool: "osv-scanner", targetType: TargetDirectory, kinds: []model.Kind{model.KindSCA}, run: runOSV},
	{name: "opengrep", tool: "opengrep", targetType: TargetDirectory, kinds: []model.Kind{model.KindCode}, run: runOpengrep},
	{name: "gitleaks", tool: "gitleaks", targetType: TargetDirectory, kinds: []model.Kind{model.KindSecret}, run: runGitleaks},
	{name: model.HistoryScanner, tool: "gitleaks", targetType: TargetDirectory, kinds: []model.Kind{model.KindSecret}, optIn: true, run: runGitleaksHistory},
	{name: "trivy-config", tool: "trivy", targetType: TargetDirectory, kinds: []model.Kind{model.KindIaC}, run: runTrivyConfig},
	{name: "checkov", tool: "checkov", targetType: TargetDirectory, kinds: []model.Kind{model.KindIaC}, optIn: true, run: runCheckov},
	{name: "grype", tool: "grype", targetType: TargetImage, kinds: []model.Kind{model.KindContainer}, optIn: true, run: runGrype},
}

// DefaultJobs is the number of CPUs this process may use, within limits: more
// than 8 make the code scanner no faster but need more memory, and fewer than 4
// would let scanners that mostly wait for the network queue up.
func DefaultJobs() int { return min(max(runtime.GOMAXPROCS(0), 4), 8) }

// Run executes all applicable scanners concurrently. Every scanner that was
// asked for has an entry in the result, also when it could not run.
func Run(ctx context.Context, opts Options) []Result {
	if opts.Jobs <= 0 {
		opts.Jobs = DefaultJobs()
	}
	target, targetErr := checkTarget(opts.Target, opts.TargetType)
	if targetErr == nil {
		opts.Target = target
	}

	var results []Result
	var selected []adapter
	for _, a := range adapters {
		if a.optIn && !opts.Extra[a.name] {
			continue
		}
		if a.targetType != opts.TargetType {
			if a.optIn {
				results = append(results, Result{Run: model.ScannerRun{Name: a.name, Kinds: []model.Kind{}, Status: statusSkipped,
					Error: "does not apply to target type " + opts.TargetType}})
			}
			continue
		}
		if a.kinds = wanted(a.kinds, opts.Kinds); len(a.kinds) > 0 {
			selected = append(selected, a)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(opts.Extra)) {
		if opts.Extra[name] && !slices.ContainsFunc(adapters, func(a adapter) bool { return a.name == name }) {
			results = append(results, Result{Run: model.ScannerRun{Name: name, Kinds: []model.Kind{}, Status: statusError, Error: "unknown scanner"}})
		}
	}
	if targetErr != nil && len(selected) == 0 && len(results) == 0 {
		results = append(results, Result{Run: model.ScannerRun{Name: "target", Kinds: []model.Kind{}, Status: statusError, Error: targetErr.Error()}})
	}

	runs := make([]Result, len(selected))
	sem := make(chan struct{}, opts.Jobs)
	var wg sync.WaitGroup
	for i, a := range selected {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			if targetErr != nil {
				runs[i] = Result{Run: model.ScannerRun{Name: a.name, Kinds: a.kinds, Status: statusError, Error: targetErr.Error()}}
				return
			}
			runs[i] = runOne(ctx, a, opts)
		})
	}
	wg.Wait()
	return append(runs, results...)
}

func wanted(kinds []model.Kind, filter map[model.Kind]bool) []model.Kind {
	var out []model.Kind
	for _, k := range kinds {
		if filter == nil || filter[k] {
			out = append(out, k)
		}
	}
	return out
}

func runOne(ctx context.Context, a adapter, opts Options) (res Result) {
	start := time.Now()
	res.Run = model.ScannerRun{Name: a.name, Kinds: a.kinds, Status: statusError}
	defer func() {
		// Scanner output derives from untrusted input; a parser bug must not
		// take the server down.
		if p := recover(); p != nil {
			res.Run.Status, res.Run.Error = statusError, fmt.Sprintf("internal error: %v", p)
		}
		res.Run.Duration = time.Since(start).Milliseconds()
	}()
	if err := ctx.Err(); err != nil {
		res.Run.Error = err.Error()
		return res
	}
	bin, pinned, err := tools.Find(a.tool)
	if err != nil {
		if a.tool == "checkov" {
			err = errors.New("checkov was requested but is not on PATH (pip install checkov)")
		}
		res.Run.Error = err.Error()
		return res
	}
	j, err := newJob(bin, opts)
	if err != nil {
		res.Run.Error = err.Error()
		return res
	}
	defer j.close()
	res.Run.Version = j.version(ctx, a.tool, pinned)

	err = a.run(ctx, j)
	res.Findings, res.Packages = j.results(a)
	res.Secrets = j.secrets
	switch {
	case ctx.Err() != nil:
		res.Run.Error = "cancelled: " + ctx.Err().Error()
	case err != nil:
		res.Run.Error = err.Error()
	default:
		res.Run.Status, res.Run.Error = statusOK, j.note
	}
	return res
}

// results drops excluded files and kinds that were not asked for.
func (j *job) results(a adapter) ([]model.Finding, []model.Package) {
	var fs []model.Finding
	for _, f := range j.findings {
		if !slices.Contains(a.kinds, f.Kind) || j.exclude.match(f.Location.File) {
			continue
		}
		f.Sources = []string{a.name}
		f.CWE = uniq(f.CWE)
		f.References = uniq(f.References)
		f.Aliases = uniq(f.Aliases)
		fs = append(fs, f)
	}
	var ps []model.Package
	for _, p := range j.packages {
		if !j.exclude.match(p.File) {
			ps = append(ps, p)
		}
	}
	return fs, ps
}

// imageRef accepts [host[:port]/]name[:tag][@digest] only. Grype and syft give
// meaning to prefixes such as "dir:" and "sbom:", which would read local files.
var imageRef = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?(?::[0-9]{1,5})?/)?` +
	`[a-z0-9]+(?:(?:[._]|__|-+|/)[a-z0-9]+)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$`)

var skippedByScanners = regexp.MustCompile(`/(node_modules|bower_components|site-packages|lib(64)?/python[0-9.]+)/`)

func checkTarget(target, targetType string) (string, error) {
	switch targetType {
	case TargetImage:
		if !imageRef.MatchString(target) {
			return "", fmt.Errorf("invalid image reference %q", target)
		}
		return target, nil
	case TargetDirectory:
		if !filepath.IsAbs(target) {
			return "", errors.New("target must be an absolute path")
		}
		// Scanners do not walk a root that is itself a symlink.
		dir, err := filepath.EvalSymlinks(target)
		if err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return "", fmt.Errorf("open target: %w", err)
		}
		// Their built-in rules match absolute paths, so they would report nothing.
		if skippedByScanners.MatchString("/" + strings.TrimPrefix(filepath.ToSlash(dir), "/") + "/") {
			return "", errors.New("scanners skip everything below node_modules and Python library directories; copy the target elsewhere to scan it")
		}
		if _, err := os.ReadDir(dir); err != nil {
			return "", fmt.Errorf("open target: %w", err)
		}
		return dir, nil
	}
	return "", fmt.Errorf("unknown target type %q", targetType)
}

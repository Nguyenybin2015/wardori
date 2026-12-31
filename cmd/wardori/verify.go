package main

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Nguyenybin2015/wardori/internal/engine"
	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
	"github.com/Nguyenybin2015/wardori/internal/report"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

type verifyFlags struct {
	base, baseline, format, failOn, config, policyRef string
	only, exclude                                     []string
	offline, untrusted, noFail, staged, fast          bool
	jobs, limit                                       int
}

func verifyCmd() *cobra.Command {
	var f verifyFlags
	c := &cobra.Command{
		Use:   "verify [directory]",
		Short: "Fast fail-closed security verification of git-changed files for AI coding agents",
		Long: "Scan only files changed since the branch left the default branch (or --base <ref>), committed " +
			"or not, and optionally compare against a baseline report so only newly introduced findings " +
			"are reported. .wardori.yml is read from that commit, so a change cannot relax its own check. " +
			"Always fails closed (exit code 2) if any scanner fails or dependencies cannot be fully checked.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			abs, err := resolveDir(dir)
			if err != nil {
				return err
			}
			return runVerify(c, f, abs)
		},
	}
	fl := c.Flags()
	fl.StringVar(&f.base, "base", "", "git ref to diff against (default: where HEAD left origin's default branch, or main)")
	fl.BoolVar(&f.staged, "staged", false, "check what is staged for commit instead of the working tree")
	fl.BoolVar(&f.fast, "fast", false, "check the code of each changed file by itself, without following data between files; the report says so")
	fl.StringVar(&f.baseline, "baseline", "", "optional Wardori JSON report to compare with; only new findings are reported")
	fl.StringVarP(&f.format, "format", "f", "agent", "stdout format: agent, table, json, sarif, html, markdown")
	fl.StringVar(&f.failOn, "fail-on", "", "lowest severity that fails verification (overrides policy)")
	fl.BoolVar(&f.noFail, "no-fail", false, "exit 0 on policy violations (still exits 2 on scanner or lockfile errors)")
	fl.StringSliceVar(&f.only, "only", nil, "limit to kinds: sca, code, iac, secret, license")
	fl.StringSliceVar(&f.exclude, "exclude", nil, "glob to skip, relative to the directory (repeatable)")
	fl.StringVar(&f.config, "policy-dir", "", "directory holding .wardori.yml (default: target directory)")
	fl.StringVar(&f.policyRef, "policy-ref", "", "read .wardori.yml from this git commit or branch (default: --base / HEAD)")
	fl.BoolVar(&f.offline, "offline", false, "no network access; uses cached databases")
	fl.BoolVar(&f.untrusted, "untrusted", false, "never contact hosts named by scanned code")
	fl.IntVar(&f.jobs, "jobs", scanner.DefaultJobs(), "parallel jobs per scanner")
	fl.IntVar(&f.limit, "limit", 0, "maximum findings in agent/table/markdown output (0: all)")
	c.MarkFlagsMutuallyExclusive("policy-dir", "policy-ref")
	return c
}

// maxFastFiles keeps the command line of the scanner within the limits of every system.
const maxFastFiles = 200

type verifyOutcome struct {
	Project        string
	BaseRef        string
	ChangedFiles   []string
	Report         *model.Report
	FilteredReport *model.Report
	Violations     []model.Finding
	FailedScanners []string
	CoverageGaps   []string
	Incomplete     bool
	Known          int
	Passes         func(model.Finding) string
}

func runVerify(c *cobra.Command, f verifyFlags, dir string) error {
	if !slices.Contains(formats, f.format) {
		return fmt.Errorf("unknown format %q (use %s)", f.format, strings.Join(formats, ", "))
	}
	res, err := executeVerify(c.Context(), dir, f)
	if err != nil {
		return err
	}
	opt := report.Options{Limit: f.limit, Known: res.Known, Passes: res.Passes}
	if err := report.Write(c.OutOrStdout(), f.format, res.FilteredReport, opt); err != nil {
		return err
	}
	if res.Incomplete {
		var reasons []string
		reasons = append(reasons, res.FailedScanners...)
		reasons = append(reasons, res.CoverageGaps...)
		return fmt.Errorf("verification incomplete (fail-closed): %s", strings.Join(reasons, "; "))
	}
	if line := report.PassingLine(res.FilteredReport.Findings, res.Passes); line != "" {
		fmt.Fprintln(c.ErrOrStderr(), line)
	}
	if len(res.Violations) > 0 {
		fmt.Fprintf(c.ErrOrStderr(), "%d new finding(s) violate the policy\n", len(res.Violations))
		if !f.noFail {
			return errViolations
		}
	}
	return nil
}

func executeVerify(ctx context.Context, dir string, f verifyFlags) (*verifyOutcome, error) {
	changes, err := gitChangedFiles(ctx, dir, f.base, f.staged)
	if err != nil {
		return nil, err
	}
	changed, resolvedBase := changes.Files, changes.Base
	slices.Sort(changed)

	policyDir := f.config
	if policyDir == "" && f.policyRef != "" {
		tmp, cleanup, err := policyAt(ctx, dir, f.policyRef)
		if err != nil {
			return nil, err
		}
		defer cleanup()
		policyDir = tmp
	} else if policyDir == "" {
		if resolvedBase != "INDEX" {
			tmp, cleanup, err := policyAt(ctx, dir, resolvedBase)
			if err != nil {
				return nil, err
			}
			defer cleanup()
			policyDir = tmp
		} else {
			tmp, err := os.MkdirTemp("", "wardori-policy-")
			if err != nil {
				return nil, err
			}
			defer os.RemoveAll(tmp)
			policyDir = tmp
		}
	}
	cfg, err := scanConfig(dir, scanner.TargetDirectory, policyDir)
	if err != nil {
		return nil, err
	}
	delete(cfg.Extra, model.HistoryScanner) // earlier commits are not part of the change
	if f.failOn != "" {
		if cfg.Policy.FailOn, err = parseSeverity(f.failOn); err != nil {
			return nil, err
		}
	}
	explicitKinds, err := parseKinds(f.only)
	if err != nil {
		return nil, err
	}
	for _, g := range f.exclude {
		if err := policy.CheckGlob(g); err != nil {
			return nil, fmt.Errorf("--exclude %q: %w", g, err)
		}
	}
	cfg.Exclude = append(cfg.Exclude, f.exclude...)
	cfg.Offline, cfg.Untrusted, cfg.Jobs = f.offline, f.untrusted, f.jobs
	describe(ctx, &cfg, scanFlags{})
	if f.staged {
		staged, cleanup, err := exportCommit(ctx, dir, "")
		if err != nil {
			return nil, err
		}
		defer cleanup()
		cfg.Target = staged
	}
	var notes []string
	if changes.Note != "" {
		notes = append(notes, changes.Note)
	}

	var baseReport *model.Report
	if strings.TrimSpace(f.baseline) != "" {
		if baseReport, err = readReport(f.baseline); err != nil {
			return nil, err
		}
	}

	// Filter excluded files from changed list.
	filteredChanged := make([]string, 0, len(changed))
	for _, cf := range changed {
		if !matchesAnyGlob(cfg.Exclude, cf) {
			filteredChanged = append(filteredChanged, cf)
		}
	}

	// Fast path when no files changed: still run coverage check (fail-closed on missing lockfiles).
	if len(filteredChanged) == 0 {
		covRun := runFullCoverage(ctx, cfg.Options)
		var gaps []string
		scanners := []model.ScannerRun{covRun}
		if covRun.Status != "ok" || covRun.Error != "" {
			msg := firstLine(covRun.Error)
			if msg == "" {
				msg = "incomplete coverage"
			}
			gaps = append(gaps, "coverage: "+msg)
		} else {
			// Record a clean verify check so report.BuildAgentReport does not treat 0 scanners as NoneRan.
			scanners = append(scanners, model.ScannerRun{Name: "verify", Kinds: []model.Kind{model.KindSecret}, Status: "ok"})
		}
		r := &model.Report{
			SchemaVersion: 1,
			ToolVersion:   cfg.ToolVersion,
			Project:       cfg.Project,
			Target:        cfg.Project,
			TargetType:    scanner.TargetDirectory,
			Branch:        cfg.Branch,
			Commit:        cfg.Commit,
			Scanners:      scanners,
			Packages:      []model.Package{},
			Findings:      []model.Finding{},
			Notes:         notes,
		}
		return &verifyOutcome{
			Project:        cfg.Project,
			BaseRef:        resolvedBase,
			ChangedFiles:   []string{},
			Report:         r,
			FilteredReport: r,
			CoverageGaps:   gaps,
			Incomplete:     len(gaps) > 0,
			Passes:         cfg.Policy.Passes,
		}, nil
	}

	cfg.Kinds = inferVerifyKinds(filteredChanged, explicitKinds)
	cfg.Languages = verifyLanguages(slices.Concat(filteredChanged, changes.Gone))
	if f.fast && len(filteredChanged) <= maxFastFiles && (cfg.Kinds == nil || cfg.Kinds[model.KindCode]) {
		cfg.Files = filteredChanged
		notes = append(notes, "fast check: code was not checked for flaws that involve more than one file; leave out --fast for that")
	}
	r, err := engine.Scan(ctx, cfg)
	if err != nil {
		return nil, err
	}

	// Ensure missing lockfiles are always checked fail-closed even when only code/docs changed.
	if cfg.Kinds != nil && !cfg.Kinds[model.KindSCA] && !cfg.Kinds[model.KindLicense] {
		covRun := runFullCoverage(ctx, cfg.Options)
		replaced := false
		for i := range r.Scanners {
			if r.Scanners[i].Name == "coverage" {
				r.Scanners[i] = covRun
				replaced = true
				break
			}
		}
		if !replaced {
			r.Scanners = append(r.Scanners, covRun)
		}
	}

	r.Notes = append(r.Notes, notes...)

	scanFailures := failedScanners(r)
	gaps := verifyCoverageGaps(r)
	incomplete := len(scanFailures) > 0 || len(gaps) > 0

	candidates := r.Findings
	known := 0
	if baseReport != nil {
		added, _ := engine.Diff(baseReport, r)
		known = openCount(r) - len(added)
		candidates = added
	}

	matched := filterFindingsByFiles(candidates, filteredChanged)
	if resolvedBase != "INDEX" {
		elsewhere, failed, err := newFindingsElsewhere(ctx, dir, resolvedBase, cfg, candidates, matched)
		if err != nil {
			return nil, err
		}
		matched = append(matched, elsewhere...)
		for _, f := range failed {
			scanFailures = append(scanFailures, "at "+resolvedBase+": "+f)
		}
		incomplete = incomplete || len(failed) > 0
	}
	filtered := *r
	filtered.Findings = matched
	if filtered.Findings == nil {
		filtered.Findings = []model.Finding{}
	}
	violations := cfg.Policy.Violations(matched)

	return &verifyOutcome{
		Project:        r.Project,
		BaseRef:        resolvedBase,
		ChangedFiles:   filteredChanged,
		Report:         r,
		FilteredReport: &filtered,
		Violations:     violations,
		FailedScanners: scanFailures,
		CoverageGaps:   gaps,
		Incomplete:     incomplete,
		Known:          known,
		Passes:         cfg.Policy.Passes,
	}, nil
}

// newFindingsElsewhere returns the findings in files that did not change but
// that the change caused: a new caller can pass user input to an old function,
// and the report names the function. Only a scan of the base commit tells those
// from old findings, so it runs if there are any candidates. It also returns
// the scanners that failed on the base commit.
func newFindingsElsewhere(ctx context.Context, dir, base string, cfg engine.Config, all, matched []model.Finding) (fresh []model.Finding, failed []string, err error) {
	seen := map[string]bool{}
	for _, f := range matched {
		seen[f.Fingerprint] = true
	}
	kinds := map[model.Kind]bool{}
	var candidates []model.Finding
	rules := []string{} // no other can tell a candidate from an old finding
	for _, f := range all {
		if !seen[f.Fingerprint] && !f.Ignored && (f.Kind == model.KindCode || f.Kind == model.KindIaC) {
			kinds[f.Kind] = true
			candidates = append(candidates, f)
			if f.Kind == model.KindCode && !slices.Contains(rules, f.RuleID) {
				rules = append(rules, f.RuleID)
			}
		}
	}
	if len(candidates) == 0 {
		return nil, nil, nil
	}
	old, cleanup, err := exportCommit(ctx, dir, base)
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()
	cfg.Target, cfg.Kinds, cfg.Rules = old, kinds, rules
	cfg.NoTestFlows = true // only fingerprints matter
	r, err := engine.Scan(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("scan %s: %w", base, err)
	}
	for _, f := range r.Findings {
		seen[f.Fingerprint] = true
	}
	for _, f := range candidates {
		// A file that git ignores is not part of the change.
		if _, err := os.Lstat(filepath.Join(old, filepath.FromSlash(f.Location.File))); err == nil && !seen[f.Fingerprint] {
			fresh = append(fresh, f)
		}
	}
	return fresh, failedScanners(r), nil
}

// runFullCoverage checks directory coverage across all kinds so missing lockfiles
// are detected fail-closed regardless of which files changed.
func runFullCoverage(ctx context.Context, opts scanner.Options) model.ScannerRun {
	fullOpts := opts
	fullOpts.Kinds = nil
	cov, covErr := scanner.Cover(ctx, fullOpts)
	if covErr != nil {
		return model.ScannerRun{Name: "coverage", Status: "error", Error: covErr.Error()}
	}
	return cov.Run([]model.Kind{model.KindSCA, model.KindLicense})
}

// verifyCoverageGaps returns any coverage gaps (such as missing lockfiles,
// unreadable files or dependencies that could not be resolved) that make
// verification fail-closed.
func verifyCoverageGaps(r *model.Report) []string {
	var out []string
	for _, s := range r.Scanners {
		if s.Name == "coverage" && (s.Status != "ok" || s.Error != "") {
			msg := firstLine(s.Error)
			if msg == "" {
				msg = "incomplete coverage"
			}
			out = append(out, "coverage: "+msg)
		} else if s.Status == "ok" && s.Error != "" && (slices.Contains(s.Kinds, model.KindSCA) || slices.Contains(s.Kinds, model.KindLicense)) {
			// For example Maven repositories that refused to answer.
			out = append(out, s.Name+": "+firstLine(s.Error))
		}
	}
	return out
}

func matchesAnyGlob(patterns []string, relPath string) bool {
	for _, p := range patterns {
		if policy.MatchGlob(p, relPath) {
			return true
		}
	}
	return false
}

// inferVerifyKinds selects the minimal set of scanner kinds needed to verify
// changedFiles without ever skipping a relevant risk class.
func inferVerifyKinds(changedFiles []string, explicit map[model.Kind]bool) map[model.Kind]bool {
	if len(explicit) > 0 {
		return explicit
	}
	kinds := map[model.Kind]bool{
		model.KindSecret: true, // Always scan secrets; fast and applies to any file.
	}
	for _, f := range changedFiles {
		base := strings.ToLower(path.Base(f))
		ext := strings.ToLower(path.Ext(base))
		if isDependencyFile(base) {
			kinds[model.KindSCA] = true
			kinds[model.KindLicense] = true
		}
		if isIaCFile(f, base, ext) {
			kinds[model.KindIaC] = true
		}
		if isCodeFile(ext) || (!isDocOrAssetFile(ext) && !isDependencyFile(base) && !isIaCFile(f, base, ext)) {
			kinds[model.KindCode] = true
		}
	}
	return kinds
}

// verifyLanguages returns the languages whose code rules a change can make
// match, or nil for all. No rule follows data from one language to another, and
// scanning a large repository for all of them takes minutes.
func verifyLanguages(files []string) []string {
	var out []string
	for _, f := range files {
		base := strings.ToLower(path.Base(f))
		ext := path.Ext(base)
		lang := ""
		switch {
		case codeLanguages[ext] != "":
			lang = codeLanguages[ext]
		case base == "go.mod" || base == "go.sum":
			lang = "go"
		case base == "package.json", base == "package-lock.json", base == "yarn.lock", base == "pnpm-lock.yaml",
			strings.HasPrefix(base, "tsconfig") && ext == ".json": // they say what an import means
			lang = "javascript"
		case isDocOrAssetFile(ext), isIaCFile(base, base, ext):
			continue
		default: // such as a script without an extension
			return nil
		}
		if !slices.Contains(out, lang) {
			out = append(out, lang)
		}
	}
	return out
}

var codeLanguages = map[string]string{
	".go": "go", ".java": "java", ".cs": "csharp", ".php": "php", ".rb": "ruby", ".py": "python", ".pyi": "python",
	".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
	".ts": "javascript", ".tsx": "javascript", ".mts": "javascript", ".cts": "javascript",
}

func isDependencyFile(base string) bool {
	switch base {
	case "go.mod", "go.sum",
		"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "pnpm-workspace.yaml", "bun.lock", "bun.lockb",
		"pyproject.toml", "poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "pipfile", "pipfile.lock",
		"cargo.toml", "cargo.lock",
		"gemfile", "gemfile.lock",
		"composer.json", "composer.lock",
		"pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile",
		"mix.exs", "mix.lock",
		"pubspec.yaml", "pubspec.lock",
		"packages.lock.json":
		return true
	}
	if strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
		return true
	}
	return strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") || strings.HasSuffix(base, ".vbproj")
}

func isIaCFile(rel, base, ext string) bool {
	if strings.HasPrefix(base, "dockerfile") || strings.HasPrefix(base, "docker-compose") || base == "compose.yml" || base == "compose.yaml" || base == "chart.yaml" {
		return true
	}
	switch ext {
	case ".tf", ".tfvars", ".hcl", ".yaml", ".yml", ".bicep":
		return true
	}
	lower := strings.ToLower(rel)
	return strings.Contains(lower, "k8s/") || strings.Contains(lower, "kubernetes/") || strings.Contains(lower, "helm/") || strings.Contains(lower, "terraform/")
}

func isCodeFile(ext string) bool {
	switch ext {
	case ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".java", ".kt", ".kts",
		".rb", ".php", ".cs", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".swift", ".scala", ".sh", ".bash", ".zsh":
		return true
	}
	return false
}

func isDocOrAssetFile(ext string) bool {
	switch ext {
	case ".md", ".txt", ".rst", ".adoc", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".pdf", ".woff", ".woff2", ".ttf":
		return true
	}
	return false
}

// filterFindingsByFiles keeps only findings associated with changedFiles,
// including sibling lockfile/manifest pairs in the same directory.
func filterFindingsByFiles(findings []model.Finding, changedFiles []string) []model.Finding {
	exact := make(map[string]bool, len(changedFiles))
	depDirs := map[string]bool{}
	for _, f := range changedFiles {
		f = strings.ReplaceAll(f, `\`, "/") // as in findings
		norm := path.Clean(strings.TrimPrefix(strings.TrimPrefix(f, "./"), "/"))
		exact[norm] = true
		if isDependencyFile(strings.ToLower(path.Base(norm))) {
			depDirs[path.Dir(norm)] = true
		}
	}

	var out []model.Finding
	for _, f := range findings {
		if findingMatchesChanged(f, exact, depDirs) {
			out = append(out, f)
		}
	}
	return out
}

func findingMatchesChanged(f model.Finding, exact, depDirs map[string]bool) bool {
	check := func(p string) bool {
		if p == "" {
			return false
		}
		norm := path.Clean(strings.TrimPrefix(strings.TrimPrefix(p, "./"), "/"))
		if exact[norm] {
			return true
		}
		if isDependencyFile(strings.ToLower(path.Base(norm))) && depDirs[path.Dir(norm)] {
			return true
		}
		return false
	}
	if check(f.Location.File) {
		return true
	}
	if f.Package != nil && check(f.Package.File) {
		return true
	}
	return false
}

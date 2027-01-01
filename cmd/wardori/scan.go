package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Nguyenybin2015/wardori/internal/engine"
	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
	"github.com/Nguyenybin2015/wardori/internal/receipt"
	"github.com/Nguyenybin2015/wardori/internal/report"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

type scanFlags struct {
	only, with, exclude, outputs []string
	format, failOn, baseline     string
	project, branch, config, env string
	policyRef, receiptPath       string
	offline, deep, partial, push bool
	strict, untrusted, checkKeys bool
	verbose, noColor, noFail     bool
	jobs, limit                  int
}

func (f *scanFlags) bind(c *cobra.Command) {
	fl := c.Flags()
	fl.StringSliceVar(&f.with, "with", nil, "also run opt-in scanners: checkov, grype, gitleaks-history (secrets in earlier commits)")
	fl.StringVarP(&f.format, "format", "f", "table", "stdout format: table, json, sarif, html, markdown, agent")
	fl.StringArrayVarP(&f.outputs, "output", "o", nil, "also write a report file, as format=path (repeatable)")
	fl.StringVar(&f.failOn, "fail-on", "", "lowest severity that fails the build (overrides policy)")
	fl.BoolVar(&f.noFail, "no-fail", false, "exit 0 even when the policy is violated")
	fl.StringVar(&f.baseline, "baseline", "", "JSON report to compare with; only new findings can fail the build")
	fl.StringVar(&f.project, "project", "", "project name (default: repository or image name)")
	fl.StringVar(&f.env, "env", os.Getenv("WARDORI_ENV"), "environment the target runs in, e.g. production (default: $WARDORI_ENV)")
	fl.StringVar(&f.branch, "branch", "", "branch name (default: detected)")
	fl.StringVar(&f.config, "policy-dir", "", "directory holding .wardori.yml (default: scanned directory)")
	fl.BoolVar(&f.offline, "offline", false, "no network access; needs databases from an earlier online scan and `tools update-db`")
	fl.BoolVar(&f.partial, "allow-partial", false, "do not exit 2 when a scanner fails")
	fl.BoolVar(&f.strict, "strict", false, "exit 2 when anything could not be checked, such as a manifest without a lockfile")
	fl.BoolVar(&f.push, "push", false, "send the report to WARDORI_URL using WARDORI_TOKEN")
	fl.BoolVarP(&f.verbose, "verbose", "v", false, "show more detail")
	fl.BoolVar(&f.noColor, "no-color", false, "disable colour")
	fl.IntVar(&f.jobs, "jobs", 4, "parallel jobs per scanner")
	fl.IntVar(&f.limit, "limit", 0, "maximum findings in the table (0: default)")
}

func scanCmd() *cobra.Command {
	var f scanFlags
	c := &cobra.Command{
		Use:   "scan [directory]",
		Short: "Scan dependencies, code, infrastructure and secrets in a directory",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			abs, err := resolveDir(dir)
			if err != nil {
				return err
			}
			return runScan(c, f, abs, "directory")
		},
	}
	f.bind(c)
	c.Flags().StringSliceVar(&f.only, "only", nil, "limit to kinds: sca, code, iac, secret, license")
	c.Flags().StringSliceVar(&f.exclude, "exclude", nil, "glob to skip, relative to the directory (repeatable)")
	c.Flags().StringVar(&f.policyRef, "policy-ref", "", "read .wardori.yml from this git commit or branch, so that a change cannot relax its own check")
	c.Flags().StringVar(&f.receiptPath, "receipt", "", "write a fail-closed in-toto coverage receipt JSON to this path (use '-' for stdout)")
	c.Flags().BoolVar(&f.untrusted, "untrusted", false, "never contact hosts named by the scanned code (Maven repositories)")
	c.Flags().BoolVar(&f.checkKeys, "check-keys", false, "ask GitHub, GitLab, Slack, Stripe and others whether the keys found still work; sends each key to the service that issued it")
	c.MarkFlagsMutuallyExclusive("policy-dir", "policy-ref")
	c.Flags().BoolVar(&f.deep, "deep", false, "call-graph reachability for Go (needs govulncheck)")
	return c
}

func containerCmd() *cobra.Command {
	var f scanFlags
	c := &cobra.Command{
		Use:   "container <image>",
		Short: "Scan a container image",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if args[0] == "" || strings.HasPrefix(args[0], "-") {
				return fmt.Errorf("invalid image reference %q", args[0])
			}
			return runScan(c, f, args[0], "image")
		},
	}
	f.bind(c)
	return c
}

func resolveDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return "", err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dir)
	}
	return abs, nil
}

func parseKinds(only []string) (map[model.Kind]bool, error) {
	if len(only) == 0 {
		return nil, nil
	}
	valid := []model.Kind{model.KindSCA, model.KindCode, model.KindIaC, model.KindSecret, model.KindLicense}
	kinds := map[model.Kind]bool{}
	for _, o := range only {
		k := model.Kind(strings.ToLower(strings.TrimSpace(o)))
		if !slices.Contains(valid, k) {
			return nil, fmt.Errorf("unknown kind %q (use sca, code, iac, secret or license)", o)
		}
		kinds[k] = true
	}
	return kinds, nil
}

func parseSeverity(s string) (model.Severity, error) {
	sev := model.Severity(strings.ToLower(s))
	switch sev {
	case model.Critical, model.High, model.Medium, model.Low, model.Unknown, policy.FailNever:
		return sev, nil
	}
	return "", fmt.Errorf("unknown severity %q (use critical, high, medium, low, unknown or none)", s)
}

// scanConfig is shared by the CLI and the server's worker.
func scanConfig(target, targetType, policyDir string) (engine.Config, error) {
	p := policy.Default()
	if policyDir != "" {
		var err error
		if p, err = policy.Load(policyDir); err != nil {
			return engine.Config{}, err
		}
	}
	extra := map[string]bool{}
	for _, s := range p.Scanners {
		extra[s] = true
	}
	return engine.Config{
		Options: scanner.Options{
			Target: target, TargetType: targetType, Extra: extra,
			Exclude: slices.Clone(p.Exclude), Jobs: 4,
		},
		Policy: p, ToolVersion: versionString(),
	}, nil
}

func runScan(c *cobra.Command, f scanFlags, target, targetType string) error {
	ctx := c.Context()
	outputs, err := parseOutputs(f.outputs)
	if err != nil {
		return err
	}
	if !slices.Contains(formats, f.format) {
		return fmt.Errorf("unknown format %q (use %s)", f.format, strings.Join(formats, ", "))
	}
	failClosed := f.receiptPath != "" || os.Getenv("WARDORI_FAIL_CLOSED") == "1"
	policyDir := f.config
	if policyDir == "" && targetType == "directory" {
		policyDir = target
	}
	if f.policyRef != "" {
		dir, cleanup, err := policyAt(ctx, target, f.policyRef)
		if err != nil {
			if f.receiptPath != "" && targetType == "directory" {
				return writePolicyInvalidReceipt(ctx, c, f, target, targetType, policyDir, outputs, err)
			}
			return err
		}
		defer cleanup()
		policyDir = dir
	}
	cfg, err := scanConfig(target, targetType, policyDir)
	if err != nil {
		if f.receiptPath != "" && targetType == "directory" {
			return writePolicyInvalidReceipt(ctx, c, f, target, targetType, policyDir, outputs, err)
		}
		if failClosed {
			return fmt.Errorf("%w: %s: %v", errIncomplete, receipt.ReasonPolicyInvalid, err)
		}
		return err
	}
	cfg.Untrusted = f.untrusted
	if f.failOn != "" {
		if cfg.Policy.FailOn, err = parseSeverity(f.failOn); err != nil {
			return err
		}
	}
	if cfg.Kinds, err = parseKinds(f.only); err != nil {
		return err
	}
	for _, w := range f.with {
		if w != "checkov" && w != "grype" && w != model.HistoryScanner {
			return fmt.Errorf("unknown opt-in scanner %q", w)
		}
		cfg.Extra[w] = true
	}
	for _, g := range f.exclude {
		if err := policy.CheckGlob(g); err != nil {
			return fmt.Errorf("--exclude %q: %w", g, err)
		}
	}
	cfg.Exclude = append(cfg.Exclude, f.exclude...)
	cfg.Offline, cfg.Jobs, cfg.DeepReach = f.offline, f.jobs, f.deep
	cfg.CheckKeys = f.checkKeys
	describe(ctx, &cfg, f)

	// Fail before a long scan, not after it.
	var push *pusher
	if f.push {
		if push, err = newPusher(); err != nil {
			return err
		}
	}
	var base *model.Report
	if f.baseline != "" {
		if base, err = readReport(f.baseline); err != nil {
			return err
		}
	}

	for _, o := range outputs {
		if err := checkWritable(o.path); err != nil {
			return err
		}
	}
	if f.receiptPath != "" && f.receiptPath != "-" {
		if err := checkWritable(f.receiptPath); err != nil {
			return err
		}
	}

	fmt.Fprintf(c.ErrOrStderr(), "Scanning %s...\n", cfg.Project)
	r, err := engine.Scan(ctx, cfg)
	if err != nil {
		return err
	}
	passes := cfg.Policy.Passes
	candidates, compared := r.Findings, ""
	if base != nil {
		added, fixed := engine.Diff(base, r)
		compared = fmt.Sprintf("Compared with baseline: %d new, %d fixed\n", len(added), len(fixed))
		candidates = added
		isNew := map[string]bool{}
		for _, f := range added {
			isNew[f.Fingerprint] = true
		}
		passes = func(f model.Finding) string {
			if !isNew[f.Fingerprint] {
				return "in the baseline"
			}
			return cfg.Policy.Passes(f)
		}
	}

	violations := cfg.Policy.Violations(candidates)

	var (
		decision  receipt.Decision
		stmtBytes []byte
		digestErr error
	)
	if failClosed {
		var cov scanner.Coverage
		var extraReasons []receipt.Reason
		if targetType == "directory" {
			var covErr error
			cov, covErr = scanner.Cover(ctx, cfg.Options)
			if covErr != nil {
				extraReasons = append(extraReasons, receipt.Reason{
					Code:   receipt.ReasonUnreadable,
					Detail: "coverage walk failed",
				})
			}
		}

		var (
			inputs   receipt.Inputs
			inputErr error
		)
		if targetType == "directory" {
			ignore := receiptIgnorePaths(target, f.receiptPath)
			for _, o := range outputs {
				ignore = append(ignore, receiptIgnorePaths(target, o.path)...)
			}
			inputs, inputErr = receipt.Compute(ctx, target, r, receipt.ComputeOptions{
				PolicyDir:   policyDir,
				PolicyRef:   f.policyRef,
				IgnorePaths: ignore,
			})
			if inputErr != nil {
				code := receipt.ReasonDigestFailed
				if errors.Is(inputErr, receipt.ErrNoCommit) {
					code = receipt.ReasonNoCommit
				}
				extraReasons = append(extraReasons, receipt.Reason{
					Code:   code,
					Detail: inputErr.Error(),
				})
				digestErr = inputErr
			}
		}

		decideOpts := receipt.DecideOptions{
			Requested:     requestedKinds(cfg.Kinds, targetType),
			Partial:       f.partial,
			RequireCommit: targetType == "directory",
			ExtraReasons:  extraReasons,
		}
		decision = receipt.Decide(r, cov, len(violations), decideOpts)

		var predDigest string
		if targetType == "directory" && inputErr == nil {
			stmt, buildErr := receipt.Build(inputs, r, decision, cov, time.Now().UTC())
			if buildErr != nil {
				digestErr = buildErr
				decideOpts.ExtraReasons = append(decideOpts.ExtraReasons, receipt.Reason{
					Code:   receipt.ReasonDigestFailed,
					Detail: buildErr.Error(),
				})
				decision = receipt.Decide(r, cov, len(violations), decideOpts)
			} else {
				predDigest, _ = stmt.PredicateDigest()
				stmtBytes, digestErr = stmt.MarshalCanonical()
			}
		}

		r.Receipt = &model.ReceiptInfo{
			Verdict:         string(decision.Verdict),
			ExitCode:        decision.Verdict.ExitCode(),
			Complete:        decision.Complete,
			Reasons:         toModelReasons(decision.Reasons),
			DiffHash:        inputs.DiffHash,
			PredicateDigest: predDigest,
		}
	}

	writeStdoutReport := f.receiptPath != "-" || c.Flags().Changed("format")
	opt := report.Options{Color: useColor(f), Verbose: f.verbose, Limit: f.limit, Passes: passes}
	if writeStdoutReport {
		if err := report.Write(c.OutOrStdout(), f.format, r, opt); err != nil {
			return err
		}
		if f.format != "table" {
			if nr := report.NoiseReductionLine(r.NoiseSummary); nr != "" {
				fmt.Fprintf(c.ErrOrStderr(), "Noise reduction: %s\n", nr)
			}
		}
	}
	for _, o := range outputs {
		if err := writeReportFile(o, r, passes); err != nil {
			return err
		}
	}
	if push != nil {
		res, err := push.send(ctx, r)
		if err != nil {
			return fmt.Errorf("push: %w", err)
		}
		fmt.Fprintf(c.ErrOrStderr(), "Pushed: %d new, %d fixed, %d open. %s\n", res.New, res.Fixed, res.Open, res.URL)
	}

	if f.receiptPath != "" {
		if digestErr != nil || len(stmtBytes) == 0 {
			if digestErr == nil {
				digestErr = errors.New("coverage receipt could not be built")
			}
			return fmt.Errorf("%w: %v", errIncomplete, digestErr)
		}
		if f.receiptPath == "-" {
			if _, err := c.OutOrStdout().Write(stmtBytes); err != nil {
				return err
			}
		} else if err := writeReceiptFile(f.receiptPath, stmtBytes); err != nil {
			return fmt.Errorf("write receipt: %w", err)
		}
	}

	if failClosed {
		fmt.Fprint(c.ErrOrStderr(), compared)
		if line := report.PassingLine(candidates, passes); line != "" {
			fmt.Fprintln(c.ErrOrStderr(), line)
		}
		switch decision.Verdict {
		case receipt.FailFindings:
			fmt.Fprintf(c.ErrOrStderr(), "%d finding(s) violate the policy\n", len(violations))
			if f.noFail {
				fmt.Fprintln(c.ErrOrStderr(), "warning: --no-fail is ignored when fail-closed mode or --receipt is enabled")
			}
			return errViolations
		case receipt.UnknownIncomplete:
			if f.noFail {
				fmt.Fprintln(c.ErrOrStderr(), "warning: --no-fail is ignored when fail-closed mode or --receipt is enabled")
			}
			return fmt.Errorf("%w: %s", errIncomplete, formatReceiptReasons(decision.Reasons))
		case receipt.Pass:
			return nil
		default:
			return fmt.Errorf("%w: unexpected verdict %q", errIncomplete, decision.Verdict)
		}
	}

	failed := failedScanners(r)
	if len(failed) > 0 && !f.partial {
		return fmt.Errorf("%w: scan incomplete, results cannot be trusted as clean: %s", errIncomplete, strings.Join(failed, "; "))
	}
	if gaps := partialScanners(r); len(gaps) > 0 && f.strict {
		return fmt.Errorf("%w: not everything was checked (--strict): %s", errIncomplete, strings.Join(gaps, "; "))
	}
	fmt.Fprint(c.ErrOrStderr(), compared)
	if line := report.PassingLine(candidates, passes); line != "" {
		fmt.Fprintln(c.ErrOrStderr(), line)
	}
	if len(violations) > 0 {
		fmt.Fprintf(c.ErrOrStderr(), "%d finding(s) violate the policy\n", len(violations))
		if !f.noFail {
			return errViolations
		}
	}
	return nil
}

// failedScanners ignores enrichment helpers (intel, reach): losing them
// degrades ranking but hides nothing.
func failedScanners(r *model.Report) []string {
	var out []string
	for _, s := range r.Scanners {
		if s.Status == "error" && !s.IsEnrichment() {
			out = append(out, s.Name+": "+firstLine(s.Error))
		}
	}
	return out
}

// partialScanners lists what completed with gaps, plus failed enrichment helpers.
func partialScanners(r *model.Report) []string {
	var out []string
	for _, s := range r.Scanners {
		switch {
		case s.Status == "ok" && s.Error != "":
			out = append(out, s.Name+": "+firstLine(s.Error))
		case s.Status == "error" && s.IsEnrichment():
			msg := firstLine(s.Error)
			if msg == "" {
				msg = "failed"
			}
			out = append(out, s.Name+": "+msg)
		}
	}
	return out
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}

var formats = []string{"table", "json", "sarif", "html", "markdown", "agent"}

type outputFile struct{ format, path string }

func parseOutputs(specs []string) ([]outputFile, error) {
	var out []outputFile
	for _, s := range specs {
		format, path, ok := strings.Cut(s, "=")
		if !ok || path == "" || !slices.Contains(formats, format) {
			return nil, fmt.Errorf("invalid --output %q, expected format=path", s)
		}
		out = append(out, outputFile{format, path})
	}
	return out, nil
}

// checkWritable fails before a long scan instead of after it.
func checkWritable(path string) error {
	_, statErr := os.Lstat(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil || statErr == nil {
		return err
	}
	return os.Remove(path)
}

func writeReportFile(o outputFile, r *model.Report, passes func(model.Finding) string) (err error) {
	// Reports list exploitable weaknesses: keep them private to the user.
	f, err := os.OpenFile(o.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return report.Write(f, o.format, r, report.Options{Verbose: true, Passes: passes})
}

func readReport(path string) (*model.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r model.Report
	if err := json.NewDecoder(io.LimitReader(f, 256<<20)).Decode(&r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if r.SchemaVersion != 1 {
		return nil, fmt.Errorf("%s: not a Wardori JSON report (schemaVersion %d)", path, r.SchemaVersion)
	}
	return &r, nil
}

func useColor(f scanFlags) bool {
	if f.noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	st, err := os.Stdout.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// describe fills in project, branch and commit from flags, CI or git.
func describe(ctx context.Context, cfg *engine.Config, f scanFlags) {
	cfg.Project, cfg.Branch, cfg.Environment = f.project, f.branch, f.env
	if cfg.TargetType == "image" {
		if cfg.Project == "" {
			cfg.Project = cfg.Target
		}
		return
	}
	g := gitInfo(ctx, cfg.Target)
	cfg.Commit, cfg.SourceRepo = g.commit, g.repoURL
	if cfg.Branch == "" {
		cfg.Branch = g.branch
	}
	if cfg.Project == "" {
		cfg.Project = g.name
	}
	if cfg.Project == "" {
		cfg.Project = filepath.Base(cfg.Target)
	}
}

// writePolicyInvalidReceipt emits an UNKNOWN_INCOMPLETE coverage receipt with
// POLICY_INVALID when --receipt is set and .wardori.yml fails to load, then
// returns errIncomplete (exit 2).
func writePolicyInvalidReceipt(ctx context.Context, c *cobra.Command, f scanFlags, target, targetType, policyDir string, outputs []outputFile, policyErr error) error {
	if f.receiptPath != "-" {
		if err := checkWritable(f.receiptPath); err != nil {
			return fmt.Errorf("%w: %v", errIncomplete, err)
		}
	}
	cfg := engine.Config{
		Options:     scanner.Options{Target: target, TargetType: targetType},
		ToolVersion: versionString(),
	}
	describe(ctx, &cfg, f)
	r := &model.Report{
		SchemaVersion: 1,
		ToolVersion:   cfg.ToolVersion,
		Project:       cfg.Project,
		Target:        target,
		TargetType:    targetType,
		Branch:        cfg.Branch,
		Commit:        cfg.Commit,
		SourceRepo:    cfg.SourceRepo,
		Scanners:      []model.ScannerRun{},
		Packages:      []model.Package{},
		Findings:      []model.Finding{},
	}

	ignore := receiptIgnorePaths(target, f.receiptPath)
	for _, o := range outputs {
		ignore = append(ignore, receiptIgnorePaths(target, o.path)...)
	}
	inputs, inputErr := receipt.Compute(ctx, target, r, receipt.ComputeOptions{
		PolicyDir:   policyDir,
		PolicyRef:   f.policyRef,
		IgnorePaths: ignore,
	})
	decision := receipt.Decide(r, scanner.Coverage{}, 0, receipt.DecideOptions{
		PolicyInvalid: true,
		RequireCommit: true,
	})
	if inputErr == nil {
		if stmt, buildErr := receipt.Build(inputs, r, decision, scanner.Coverage{}, time.Now().UTC()); buildErr == nil {
			if stmtBytes, marshalErr := stmt.MarshalCanonical(); marshalErr == nil {
				if f.receiptPath == "-" {
					if _, err := c.OutOrStdout().Write(stmtBytes); err != nil {
						return err
					}
				} else if err := writeReceiptFile(f.receiptPath, stmtBytes); err != nil {
					return fmt.Errorf("write receipt: %w", err)
				}
			}
		}
	}
	return fmt.Errorf("%w: %s: %v", errIncomplete, receipt.ReasonPolicyInvalid, policyErr)
}

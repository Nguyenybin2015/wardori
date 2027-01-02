package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Nguyenybin2015/wardori/internal/engine"
	"github.com/Nguyenybin2015/wardori/internal/fix"
	"github.com/Nguyenybin2015/wardori/internal/forge"
	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/notices"
	"github.com/Nguyenybin2015/wardori/internal/policy"
	"github.com/Nguyenybin2015/wardori/internal/report"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

func sbomCmd() *cobra.Command {
	var format, out string
	var image bool
	c := &cobra.Command{
		Use:   "sbom [directory|image]",
		Short: "Write a CycloneDX or SPDX software bill of materials",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if format != "cyclonedx-json" && format != "spdx-json" {
				return fmt.Errorf("unknown SBOM format %q", format)
			}
			target, typ := ".", "directory"
			if len(args) == 1 {
				target = args[0]
			}
			if image {
				typ = "image"
			} else {
				var err error
				if target, err = resolveDir(target); err != nil {
					return err
				}
			}
			var buf bytes.Buffer
			if err := scanner.SBOM(c.Context(), target, typ, format, &buf); err != nil {
				return err
			}
			if out == "" {
				_, err := buf.WriteTo(c.OutOrStdout())
				return err
			}
			return os.WriteFile(out, buf.Bytes(), 0o644)
		},
	}
	c.Flags().StringVarP(&format, "format", "f", "cyclonedx-json", "cyclonedx-json or spdx-json")
	c.Flags().StringVarP(&out, "output", "o", "", "file to write (default: stdout)")
	c.Flags().BoolVar(&image, "image", false, "the argument is a container image")
	return c
}

func fixCmd() *cobra.Command {
	var apply, pr, update, major, verify bool
	var from, base, verifyCmd, policyRef, format string
	var verifyTimeout time.Duration
	c := &cobra.Command{
		Use:   "fix [directory]",
		Short: "Plan, apply or open a pull request with dependency upgrades",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			ctx, out := c.Context(), c.OutOrStdout()
			if format != "text" && format != "json" {
				return fmt.Errorf("unknown format %q (use text or json)", format)
			}
			if format == "json" && pr {
				return errors.New("--format json is not supported with --pr")
			}
			if verifyTimeout <= 0 {
				return errors.New("--verify-timeout must be positive")
			}
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			dir, err := resolveDir(dir)
			if err != nil {
				return err
			}
			verifyCmd = strings.TrimSpace(verifyCmd)
			if verifyCmd != "" {
				verify = true
			}
			if update && !pr {
				return errors.New("--update needs --pr")
			}
			if verify && pr {
				return errors.New("--verify is only supported with --apply")
			}
			policyDir := dir
			if policyRef != "" {
				pdir, cleanup, err := policyAt(ctx, dir, policyRef)
				if err != nil {
					return err
				}
				defer cleanup()
				policyDir = pdir
			}
			var resolvedVerifyCmd string
			if apply && verify {
				resolvedVerifyCmd = verifyCmd
				if resolvedVerifyCmd == "" {
					pol, err := policy.Load(policyDir)
					if err != nil {
						return err
					}
					resolvedVerifyCmd = pol.VerifyCmd
				}
				if resolvedVerifyCmd == "" {
					return errors.New("--verify requires verify_cmd in .wardori.yml or --verify-cmd")
				}
			}
			r, err := reportForFixWithPolicy(ctx, dir, policyDir, from)
			if err != nil {
				return err
			}
			plan := fix.FilterAvailableTools(fix.BuildPlan(r, major))
			if failed := failedScanners(r); len(failed) > 0 {
				return fmt.Errorf("no plan, because the scan is incomplete: %s", strings.Join(failed, "; "))
			}
			if format == "text" {
				printPlan(c, plan)
			}
			for _, gap := range partialScanners(r) {
				fmt.Fprintln(c.ErrOrStderr(), "warning:", gap)
			}
			if len(plan.Upgrades) == 0 || (!apply && !pr) {
				if format == "json" {
					return writeFixResult(out, plan, nil, false, nil)
				}
				return nil
			}
			if pr {
				remote := git(ctx, dir, "config", "--get", "remote.origin.url")
				if remote == "" {
					return errors.New("no remote named origin")
				}
				parsed, err := forge.ParseRemote(remote)
				if err != nil {
					return err
				}
				token, err := forgeToken(parsed)
				if err != nil {
					return err
				}
				if base == "" {
					if base = gitInfo(ctx, dir).branch; base == "" {
						return errors.New("cannot tell the base branch, pass --base")
					}
				}
				gateOpts := forge.FixGateOptions{
					Timeout: verifyTimeout,
				}
				var trustedPolicyDir string
				if policyRef != "" {
					pol, err := policy.Load(policyDir)
					if err != nil {
						return err
					}
					gateOpts.BuildCommand = pol.BuildCmd
					gateOpts.TestCommand = pol.TestCmd
					trustedPolicyDir = policyDir
				}
				gateOpts.Rescan = func(rctx context.Context, targetDir string) (*model.Report, error) {
					pdir := trustedPolicyDir
					if pdir == "" {
						pdir = targetDir
					}
					return prRescanFunc(rctx, targetDir, pdir)
				}
				if update {
					res, err := forge.UpdateVerifiedFixPR(ctx, dir, base, token, plan, prBody(plan), gateOpts)
					switch {
					case res.Status == forge.LeftAlone:
						fmt.Fprintln(out, strings.TrimSpace("Pull request left alone: "+res.Reason+" "+res.URL))
					case res.URL != "":
						fmt.Fprintf(out, "Pull request: %s (%s)\n", res.URL, res.Status)
					}
					return err
				}
				url, err := forge.OpenVerifiedFixPR(ctx, dir, base, token, plan, prBody(plan), gateOpts)
				if url != "" {
					fmt.Fprintln(out, "Pull request:", url)
				}
				return err
			}
			var changed []string
			if verify {
				changed, err = fix.ApplyVerifiedWithin(ctx, dir, plan, resolvedVerifyCmd, verifyTimeout)
				var ve *fix.VerifyError
				if format == "text" && errors.As(err, &ve) {
					fmt.Fprintln(c.ErrOrStderr(), "not applied:", ve.Error())
				}
			} else {
				changed, err = fix.Apply(ctx, dir, plan)
			}
			if format == "json" {
				return errors.Join(err, writeFixResult(out, plan, changed, verify, err))
			}
			for _, f := range changed {
				fmt.Fprintln(out, "changed", f)
			}
			if verify && err == nil && len(changed) > 0 {
				fmt.Fprintln(out, "verified:", resolvedVerifyCmd)
			}
			return err
		},
	}
	c.Flags().BoolVar(&apply, "apply", false, "edit manifests and lockfiles in place")
	c.Flags().BoolVar(&pr, "pr", false, "open a pull or merge request; the working copy is left alone")
	c.Flags().BoolVar(&update, "update", false, "with --pr: keep one pull request per base branch up to date, instead of one for each set of upgrades")
	c.Flags().BoolVar(&major, "allow-major", false, "include major version upgrades")
	c.Flags().BoolVar(&verify, "verify", false, "with --apply: install the upgrades in a temporary copy, run verify_cmd there and keep the edits only if it passes (use --policy-ref or --verify-cmd on untrusted repos)")
	c.Flags().StringVar(&verifyCmd, "verify-cmd", "", "shell command to verify upgrades after --apply (overrides verify_cmd in .wardori.yml)")
	c.Flags().DurationVar(&verifyTimeout, "verify-timeout", fix.VerifyTimeout, "how long verify_cmd may take")
	c.Flags().StringVarP(&format, "format", "f", "text", "stdout format: text or json; json says why an upgrade was not applied")
	c.Flags().StringVar(&policyRef, "policy-ref", "", "read .wardori.yml (including verify_cmd) from this git commit or branch")
	c.Flags().StringVar(&from, "from", "", "use this JSON report instead of scanning")
	c.Flags().StringVar(&base, "base", "", "base branch for --pr (default: current branch)")
	c.MarkFlagsMutuallyExclusive("apply", "pr")
	return c
}

// fixResult is the outcome of wardori fix for programs.
type fixResult struct {
	Status    string       `json:"status"` // planned, applied, verified, not_applied
	Changed   []string     `json:"changed"`
	Automatic []fixUpgrade `json:"automatic"`
	Manual    []fixUpgrade `json:"manual"`
	Failed    []fixUpgrade `json:"failed,omitempty"` // part of Automatic
	Failure   *fixFailure  `json:"failure,omitempty"`
}

// fixUpgrade is fix.Upgrade with names like those of the other fields.
type fixUpgrade struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	From      string   `json:"from"`
	To        string   `json:"to"`
	File      string   `json:"file"`
	Direct    bool     `json:"direct"`
	Major     bool     `json:"major"`
	Fixes     []string `json:"fixes"`
	Reason    string   `json:"reason,omitempty"`
}

type fixFailure struct {
	Step     string   `json:"step"` // edit, install, verify, or changed: somebody else edited the project meanwhile
	Error    string   `json:"error"`
	Command  string   `json:"command,omitempty"`
	ExitCode *int     `json:"exitCode,omitempty"`
	TimedOut bool     `json:"timedOut,omitempty"`
	Output   string   `json:"output,omitempty"` // the end of it
	Files    []string `json:"files,omitempty"`
}

func writeFixResult(w io.Writer, plan fix.Plan, changed []string, verified bool, err error) error {
	list := func(ups []fix.Upgrade) []fixUpgrade {
		out := make([]fixUpgrade, len(ups))
		for i, u := range ups {
			out[i] = fixUpgrade(u)
		}
		return out
	}
	res := fixResult{Status: "planned", Changed: append([]string{}, changed...), Automatic: list(plan.Upgrades), Manual: list(plan.Manual), Failed: list(fix.Failed(err))}
	switch {
	case len(changed) > 0 && verified:
		res.Status = "verified"
	case len(changed) > 0:
		res.Status = "applied"
	case err != nil:
		res.Status = "not_applied"
	}
	if err != nil {
		f := &fixFailure{Step: "edit", Error: err.Error()}
		if ve, ok := errors.AsType[*fix.VerifyError](err); ok {
			f.Step, f.Command, f.TimedOut, f.Output = ve.Step, ve.Command, ve.TimedOut(), ve.Output
			f.Error = ve.Err.Error() // the rest is in the other fields
			if code := ve.ExitCode(); code >= 0 {
				f.ExitCode = &code
			}
		} else if stale, ok := errors.AsType[*fix.StaleError](err); ok {
			f.Step, f.Files = "changed", stale.Files
		}
		res.Failure = f
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(res)
}

var prRescanFunc = defaultPRRescan

func defaultPRRescan(ctx context.Context, targetDir, policyDir string) (*model.Report, error) {
	cfg, err := scanConfig(targetDir, "directory", policyDir)
	if err != nil {
		return nil, err
	}
	cfg.Kinds = map[model.Kind]bool{}
	for _, k := range fix.RequiredDirectoryKinds() {
		cfg.Kinds[k] = true
	}
	describe(ctx, &cfg, scanFlags{})
	return engine.Scan(ctx, cfg)
}

func reportForFix(ctx context.Context, dir, from string) (*model.Report, error) {
	return reportForFixWithPolicy(ctx, dir, dir, from)
}

func reportForFixWithPolicy(ctx context.Context, dir, policyDir, from string) (*model.Report, error) {
	if from != "" {
		return readReport(from)
	}
	cfg, err := scanConfig(dir, "directory", policyDir)
	if err != nil {
		return nil, err
	}
	cfg.Kinds = map[model.Kind]bool{model.KindSCA: true}
	describe(ctx, &cfg, scanFlags{})
	r, err := engine.Scan(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func printPlan(c *cobra.Command, p fix.Plan) {
	w := tabwriter.NewWriter(c.OutOrStdout(), 0, 4, 2, ' ', 0)
	defer w.Flush()
	if len(p.Upgrades)+len(p.Manual) == 0 {
		fmt.Fprintln(w, "No dependency upgrades needed.")
		return
	}
	row := func(u fix.Upgrade) {
		if u.Reason != "" {
			fmt.Fprintf(w, "  %s\t%s\t%s -> %s\t%d issue(s)\t%s (%s)\n", u.Ecosystem, u.Name, u.From, u.To, len(u.Fixes), u.File, u.Reason)
			return
		}
		fmt.Fprintf(w, "  %s\t%s\t%s -> %s\t%d issue(s)\t%s\n", u.Ecosystem, u.Name, u.From, u.To, len(u.Fixes), u.File)
	}
	if len(p.Upgrades) > 0 {
		fmt.Fprintln(w, "Automatic:")
		for _, u := range p.Upgrades {
			row(u)
		}
	}
	if len(p.Manual) > 0 {
		fmt.Fprintln(w, "Needs a manual change:")
		for _, u := range p.Manual {
			row(u)
		}
	}
}

func cleanInline(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func prBody(p fix.Plan) string {
	esc := strings.NewReplacer("\\", "\\\\", "|", "\\|", "`", "", "@", "@\u200b", "#", "#\u200b", "[", "\\[", "]", "\\]", "!", "\\!", "<", "&lt;", ">", "&gt;")
	clean := func(s string) string { return esc.Replace(cleanInline(s)) }
	var b strings.Builder
	b.WriteString("Upgrades vulnerable dependencies to the lowest version that fixes every issue found in the current one. Verified by Wardori Gate 4 (safe relock, build, tests, and post-fix rescan).\n\n| Package | From | To | Fixes |\n|---|---|---|---|\n")
	for _, u := range p.Upgrades {
		fixes := make([]string, len(u.Fixes))
		for i, f := range u.Fixes {
			fixes[i] = clean(f)
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s |\n", clean(u.Name), clean(u.From), clean(u.To), strings.Join(fixes, ", "))
	}
	b.WriteString("\nReview the Remediation Evidence Block below before merging.\n")
	return b.String()
}

func forgeToken(repo forge.Repo) (string, error) {
	switch repo.Provider {
	case forge.GitHub:
		for _, k := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
			if v := strings.TrimSpace(os.Getenv(k)); v != "" {
				return v, nil
			}
		}
		return "", errors.New("GitHub access needs GITHUB_TOKEN or GH_TOKEN")
	case forge.GitLab:
		if v := strings.TrimSpace(os.Getenv("GITLAB_TOKEN")); v != "" {
			return v, nil
		}
		return "", errors.New("GitLab access needs GITLAB_TOKEN")
	default:
		return "", fmt.Errorf("cannot tell whether %s runs GitHub or GitLab; set WARDORI_FORGE=github or gitlab", repo.Host)
	}
}

func diffCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "diff <base.json> <head.json>",
		Short: "Show which findings were added and fixed between two JSON reports",
		Args:  cobra.ExactArgs(2),
		RunE: func(c *cobra.Command, args []string) error {
			base, err := readReport(args[0])
			if err != nil {
				return err
			}
			head, err := readReport(args[1])
			if err != nil {
				return err
			}
			added, fixed := engine.Diff(base, head)
			h := *head
			h.Findings = added
			if err := report.Write(c.OutOrStdout(), "table", &h, report.Options{Known: openCount(head) - len(added)}); err != nil {
				return err
			}
			fmt.Fprintf(c.OutOrStdout(), "\n%d new, %d fixed\n", len(added), len(fixed))
			return nil
		},
	}
}

func openCount(r *model.Report) int {
	n := 0
	for _, f := range r.Findings {
		if !f.Ignored {
			n++
		}
	}
	return n
}

func commentCmd() *cobra.Command {
	var file, baseline, repo string
	var pr int
	c := &cobra.Command{
		Use:   "comment",
		Short: "Create or update the Wardori comment on a pull or merge request",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			r, err := readReport(file)
			if err != nil {
				return err
			}
			var opt report.Options
			if baseline != "" {
				base, err := readReport(baseline)
				if err != nil {
					return err
				}
				added, _ := engine.Diff(base, r)
				opt.Known = openCount(r) - len(added)
				r.Findings = added
			}
			if repo == "" {
				repo = git(c.Context(), ".", "config", "--get", "remote.origin.url")
				if repo == "" {
					repo = git(c.Context(), ".", "remote", "get-url", "origin")
				}
			}
			parsed, err := forge.ParseRemote(repo)
			if err != nil {
				return err
			}
			token, err := forgeToken(parsed)
			if err != nil {
				return err
			}
			client, err := forge.New(parsed, token)
			if err != nil {
				return err
			}
			var b strings.Builder
			if err := report.Write(&b, "markdown", r, opt); err != nil {
				return err
			}
			return client.UpsertComment(c.Context(), pr, "<!-- wardori:"+markerName(r.Project)+" -->", b.String())
		},
	}
	c.Flags().StringVar(&file, "report", "", "JSON report")
	c.Flags().StringVar(&baseline, "baseline", "", "JSON report of the base branch; only new findings are listed")
	c.Flags().StringVar(&repo, "repo", "", "repository URL (default: origin remote)")
	c.Flags().IntVar(&pr, "pr", 0, "pull or merge request number")
	_ = c.MarkFlagRequired("report")
	_ = c.MarkFlagRequired("pr")
	return c
}

// markerName keeps the project name from closing the HTML comment.
func markerName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == '.' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return r
		}
		return '_'
	}, s)
}

const starterPolicy = `version: 1

# Lowest severity that fails the build.
fail_on: high
# Set to true to fail only on findings that already have a fix.
fail_on_fixable_only: false
# Set to true to fail SCA findings only when reachable (called or imported).
fail_on_reachable_only: false
# Set to true to also fail on code and infrastructure findings in test code. Secrets there always fail.
fail_on_tests: false
# Optional shell command run by "wardori fix --apply --verify" (edits are kept only if it passes with the upgraded dependencies installed).
# verify_cmd: "go test ./..."
# Required build and test commands for "wardori fix --pr" / "--update --pr" (Gate 4 verified fix PR gate).
# build_cmd: "go build ./..."
# test_cmd: "go test -v ./..."

# Accepted risks. Every entry needs a reason; expired entries stop applying.
ignore: []
#  - id: CVE-2024-0000
#    reason: Not exploitable, the parser is never given user input
#    expires: 2027-03-31

licenses:
  deny: []   # e.g. [AGPL-3.0-only, SSPL-1.0]

exclude: []  # e.g. ["test/fixtures/**"]
scanners: [] # opt-in: checkov, grype, gitleaks-history
`

func initCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init [directory]",
		Short: "Write a starter .wardori.yml",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			path := filepath.Join(dir, ".wardori.yml")
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			if _, err := f.WriteString(starterPolicy); err != nil {
				f.Close()
				return err
			}
			fmt.Fprintln(c.OutOrStdout(), "wrote", path)
			return f.Close()
		},
	}
}

func toolsCmd() *cobra.Command {
	c := &cobra.Command{Use: "tools", Short: "Manage the scanners Wardori runs"}
	var all bool
	install := &cobra.Command{
		Use:   "install",
		Short: "Download pinned, checksum-verified scanners",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			var wg sync.WaitGroup
			ts := tools.All()
			errs := make([]error, len(ts))
			for i, t := range ts {
				if t.Optional && !all {
					continue
				}
				wg.Go(func() {
					if errs[i] = tools.Install(c.Context(), t); errs[i] == nil {
						fmt.Fprintf(c.OutOrStdout(), "ready  %s %s\n", t.Name, t.Version)
					}
				})
			}
			wg.Wait()
			return errors.Join(errs...)
		},
	}
	install.Flags().BoolVar(&all, "all", false, "include optional scanners (grype)")
	list := &cobra.Command{
		Use:   "list",
		Short: "Show scanners, versions, licences and where they were found",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			w := tabwriter.NewWriter(c.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tPINNED\tLICENCE\tSTATUS")
			for _, t := range tools.All() {
				path, pinned, err := tools.Find(t.Name)
				status := path
				if errors.Is(err, tools.ErrNotInstalled) {
					status = "not installed"
				} else if err != nil {
					status = err.Error()
				} else if !pinned {
					status += " (from PATH, version not pinned)"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", t.Name, t.Version, t.License, status)
			}
			for _, name := range []string{"checkov", "govulncheck"} {
				status := "not installed (optional)"
				if path, _, err := tools.Find(name); err == nil {
					status = path
				}
				fmt.Fprintf(w, "%s\t-\t-\t%s\n", name, status)
			}
			return w.Flush()
		},
	}
	update := &cobra.Command{
		Use:   "update-db [directory]",
		Short: "Download the OSV databases that --offline needs for a directory",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			dir, err := filepath.Abs(dir)
			if err != nil {
				return err
			}
			if err := scanner.UpdateOSV(c.Context(), dir); err != nil {
				return err
			}
			fmt.Fprintln(c.OutOrStdout(), "OSV databases are up to date for", dir)
			return nil
		},
	}
	c.AddCommand(install, list, update)
	return c
}

func licensesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "licenses",
		Short: "Print the licences of third-party software in Wardori",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			_, err := fmt.Fprint(c.OutOrStdout(), notices.Text)
			return err
		},
	}
}

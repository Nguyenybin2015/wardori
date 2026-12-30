package scanner

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/gitsafe"
)

const historyTimeout = 20 * time.Minute

// The configuration of the scanned repository or of the user must not change
// the text that Gitleaks parses, or run a program.
var historyGitConfig = [][2]string{
	{"color.ui", "false"}, {"format.pretty", "medium"}, {"i18n.logOutputEncoding", "UTF-8"},
	{"log.date", "default"}, {"log.decorate", "false"}, {"log.showRoot", "true"}, {"log.showSignature", "false"},
	{"diff.noprefix", "false"}, {"diff.mnemonicPrefix", "false"}, {"diff.srcPrefix", "a/"}, {"diff.dstPrefix", "b/"},
	{"diff.interHunkContext", "0"}, {"diff.ignoreSubmodules", "all"}, {"core.fsmonitor", "false"},
}

func historyGitEnv() []string {
	env := []string{"GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0",
		fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(historyGitConfig))}
	for i, kv := range historyGitConfig {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, kv[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, kv[1]))
	}
	return env
}

// Gitleaks can exit with 0 when git failed halfway.
var gitleaksError = regexp.MustCompile(`(?m)^\S+ (ERR|FTL) `)

// runGitleaksHistory looks for secrets in the commits that HEAD descends from.
func runGitleaksHistory(ctx context.Context, j *job) error {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, historyTimeout)
	defer cancel()
	err := j.gitleaksHistory(ctx)
	if err != nil && parent.Err() == nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("the history took longer than %s", historyTimeout)
	}
	return err
}

func (j *job) gitleaksHistory(ctx context.Context) error {
	if err := gitsafe.Check(j.opts.Target); err != nil {
		return err
	}
	gitDir, err := j.git(ctx, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return err
	}
	gitDir = filepath.FromSlash(gitDir)
	prefix, err := j.git(ctx, "rev-parse", "--show-prefix") // of the target in the repository
	if err != nil {
		return err
	}
	if _, err := j.git(ctx, "rev-parse", "--verify", "--quiet", "HEAD"); err != nil {
		if head, err := j.git(ctx, "symbolic-ref", "--quiet", "HEAD"); err == nil {
			if _, err := j.git(ctx, "show-ref", "--verify", "--quiet", head); err != nil {
				return ctx.Err() // no commit yet
			}
		}
		return err
	}
	shallow, err := j.git(ctx, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return err
	}

	config, err := j.write("gitleaks.toml", gitleaksConfig(prefix, thirdPartyDirs(j.opts.Target), j.opts.Exclude))
	if err != nil {
		return err
	}
	report := j.path("gitleaks.json")
	// --text: attributes can call any file binary, and git would not show it.
	// Gitleaks loads .gitleaksignore from the directory it is given. Commits
	// cannot put one into the directory of the repository itself.
	out, err := j.exec(ctx, append(historyGitEnv(), fmt.Sprintf("GOMAXPROCS=%d", j.opts.Jobs)),
		"git", "--log-opts=--no-textconv --no-ext-diff --text --full-history HEAD",
		"--config="+config, "--gitleaks-ignore-path="+j.path("cwd"), "--ignore-gitleaks-allow",
		"--exit-code=0", "--no-banner", "--no-color", "--log-level=warn", "--report-format=json", "--report-path="+report,
		"--", gitDir)
	if err != nil {
		return err
	}
	if out.code != 0 {
		return j.failExit(out)
	}
	var leaks []gitleak
	if err := decode(report, &leaks); err != nil {
		return err
	}
	j.parseHistory(leaks, prefix)
	if gitleaksError.MatchString(out.stderr) {
		return j.fail(out, "incomplete scan")
	}
	if shallow == "true" {
		j.note = "the clone is shallow: secrets in commits that it does not have were not found"
	}
	return nil
}

// parseHistory keeps the oldest place of every secret.
func (j *job) parseHistory(leaks []gitleak, prefix string) {
	slices.SortStableFunc(leaks, func(a, b gitleak) int {
		return cmp.Or(cmp.Compare(a.Date, b.Date), cmp.Compare(a.File, b.File), cmp.Compare(a.StartLine, b.StartLine), cmp.Compare(a.Commit, b.Commit))
	})
	seen := map[[2]string]bool{}
	for _, l := range leaks {
		file, below := strings.CutPrefix(slashPath(l.File), prefix)
		key := [2]string{l.RuleID, l.Secret}
		if !below || seen[key] || j.exclude.match(file) {
			continue
		}
		seen[key] = true
		f := secretFinding(l, file)
		f.Title = "Secret in git history: " + strings.ReplaceAll(l.RuleID, "-", " ")
		f.Description = strings.TrimSpace(f.Description + " It is no longer in the code, but everyone with a copy of the repository can read it in this commit.")
		f.Remediation = "Revoke or rotate the credential. Then ignore this issue: the secret stays in the history, but is worthless. Rewriting the history does not help on its own, because copies of the repository keep it."
		f.Location.Commit = l.Commit
		j.findings = append(j.findings, f)
		j.keepSecret(l.Secret)
	}
}

// git runs a short git command in the target and returns its output.
func (j *job) git(ctx context.Context, args ...string) (string, error) {
	bin, err := exec.LookPath("git")
	if err != nil {
		return "", errors.New("git is not installed")
	}
	g := *j
	g.bin = bin
	out, err := g.exec(ctx, historyGitEnv(), append([]string{"-C", j.opts.Target}, args...)...)
	if err != nil {
		return "", err
	}
	if out.code != 0 {
		return "", j.failExit(out)
	}
	b, err := os.ReadFile(out.stdout)
	return string(bytes.TrimRight(b, "\r\n")), err
}

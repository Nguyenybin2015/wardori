package forge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/fix"
	"github.com/Nguyenybin2015/wardori/internal/gitsafe"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

const gitTimeout = 5 * time.Minute

// OpenFixPR applies p on top of the remote branch base and opens a pull request
// against origin. It works in a temporary worktree, so the user's files, index
// and branches stay as they are. The branch name is derived from the plan: if
// it already exists on the remote it is left alone and only its pull request is
// looked up: none is opened, since nothing was verified in this run.
//
// If some upgrades fail the pull request holds the others: then both the URL
// and an error are returned.
func OpenFixPR(ctx context.Context, dir, base, token string, p fix.Plan, body string) (string, error) {
	return OpenVerifiedFixPR(ctx, dir, base, token, p, body, FixGateOptions{})
}

// OpenVerifiedFixPR runs the mandatory Gate 4 verification gate before pushing
// and opening a pull request against origin.
func OpenVerifiedFixPR(ctx context.Context, dir, base, token string, p fix.Plan, body string, gate FixGateOptions) (string, error) {
	return openVerifiedFixPR(ctx, dir, base, token, p, body, New, gate)
}

func openFixPR(ctx context.Context, dir, base, token string, p fix.Plan, body string,
	newClient func(Repo, string) (*Client, error)) (prURL string, err error) {
	return openVerifiedFixPR(ctx, dir, base, token, p, body, newClient, FixGateOptions{})
}

func openVerifiedFixPR(ctx context.Context, dir, base, token string, p fix.Plan, body string,
	newClient func(Repo, string) (*Client, error), gate FixGateOptions) (prURL string, err error) {
	r, err := newFixRepo(ctx, dir, base, token, p, newClient, gate)
	if err != nil {
		return "", err
	}
	branch := branchName(base, p)
	baseSHA, tip, err := r.heads(ctx, branch)
	if err != nil {
		return "", err
	}
	if tip != "" {
		if existing, findErr := r.client.findPR(ctx, branch, base); findErr != nil || existing != "" {
			return existing, findErr
		}
		return "", unverifiedBranch(branch)
	}
	if err := r.checkRateLimit(ctx); err != nil {
		return "", err
	}
	title, failed, evidenceBlock, err := r.push(ctx, baseSHA, branch, "", p, "")
	if title == "" {
		return "", err
	}
	prURL, prErr := r.client.CreatePR(ctx, PR{Title: title, Body: withEvidence(withFailed(body, failed), evidenceBlock), Head: branch, Base: base})
	return prURL, errors.Join(prErr, err)
}

// unverifiedBranch refuses to open or edit a pull request for a branch that an
// earlier run left behind: there is no evidence for it from this run.
func unverifiedBranch(branch string) error {
	return fmt.Errorf("UNVERIFIED (recovery): branch %s is already on origin and nothing was verified in this run, so its pull request is not opened or edited; delete the branch and run again", branch)
}

// fixRepo is the clone that a fix is made from, and the forge it came from.
type fixRepo struct {
	git     *git
	client  *Client
	repo    Repo
	base    string
	baseRef string
	gate    FixGateOptions
}

func newFixRepo(ctx context.Context, dir, base, token string, p fix.Plan, newClient func(Repo, string) (*Client, error), gate FixGateOptions) (*fixRepo, error) {
	if len(p.Upgrades) == 0 {
		return nil, errors.New("nothing to upgrade automatically")
	}
	g := &git{dir: dir}
	remote, err := g.run(ctx, "config", "--get", "remote.origin.url")
	if err != nil {
		return nil, fmt.Errorf("no remote named origin: %w", err)
	}
	repo, err := ParseRemote(remote)
	if err != nil {
		return nil, err
	}
	client, err := newClient(repo, token)
	if err != nil {
		return nil, err
	}
	g.authenticate(remote, repo, token)
	r := &fixRepo{git: g, client: client, repo: repo, base: base, baseRef: "refs/heads/" + base, gate: gate}
	if _, err := g.run(ctx, "check-ref-format", r.baseRef); err != nil {
		return nil, fmt.Errorf("invalid base branch %q", base)
	}
	return r, nil
}

func (r *fixRepo) checkRateLimit(ctx context.Context) error {
	limiter := r.gate.RateLimiter
	if limiter == nil {
		limiter = r.client
	}
	prefix := r.gate.BranchPrefix
	if strings.TrimSpace(prefix) == "" {
		prefix = DefaultFixBranchPrefix
	}
	decision, err := limiter.Check(ctx, r.repo, prefix)
	if err != nil {
		return fmt.Errorf("check weekly fix PR rate limit: %w", err)
	}
	if !decision.Allowed {
		return &RateLimitError{Decision: decision}
	}
	return nil
}

// heads returns the commits of the base branch and of branch on the remote.
// The latter is empty when there is no such branch.
func (r *fixRepo) heads(ctx context.Context, branch string) (baseSHA, tip string, err error) {
	branchRef := "refs/heads/" + branch
	refs, err := r.git.runNetwork(ctx, "ls-remote", "origin", r.baseRef, branchRef)
	if err != nil {
		return "", "", err
	}
	for line := range strings.Lines(refs) {
		sha, ref, _ := strings.Cut(strings.TrimSpace(line), "\t")
		switch ref {
		case r.baseRef:
			baseSHA = sha
		case branchRef:
			tip = sha
		}
	}
	if baseSHA == "" {
		return "", "", fmt.Errorf("branch %q does not exist on origin", r.base)
	}
	return baseSHA, tip, nil
}

func (r *fixRepo) fetch(ctx context.Context, refs ...string) error {
	_, err := r.git.runNetwork(ctx, append([]string{"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "origin"}, refs...)...)
	return err
}

// push runs the mandatory Gate 4 verification transaction on top of baseSHA and
// pushes the commit to branch only if verification returns VERIFIED, if branch
// still is at lease (empty: does not exist). With a plan hash the commit gets
// a trailer that UpdateFixPR recognises. The title is empty when nothing was
// pushed; otherwise err can still hold the upgrades that failed.
func (r *fixRepo) push(ctx context.Context, baseSHA, branch, lease string, p fix.Plan, plan string) (title string, failed []fix.Upgrade, evidenceBlock string, err error) {
	g, branchRef := r.git, "refs/heads/"+branch
	if err := r.fetch(ctx, r.baseRef); err != nil {
		return "", nil, "", err
	}
	prefix, err := g.run(ctx, "rev-parse", "--show-prefix")
	if err != nil {
		return "", nil, "", err
	}
	tmp, err := os.MkdirTemp("", "wardori-fix-")
	if err != nil {
		return "", nil, "", err
	}
	tree := filepath.Join(tmp, "tree")
	defer func() {
		// Also clean up when ctx has been cancelled.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_, rmErr := g.run(ctx, "worktree", "remove", "--force", tree)
		if osErr := removeTempTree(tmp); osErr != nil {
			err = errors.Join(err, osErr)
		}
		if rmErr != nil {
			// Drops the registration now that the directory is gone. Fails
			// harmlessly if the worktree was never added.
			_, _ = g.run(ctx, "worktree", "remove", "--force", tree)
		}
	}()
	if _, err := g.run(ctx, "worktree", "add", "--quiet", "--detach", tree, baseSHA); err != nil {
		return "", nil, "", err
	}

	wt := &git{dir: filepath.Join(tree, filepath.FromSlash(prefix)), authConfig: g.authConfig, secrets: g.secrets}
	buildCmd, testCmd, polErr := resolveGateCommands(wt.dir, tree, r.gate)
	if polErr != nil {
		return "", nil, "", fmt.Errorf("UNVERIFIED (policy): %w", polErr)
	}
	res, applyErr := fix.ApplyVerifiedFix(ctx, wt.dir, p, baseSHA, fix.VerifiedFixOptions{
		BuildCommand: buildCmd,
		TestCommand:  testCmd,
		Timeout:      r.gate.Timeout,
		Rescan:       r.gate.Rescan,
	})
	if res.Status != fix.GateVerified || len(res.ChangedFiles) == 0 {
		if applyErr == nil {
			applyErr = fmt.Errorf("UNVERIFIED (%s): verification gate did not pass", res.FailurePhase)
		} else {
			applyErr = fmt.Errorf("UNVERIFIED (%s): %w", res.FailurePhase, applyErr)
		}
		return "", nil, "", applyErr
	}
	failed = fix.Failed(applyErr)
	applied := slices.DeleteFunc(slices.Clone(p.Upgrades), func(u fix.Upgrade) bool {
		return slices.ContainsFunc(failed, func(f fix.Upgrade) bool { return reflect.DeepEqual(u, f) })
	})
	ev := RemediationEvidence{
		Status:          res.Status,
		Fixes:           applied,
		Relock:          res.Relock,
		Build:           res.Build,
		Test:            res.Test,
		CoverageReceipt: res.CoverageReceipt,
		RatePolicy:      RatePolicyText,
	}
	evidenceBlock, evErr := ev.MarkdownJSON()
	if evErr != nil {
		return "", nil, "", fmt.Errorf("UNVERIFIED (evidence): %w", evErr)
	}

	if _, err := wt.run(ctx, append([]string{"add", "--"}, res.ChangedFiles...)...); err != nil {
		return "", nil, "", err
	}
	title, message := commitMessage(applied)
	if plan != "" {
		sum, err := wt.run(ctx, "write-tree")
		if err != nil {
			return "", nil, "", err
		}
		message += "\n" + fixTrailer + plan + " " + sum
	}
	if err := wt.identify(ctx); err != nil {
		return "", nil, "", err
	}
	if _, err := wt.run(ctx, "commit", "--quiet", "--no-verify", "--no-gpg-sign", "-m", message); err != nil {
		return "", nil, "", err
	}
	// The lease makes the push fail if the branch has appeared or moved since.
	if _, err := wt.runNetwork(ctx, "push", "--quiet", "--no-verify", "--force-with-lease="+branchRef+":"+lease, "origin", "HEAD:"+branchRef); err != nil {
		return "", nil, "", errors.Join(err, applyErr)
	}
	return title, failed, evidenceBlock, applyErr
}

// resolveGateCommands resolves build_cmd and test_cmd from explicit trusted
// overrides or from the .wardori.yml checked out at the remote base commit.
// It never uses uncommitted working-tree policy or falls back to verify_cmd.
func resolveGateCommands(wtDir, treeRoot string, gate FixGateOptions) (buildCmd, testCmd string, err error) {
	buildCmd = strings.TrimSpace(gate.BuildCommand)
	testCmd = strings.TrimSpace(gate.TestCommand)
	if buildCmd != "" && testCmd != "" {
		return buildCmd, testCmd, nil
	}
	loadFrom := func(dir string) (*policy.Policy, bool, error) {
		if _, statErr := os.Lstat(filepath.Join(dir, policy.FileName)); errors.Is(statErr, os.ErrNotExist) {
			if _, yamlErr := os.Lstat(filepath.Join(dir, ".wardori.yaml")); yamlErr == nil {
				pol, err := policy.Load(dir)
				return pol, true, err
			}
			return nil, false, nil
		}
		pol, err := policy.Load(dir)
		return pol, true, err
	}
	pol, found, err := loadFrom(wtDir)
	if err != nil {
		return "", "", err
	}
	if !found && wtDir != treeRoot {
		pol, _, err = loadFrom(treeRoot)
		if err != nil {
			return "", "", err
		}
	}
	if pol != nil {
		if buildCmd == "" {
			buildCmd = strings.TrimSpace(pol.BuildCmd)
		}
		if testCmd == "" {
			testCmd = strings.TrimSpace(pol.TestCmd)
		}
	}
	return buildCmd, testCmd, nil
}

func withEvidence(body, evidenceBlock string) string {
	if strings.TrimSpace(evidenceBlock) == "" {
		return body
	}
	if strings.TrimSpace(body) == "" {
		return evidenceBlock
	}
	return strings.TrimRight(body, "\n") + "\n\n" + evidenceBlock
}

func withFailed(body string, failed []fix.Upgrade) string {
	if len(failed) == 0 {
		return body
	}
	return body + "\n\nThese upgrades could not be applied automatically:\n\n" + upgradeList(failed)
}

func branchName(base string, p fix.Plan) string {
	baseKey, _ := json.Marshal(base)
	return "wardori/fix-" + shortHash(append([]string{string(baseKey)}, planKeys(p)...))
}

func planKeys(p fix.Plan) []string {
	keys := make([]string, len(p.Upgrades))
	for i, u := range p.Upgrades {
		key, _ := json.Marshal([]string{u.Ecosystem, u.File, u.Name, u.From, u.To})
		keys[i] = string(key)
	}
	slices.Sort(keys)
	return keys
}

func shortHash(parts []string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:6])
}

var textEscaper = strings.NewReplacer("\\", "\\\\", "@", "@\u200b", "#", "#\u200b", "[", "\\[", "]", "\\]", "!", "\\!", "<", "&lt;", ">", "&gt;", "`", "", "|", "\\|")

func sanitizeText(s string) string {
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
	return textEscaper.Replace(b.String())
}

func commitMessage(ups []fix.Upgrade) (title, message string) {
	title = fmt.Sprintf("fix(deps): upgrade %d vulnerable packages", len(ups))
	if len(ups) == 1 {
		title = fmt.Sprintf("fix(deps): upgrade %s to %s", sanitizeText(ups[0].Name), sanitizeText(ups[0].To))
		if len(title) > 72 {
			title = "fix(deps): upgrade a vulnerable package"
		}
	}
	return title, title + "\n\n" + upgradeList(ups)
}

func upgradeList(ups []fix.Upgrade) string {
	var b strings.Builder
	for _, u := range ups {
		fmt.Fprintf(&b, "- %s %s -> %s in %s", sanitizeText(u.Name), sanitizeText(u.From), sanitizeText(u.To), sanitizeText(u.File))
		if len(u.Fixes) > 0 {
			fixes := make([]string, len(u.Fixes))
			for i, f := range u.Fixes {
				fixes[i] = sanitizeText(f)
			}
			fmt.Fprintf(&b, " (%s)", strings.Join(fixes, ", "))
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// git runs git commands in dir.
type git struct {
	dir        string
	config     [][2]string // non-secret local configuration
	authConfig [][2]string // extra configuration used only for network commands
	secrets    []string    // removed from errors
}

// authenticate makes git send token to the host of repo (and normalized
// www.github.com when origin uses it), and to no other. The token travels in
// the environment of network commands only, because other users can read argv
// and local git filters/smudge commands must never see credentials.
func (g *git) authenticate(remote string, repo Repo, token string) {
	u, err := url.Parse(strings.TrimSpace(remote))
	if err != nil || u.Scheme != "https" {
		return // ssh uses the user's keys
	}
	remoteHost := strings.ToLower(u.Host)
	if u.Port() == "443" {
		remoteHost = strings.ToLower(u.Hostname())
	}
	hosts := []string{repo.Host}
	if remoteHost != repo.Host && hostRE.MatchString(remoteHost) && repo.Host == "github.com" && remoteHost == "www.github.com" {
		hosts = append(hosts, remoteHost)
	}
	user := "x-access-token"
	if repo.Provider == GitLab {
		user = "oauth2"
	}
	token = strings.TrimSpace(token)
	basic := base64.StdEncoding.EncodeToString([]byte(user + ":" + token))
	for _, h := range hosts {
		key := "http.https://" + h + "/.extraHeader"
		g.authConfig = append(g.authConfig,
			[2]string{key, ""}, // forget the header that actions/checkout leaves behind
			[2]string{key, "Authorization: Basic " + basic},
		)
	}
	g.authConfig = append(g.authConfig,
		[2]string{"http.followRedirects", "false"}, // curl would repeat the header elsewhere
		[2]string{"credential.helper", ""},
	)
	g.secrets = append(g.secrets,
		token,
		basic,
		url.QueryEscape(token),
		url.PathEscape(token),
		base64.StdEncoding.EncodeToString([]byte(token)),
	)
}

// identify supplies an author when the user has not configured one.
func (g *git) identify(ctx context.Context) error {
	for key, fallback := range map[string]string{"user.name": "Wardori", "user.email": "wardori@localhost"} {
		value, err := g.run(ctx, "config", "--default", "", "--get", key)
		if err != nil {
			return err
		}
		if value == "" {
			g.config = append(g.config, [2]string{key, fallback})
		}
	}
	return nil
}

// keptGitEnv are the only GIT_ variables passed on: others, for example those
// set while a hook runs, would redirect git to another repository or index.
var keptGitEnv = []string{"GIT_SSH", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT", "GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "GIT_EXEC_PATH",
	"GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM"}

var urlUserRE = regexp.MustCompile(`://[^/@\s]+@`)

var allowedGitEnv = []string{
	"PATH", "HOME", "USER", "LOGNAME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
	"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "HOMEDRIVE", "HOMEPATH", "SYSTEMDRIVE", "PROGRAMFILES", "PROGRAMDATA",
	"TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "TZ", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
	"SSH_AUTH_SOCK", "SSH_AGENT_PID",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
}

func removeTempTree(dir string) error {
	if os.RemoveAll(dir) == nil {
		return nil
	}
	_ = filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if d == nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(name, 0o700)
		} else {
			_ = os.Chmod(name, 0o600)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

func (g *git) run(ctx context.Context, args ...string) (string, error) {
	return g.exec(ctx, false, args...)
}

func (g *git) runNetwork(ctx context.Context, args ...string) (string, error) {
	return g.exec(ctx, true, args...)
}

func (g *git) exec(ctx context.Context, withAuth bool, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	if err := gitsafe.Check(g.dir); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = g.dir
	cmd.WaitDelay = 5 * time.Second
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if slices.Contains(keptGitEnv, key) || slices.Contains(allowedGitEnv, strings.ToUpper(key)) {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	config := [][2]string{{"core.hooksPath", os.DevNull}, {"core.fsmonitor", "false"}, {"safe.bareRepository", "explicit"}}
	config = append(config, g.config...)
	if withAuth {
		config = append(config, g.authConfig...)
	}
	cmd.Env = append(cmd.Env, "GIT_TERMINAL_PROMPT=0", "GIT_LITERAL_PATHSPECS=1", "GIT_LFS_SKIP_SMUDGE=1", "LC_ALL=C", fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(config)))
	for i, kv := range config {
		cmd.Env = append(cmd.Env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, kv[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, kv[1]))
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		msg := urlUserRE.ReplaceAllString(strings.TrimSpace(stderr.String()), "://")
		for _, s := range g.secrets {
			if s != "" {
				msg = strings.ReplaceAll(msg, s, "***")
			}
		}
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, truncate(msg, 2000))
	}
	return strings.TrimRight(stdout.String(), "\r\n"), nil
}

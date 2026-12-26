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
)

const gitTimeout = 5 * time.Minute

// OpenFixPR applies p on top of the remote branch base and opens a pull request
// against origin. It works in a temporary worktree, so the user's files, index
// and branches stay as they are. The branch name is derived from the plan: if
// it already exists on the remote it is left alone and only its pull request is
// looked up or opened.
//
// If some upgrades fail the pull request holds the others: then both the URL
// and an error are returned.
func OpenFixPR(ctx context.Context, dir, base, token string, p fix.Plan, body string) (string, error) {
	return openFixPR(ctx, dir, base, token, p, body, New)
}

func openFixPR(ctx context.Context, dir, base, token string, p fix.Plan, body string,
	newClient func(Repo, string) (*Client, error)) (prURL string, err error) {
	if len(p.Upgrades) == 0 {
		return "", errors.New("nothing to upgrade automatically")
	}
	g := &git{dir: dir}
	remote, err := g.run(ctx, "config", "--get", "remote.origin.url")
	if err != nil {
		return "", fmt.Errorf("no remote named origin: %w", err)
	}
	repo, err := ParseRemote(remote)
	if err != nil {
		return "", err
	}
	client, err := newClient(repo, token)
	if err != nil {
		return "", err
	}
	g.authenticate(remote, repo, token)

	baseRef, branch := "refs/heads/"+base, branchName(base, p)
	branchRef := "refs/heads/" + branch
	if _, err := g.run(ctx, "check-ref-format", baseRef); err != nil {
		return "", fmt.Errorf("invalid base branch %q", base)
	}
	refs, err := g.runNetwork(ctx, "ls-remote", "origin", baseRef, branchRef)
	if err != nil {
		return "", err
	}
	baseSHA, exists := "", false
	for line := range strings.Lines(refs) {
		sha, ref, _ := strings.Cut(strings.TrimSpace(line), "\t")
		switch ref {
		case baseRef:
			baseSHA = sha
		case branchRef:
			exists = true
		}
	}
	if baseSHA == "" {
		return "", fmt.Errorf("branch %q does not exist on origin", base)
	}
	if exists {
		title, _ := commitMessage(p.Upgrades)
		return client.CreatePR(ctx, PR{Title: title, Body: body, Head: branch, Base: base})
	}

	if _, err := g.runNetwork(ctx, "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "origin", baseRef); err != nil {
		return "", err
	}
	prefix, err := g.run(ctx, "rev-parse", "--show-prefix")
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "wardori-fix-")
	if err != nil {
		return "", err
	}
	tree := filepath.Join(tmp, "tree")
	defer func() {
		// Also clean up when ctx has been cancelled.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_, rmErr := g.run(ctx, "worktree", "remove", "--force", tree)
		if osErr := os.RemoveAll(tmp); osErr != nil {
			err = errors.Join(err, osErr)
		}
		if rmErr != nil {
			// Drops the registration now that the directory is gone. Fails
			// harmlessly if the worktree was never added.
			_, _ = g.run(ctx, "worktree", "remove", "--force", tree)
		}
	}()
	if _, err := g.run(ctx, "worktree", "add", "--quiet", "--detach", tree, baseSHA); err != nil {
		return "", err
	}

	wt := &git{dir: filepath.Join(tree, filepath.FromSlash(prefix)), authConfig: g.authConfig, secrets: g.secrets}
	changed, applyErr := fix.Apply(ctx, wt.dir, p)
	if len(changed) == 0 {
		return "", errors.Join(errors.New("no file changed"), applyErr)
	}
	failed := fix.Failed(applyErr)
	applied := slices.DeleteFunc(slices.Clone(p.Upgrades), func(u fix.Upgrade) bool {
		return slices.ContainsFunc(failed, func(f fix.Upgrade) bool { return reflect.DeepEqual(u, f) })
	})
	if len(failed) > 0 {
		body += "\n\nThese upgrades could not be applied automatically:\n\n" + upgradeList(failed)
	}
	if _, err := wt.run(ctx, append([]string{"add", "--"}, changed...)...); err != nil {
		return "", err
	}
	title, message := commitMessage(applied)
	if err := wt.identify(ctx); err != nil {
		return "", err
	}
	if _, err := wt.run(ctx, "commit", "--quiet", "--no-verify", "--no-gpg-sign", "-m", message); err != nil {
		return "", err
	}
	// The empty lease makes the push fail if the branch has appeared since.
	if _, err := wt.runNetwork(ctx, "push", "--quiet", "--no-verify", "--force-with-lease="+branchRef+":", "origin", "HEAD:"+branchRef); err != nil {
		return "", errors.Join(err, applyErr)
	}
	prURL, err = client.CreatePR(ctx, PR{Title: title, Body: body, Head: branch, Base: base})
	return prURL, errors.Join(err, applyErr)
}

func branchName(base string, p fix.Plan) string {
	keys := make([]string, len(p.Upgrades))
	for i, u := range p.Upgrades {
		key, _ := json.Marshal([]string{u.Ecosystem, u.File, u.Name, u.From, u.To})
		keys[i] = string(key)
	}
	slices.Sort(keys)
	baseKey, _ := json.Marshal(base)
	parts := append([]string{string(baseKey)}, keys...)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return "wardori/fix-" + hex.EncodeToString(sum[:6])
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
	"PATH", "HOME", "USER", "LOGNAME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "COMSPEC", "PATHEXT",
	"TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "TZ", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
	"SSH_AUTH_SOCK", "SSH_AGENT_PID",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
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
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = g.dir
	cmd.WaitDelay = 5 * time.Second
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if slices.Contains(keptGitEnv, key) || slices.Contains(allowedGitEnv, strings.ToUpper(key)) {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	config := [][2]string{{"core.hooksPath", os.DevNull}, {"core.fsmonitor", "false"}}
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

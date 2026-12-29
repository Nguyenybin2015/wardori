package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	cloneTimeout = 10 * time.Minute
	maxRepoSize  = 2 << 30
)

var (
	hostPattern   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	branchPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./#+=@,-]*$`)
	gitVersionRe  = regexp.MustCompile(`git version (\d+)\.(\d+)`)
	authHeaderRe  = regexp.MustCompile(`(?i)(authorization\s*:\s*(?:basic|bearer)\s+)\S+`)

	gitVersionCache sync.Map // resolved git path -> error (nil when >= 2.37)
)

func validURLPort(u *url.URL) bool {
	p := u.Port()
	if p == "" {
		return !strings.HasSuffix(u.Host, ":")
	}
	if p[0] == '0' {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func looksLikeNumericHost(host string) bool {
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if lbl == "" {
			return true
		}
	}
	last := labels[len(labels)-1]
	allDigits := true
	for i := range len(last) {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	if len(last) >= 3 && last[0] == '0' && (last[1] == 'x' || last[1] == 'X') {
		for i := 2; i < len(last); i++ {
			c := last[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	return false
}

func validateHost(u *url.URL, allowPrivate bool) error {
	if !validURLPort(u) {
		return errors.New("invalid port")
	}
	host := strings.ToLower(u.Hostname())
	ip, err := netip.ParseAddr(host)
	if err == nil {
		if ip.Zone() != "" {
			return errors.New("invalid host")
		}
		if !allowPrivate && !publicAddr(ip) {
			return errors.New("the host is not on the public internet")
		}
		return nil
	}
	if !hostPattern.MatchString(host) || strings.Contains(host, "..") || looksLikeNumericHost(host) {
		return errors.New("invalid host")
	}
	if !allowPrivate && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return errors.New("the host is not on the public internet")
	}
	return nil
}

func canonicalHTTPSHost(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return ""
	}
	u, err := url.Parse("https://" + hostport)
	if err != nil {
		return strings.ToLower(hostport)
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" && p != "443" {
		return host + ":" + p
	}
	return host
}

func gitSupportsResolve(ctx context.Context) error {
	bin, err := exec.LookPath("git")
	if err != nil {
		return fail(0, "git is not installed on the server")
	}
	if v, ok := gitVersionCache.Load(bin); ok {
		if v == nil {
			return nil
		}
		return v.(error)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "--version").Output()
	if err != nil {
		return fail(0, "could not determine git version")
	}
	m := gitVersionRe.FindSubmatch(out)
	if m == nil {
		return fail(0, "could not determine git version")
	}
	major, _ := strconv.Atoi(string(m[1]))
	minor, _ := strconv.Atoi(string(m[2]))
	var res error
	if major < 2 || (major == 2 && minor < 37) {
		res = fail(0, "git 2.37 or newer is required to clone repositories safely")
	}
	gitVersionCache.Store(bin, res)
	return res
}

func scrubGitError(msg, token string) string {
	msg = authHeaderRe.ReplaceAllString(msg, "${1}***")
	if token != "" {
		for _, secret := range []string{
			base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token)),
			base64.StdEncoding.EncodeToString([]byte(":" + token)),
			base64.StdEncoding.EncodeToString([]byte(token)),
			url.QueryEscape(token),
			token,
		} {
			if secret != "" {
				msg = strings.ReplaceAll(msg, secret, "***")
			}
		}
	}
	return msg
}

// Ranges that are not covered by the netip predicates but do not lead to the public internet either.
var reservedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT, also used by cloud metadata services
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("168.63.129.16/32"), // Azure platform services
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"), // embeds an IPv4 address, like the next ones
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 and 6to4 can embed a private IPv4 address
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsGlobalUnicast() || ip.IsPrivate() { // the former excludes loopback, link-local, multicast
		return false
	}
	for _, n := range reservedNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

func allowPrivateGit() bool { return os.Getenv("WARDORI_ALLOW_PRIVATE_GIT") == "1" }

// parseRepoURL checks everything about a repository URL that needs no DNS lookup.
func parseRepoURL(raw string) (*url.URL, error) {
	bad := func(why string) (*url.URL, error) {
		return nil, fail(http.StatusBadRequest, "invalid repository URL: %s", why)
	}
	raw = strings.TrimSpace(raw)
	if len(raw) > 500 || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == '\\' || r > unicode.MaxASCII }) {
		return bad("unexpected characters or too long")
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return bad("cannot be parsed")
	case u.Scheme != "https":
		return bad("only https:// is supported")
	case u.User != nil:
		return bad("it must not contain credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return bad("it must not contain a query or fragment")
	case strings.Trim(u.Path, "/") == "":
		return bad("the repository path is missing")
	case strings.ContainsFunc(u.Path, unicode.IsControl):
		return bad("unexpected characters or too long")
	}
	u.Host = strings.ToLower(u.Host)
	if err := validateHost(u, allowPrivateGit()); err != nil {
		return bad(err.Error())
	}
	return u, nil
}

// repoKey normalises a repository URL so that spelling variants compare equal.
func repoKey(u *url.URL) string {
	host := u.Hostname()
	if p := u.Port(); p != "" && p != "443" {
		host += ":" + p
	}
	return strings.ToLower(host + "/" + strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git"))
}

func validBranch(b string) bool {
	return b == "" || len(b) <= 200 && branchPattern.MatchString(b) && !strings.Contains(b, "..") &&
		!strings.Contains(b, "@{") && !strings.Contains(b, "//") && !strings.HasSuffix(b, "/") && !strings.HasSuffix(b, ".lock")
}

// resolvePublic returns the addresses of a host, or an error if any of them is not public.
func resolvePublic(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, fail(0, "cannot resolve the repository host")
	}
	for _, ip := range ips {
		if !publicAddr(ip) {
			return nil, fail(0, "the repository host is not on the public internet")
		}
	}
	return ips, nil
}

func (s *server) usesGitToken(org string, u *url.URL) bool {
	return s.cfg.GitToken != "" && s.cfg.GitTokenHost != "" && org == s.cfg.GitTokenOrg &&
		canonicalHTTPSHost(u.Host) == canonicalHTTPSHost(s.cfg.GitTokenHost)
}

// gitEnv is the complete environment of git: nothing is inherited that could
// change its behaviour, and the token never shows up in argv.
func (s *server) gitEnv(ctx context.Context, u *url.URL, org, home string) ([]string, error) {
	conf := [][2]string{
		{"core.hooksPath", os.DevNull},
		{"core.symlinks", "false"}, // a link to a host file must not be followed by scanners
		{"credential.helper", ""},
		{"http.followRedirects", "false"}, // could lead to a private address
		{"http.lowSpeedLimit", "1000"},
		{"http.lowSpeedTime", "60"},
	}
	if !allowPrivateGit() {
		if _, err := netip.ParseAddr(u.Hostname()); err != nil {
			if err := gitSupportsResolve(ctx); err != nil {
				return nil, err
			}
		}
		ips, err := resolvePublic(ctx, u.Hostname())
		if err != nil {
			return nil, err
		}
		// Pin the checked addresses: a second lookup by git could give a different answer.
		addrs := make([]string, len(ips))
		for i, ip := range ips {
			if addrs[i] = ip.Unmap().String(); ip.Unmap().Is6() {
				addrs[i] = "[" + addrs[i] + "]"
			}
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		if _, err := netip.ParseAddr(u.Hostname()); err != nil {
			conf = append(conf, [2]string{"http.curloptResolve", u.Hostname() + ":" + port + ":" + strings.Join(addrs, ",")})
		}
	}
	// Other tenants must not be able to read private repositories through this token.
	if s.usesGitToken(org, u) {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + s.cfg.GitToken))
		conf = append(conf, [2]string{"http.https://" + canonicalHTTPSHost(u.Host) + "/.extraHeader", "Authorization: Basic " + basic})
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=https", "GIT_LFS_SKIP_SMUDGE=1",
		fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(conf)),
	}
	for i, kv := range conf {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, kv[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, kv[1]))
	}
	if ca := os.Getenv("GIT_SSL_CAINFO"); ca != "" { // private certificate authorities
		env = append(env, "GIT_SSL_CAINFO="+ca)
	}
	if runtime.GOOS == "windows" {
		for _, k := range []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "SYSTEMDRIVE"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
	}
	return env, nil
}

// clone fetches one commit of the repository into dir and returns its branch and
// hash. With history it tries to fetch the earlier commits of the branch as well.
func (s *server) clone(ctx context.Context, org, rawURL, branch, home, dir string, history bool) (gotBranch, commit string, err error) {
	u, err := parseRepoURL(rawURL)
	if err != nil {
		return "", "", err
	}
	if !validBranch(branch) {
		return "", "", fail(0, "invalid branch name")
	}
	ctx, cancel := context.WithTimeoutCause(ctx, cloneTimeout, errors.New("git clone took too long"))
	defer cancel()
	env, err := s.gitEnv(ctx, u, org, home)
	if err != nil {
		return "", "", err
	}

	args := []string{"clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules", "--template="}
	if branch != "" {
		args = append(args, "--branch", branch)
	}
	if err = s.fetch(ctx, env, home, dir, append(args, "--", u.String(), dir)...); err != nil {
		return "", "", err
	}
	if commit, err = s.git(ctx, env, dir, "rev-parse", "HEAD"); err != nil {
		return "", "", err
	}
	if gotBranch, err = s.git(ctx, env, dir, "rev-parse", "--abbrev-ref", "HEAD"); err != nil {
		return "", "", err
	}
	if history {
		if err := s.fetchHistory(ctx, env, dir); err != nil {
			// The scan goes on, and its report says that the history is missing.
			s.log.Warn("fetching the history of a repository failed", "org", org, "err", err)
		}
	}
	return gotBranch, commit, nil
}

func (s *server) fetchHistory(ctx context.Context, env []string, dir string) error {
	shallow, err := s.git(ctx, env, dir, "rev-parse", "--is-shallow-repository")
	if err != nil || shallow == "false" {
		return err
	}
	err = s.fetch(ctx, env, dir, dir, "fetch", "--quiet", "--unshallow", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance", "origin")
	if err != nil { // a git that was stopped leaves what it had received
		packs := filepath.Join(dir, ".git", "objects", "pack")
		entries, _ := os.ReadDir(packs)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "tmp_") {
				os.Remove(filepath.Join(packs, e.Name()))
			}
		}
	}
	return err
}

// fetch runs git in cwd, and stops it when dir gets too large.
func (s *server) fetch(ctx context.Context, env []string, cwd, dir string, args ...string) error {
	ctx, tooBig := context.WithCancelCause(ctx)
	var watch sync.WaitGroup
	defer watch.Wait()
	defer tooBig(nil)
	watch.Go(func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if dirSize(dir) > maxRepoSize {
					tooBig(errors.New("the repository is too large"))
					return
				}
			}
		}
	})
	if _, err := s.git(ctx, env, cwd, args...); err != nil {
		return err
	}
	if dirSize(dir) > maxRepoSize {
		return fail(0, "the repository is too large")
	}
	return nil
}

func (s *server) git(ctx context.Context, env []string, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env, cmd.Dir, cmd.WaitDelay = env, dir, 5*time.Second
	killGroup(cmd)
	stderr := &tail{}
	cmd.Stderr = stderr
	out, err := cmd.Output()
	if err == nil {
		return strings.TrimSpace(string(out)), nil
	}
	if ctx.Err() != nil {
		return "", fail(0, "%s", context.Cause(ctx))
	}
	if errors.Is(err, exec.ErrNotFound) {
		return "", fail(0, "git is not installed on the server")
	}
	msg := scrubGitError(strings.TrimSpace(string(stderr.b)), s.cfg.GitToken)
	return "", fail(0, "git failed: %s", msg[strings.LastIndexByte(msg, '\n')+1:])
}

// tail keeps the end of what is written to it.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	t.b = t.b[max(0, len(t.b)-4096):]
	return len(p), nil
}

func dirSize(dir string) (n int64) {
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil // files come and go while git works
	})
	return n
}

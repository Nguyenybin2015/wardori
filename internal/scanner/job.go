package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

// job is one scanner process and its private temp directory.
type job struct {
	bin     string
	dir     string // 0700
	opts    Options
	exclude globs

	findings []model.Finding
	packages []model.Package
	secrets  map[[32]byte]string
	note     string // shown on a successful run
}

func newJob(bin string, opts Options) (*job, error) {
	dir, err := os.MkdirTemp("", "wardori-scan-")
	if err != nil {
		return nil, err
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return nil, err
	}
	j := &job{bin: bin, dir: dir, opts: opts, exclude: globs(opts.Exclude)}
	for _, d := range []string{"cwd", "tmp"} {
		if err := os.Mkdir(j.path(d), 0o700); err != nil {
			j.close()
			return nil, err
		}
	}
	return j, nil
}

func (j *job) close() { _ = removeTree(j.dir) }

func removeTree(dir string) error {
	if os.RemoveAll(dir) == nil {
		return nil
	}
	clearReadOnly := func() {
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
	}
	clearReadOnly()
	err := os.RemoveAll(dir)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	for i := range 5 {
		time.Sleep(time.Duration(i+1) * 25 * time.Millisecond)
		clearReadOnly()
		if err = os.RemoveAll(dir); err == nil {
			return nil
		}
	}
	return err
}

func (j *job) path(name string) string { return filepath.Join(j.dir, name) }

func (j *job) write(name, content string) (string, error) {
	p := j.path(name)
	return p, os.WriteFile(p, []byte(content), 0o600)
}

type output struct {
	code   int
	stdout string // file
	stderr string // sanitised by callers through errorText before use
}

// Scanners get an allow-listed environment: ours may hold database URLs and
// forge tokens, and SEMGREP_RULES, GITLEAKS_CONFIG or TRIVY_SEVERITY would
// silently change what is found.
var (
	envNames = []string{"PATH", "HOME", "USER", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "HOMEDRIVE", "HOMEPATH", "SYSTEMDRIVE", "PROGRAMDATA",
		"LANG", "LC_ALL", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
		"TRIVY_CACHE_DIR", "TRIVY_DB_REPOSITORY", "TRIVY_JAVA_DB_REPOSITORY", "TRIVY_CHECKS_BUNDLE_REPOSITORY",
		"TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_REGISTRY_TOKEN", "TRIVY_INSECURE", "TRIVY_NON_SSL", "TRIVY_PLATFORM",
		"GRYPE_DB_CACHE_DIR", "GRYPE_DB_UPDATE_URL", "GRYPE_DB_CA_CERT", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"}
	envPrefixes = []string{"GRYPE_REGISTRY_", "SYFT_REGISTRY_"}
	// Registry access, only for images.
	imageEnvPrefixes = []string{"DOCKER_", "CONTAINERD_", "CONTAINER_HOST", "AWS_", "GOOGLE_", "AZURE_"}
)

func environ(all []string, image bool) []string {
	prefixes := envPrefixes
	if image {
		prefixes = slices.Concat(envPrefixes, imageEnvPrefixes)
	}
	var out []string
	for _, kv := range all {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(envNames, strings.ToUpper(name)) ||
			slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
			out = append(out, kv)
		}
	}
	return out
}

func mergeEnv(base, overrides []string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	index := make(map[string]int, len(base)+len(overrides))
	for _, group := range [][]string{base, overrides} {
		for _, kv := range group {
			name, _, _ := strings.Cut(kv, "=")
			key := strings.ToUpper(name)
			if i, ok := index[key]; ok {
				out[i] = kv
			} else {
				index[key] = len(out)
				out = append(out, kv)
			}
		}
	}
	return out
}

// exec runs the scanner. A non-zero exit is not an error here, because
// scanners use it to say that something was found.
func (j *job) exec(ctx context.Context, env []string, args ...string) (output, error) {
	out := output{stdout: j.path("stdout")}
	stdout, err := os.OpenFile(out.stdout, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return out, err
	}
	defer stdout.Close()
	stderr := &tail{max: 64 << 10}

	cmd := exec.CommandContext(ctx, j.bin, args...)
	cmd.Dir = j.path("cwd")
	overrides := append([]string{
		"TMPDIR=" + j.path("tmp"),
		"TMP=" + j.path("tmp"),
		"TEMP=" + j.path("tmp"),
		"NO_COLOR=1",
	}, env...)
	cmd.Env = mergeEnv(environ(os.Environ(), j.opts.TargetType == TargetImage), overrides)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	configureProcess(cmd)
	cmd.WaitDelay = 5 * time.Second

	err = cmd.Run()
	out.stderr = stderr.String()
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.Exited() {
		out.code = exit.ExitCode()
		return out, nil
	}
	if err != nil {
		return out, j.fail(out, err.Error())
	}
	return out, nil
}

// fail builds an error from the end of stderr.
func (j *job) fail(out output, what string) error {
	if text := j.errorText(out.stderr); text != "" {
		what += ": " + text
	}
	return errors.New(what)
}

func (j *job) failExit(out output) error {
	return j.fail(out, fmt.Sprintf("exit status %d", out.code))
}

var (
	ansi     = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)
	control  = regexp.MustCompile(`[\x00-\x08\x0b-\x1f\x7f]`)
	problem  = regexp.MustCompile(`(?i)\b(fatal|error|fail(ed|ure)?|could not|unable|cannot|invalid)\b`)
	logStamp = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\S+\s+`)
)

const maxErrorText = 800

func slashPath(s string) string {
	return strings.ReplaceAll(s, "\\", "/")
}

func hasWindowsDrive(p string) bool {
	return len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && p[2] == '/'
}

func trimTargetPrefix(p, target string) (string, bool) {
	ps := slashPath(p)
	ts := strings.TrimSuffix(slashPath(target), "/")
	if ts == "" {
		return ps, false
	}
	prefix := ts + "/"
	if r, ok := strings.CutPrefix(ps, prefix); ok {
		return r, true
	}
	if hasWindowsDrive(ps) && hasWindowsDrive(prefix) &&
		len(ps) >= len(prefix) && strings.EqualFold(ps[:len(prefix)], prefix) {
		return ps[len(prefix):], true
	}
	return ps, false
}

// errorText reduces stderr to a few safe lines, preferring those that name a problem.
func (j *job) errorText(stderr string) string {
	s := control.ReplaceAllString(ansi.ReplaceAllString(stderr, ""), " ")
	s = strings.ReplaceAll(s, j.dir, "<tmp>")
	if ds := slashPath(j.dir); ds != j.dir {
		s = strings.ReplaceAll(s, ds, "<tmp>")
	}
	if j.opts.TargetType == TargetDirectory {
		s = strings.ReplaceAll(s, j.opts.Target, "<target>")
		ts := slashPath(j.opts.Target)
		if ts != j.opts.Target {
			s = strings.ReplaceAll(s, ts, "<target>")
		}
		// osv-scanner prints paths relative to the file system root.
		if rel := strings.TrimPrefix(ts, "/"); strings.Contains(rel, "/") {
			s = strings.ReplaceAll(s, rel, "<target>")
		}
	}
	s = redact(s)
	var all, bad []string
	for line := range strings.Lines(s) {
		line = strings.TrimSpace(logStamp.ReplaceAllString(line, ""))
		if line == "" || slices.Contains(all, line) {
			continue
		}
		all = append(all, line)
		if problem.MatchString(line) {
			bad = append(bad, line)
		}
	}
	if len(bad) > 0 {
		all = bad
	}
	return truncate(strings.Join(all[max(0, len(all)-5):], "; "), maxErrorText)
}

// decode reads a scanner's JSON report.
func decode(file string, v any) error {
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("scanner wrote no report")
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err := json.NewDecoder(f).Decode(v); err != nil {
		return fmt.Errorf("unexpected scanner output: %w", err)
	}
	return nil
}

// rel makes a path from a scanner relative to the target.
func (j *job) rel(p string) string {
	if j.opts.TargetType == TargetDirectory {
		if r, ok := trimTargetPrefix(p, j.opts.Target); ok {
			p = r
		}
	}
	return strings.TrimPrefix(strings.TrimPrefix(slashPath(p), "./"), "/")
}

var versionRE = regexp.MustCompile(`\d+\.\d+\.\d+`)

func (j *job) version(ctx context.Context, tool string, pinned bool) string {
	if pinned {
		for _, t := range tools.All() {
			if t.Name == tool {
				return t.Version
			}
		}
	}
	arg := "--version"
	if tool == "gitleaks" {
		arg = "version"
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := j.exec(ctx, nil, arg)
	if err != nil {
		return ""
	}
	b, _ := os.ReadFile(out.stdout)
	return versionRE.FindString(string(b) + out.stderr)
}

// tail keeps the last max bytes written to it.
type tail struct {
	max int
	buf []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 2*t.max {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	return strings.ToValidUTF8(string(t.buf[max(0, len(t.buf)-t.max):]), "?")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

func uniq(in []string) []string {
	var out []string
	for _, s := range in {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

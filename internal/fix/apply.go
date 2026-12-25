package fix

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	commandTimeout = 5 * time.Minute
	maxFileSize    = 64 << 20
)

// UpgradeError reports the upgrades that could not be applied. The files they
// touch have been left, or put back, as they were.
type UpgradeError struct {
	Upgrades []Upgrade
	Err      error
}

func (e *UpgradeError) Error() string {
	names := make([]string, len(e.Upgrades))
	for i, u := range e.Upgrades {
		names[i] = fmt.Sprintf("%s %s -> %s", u.Name, u.From, u.To)
	}
	return fmt.Sprintf("%s: upgrade %s: %v", e.Upgrades[0].File, strings.Join(names, ", "), e.Err)
}

func (e *UpgradeError) Unwrap() error { return e.Err }

// Failed lists the upgrades that an error returned by Apply is about.
func Failed(err error) []Upgrade {
	var failed []Upgrade
	switch e := err.(type) {
	case *UpgradeError:
		return e.Upgrades
	case interface{ Unwrap() []error }:
		for _, err := range e.Unwrap() {
			failed = append(failed, Failed(err)...)
		}
	}
	return failed
}

type applier func(ctx context.Context, dir, file string, ups []Upgrade) ([]string, error)

var appliers = map[string]applier{"npm": applyNPM, "go": applyGo, "pypi": applyPyPI}

// Apply performs p.Upgrades below dir and returns the changed files, relative
// to dir. Upgrades of one file are applied together or, if that fails, one by
// one. A failure does not stop the rest: the error joins one UpgradeError per
// failure, and changedFiles is valid even when err is not nil.
func Apply(ctx context.Context, dir string, p Plan) (changedFiles []string, err error) {
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	var errs []error
	fail := func(err error, ups ...Upgrade) { errs = append(errs, &UpgradeError{ups, err}) }

	ups := slices.Clone(p.Upgrades)
	slices.SortStableFunc(ups, compareUpgrades)
	ups = slices.DeleteFunc(ups, func(u Upgrade) bool {
		if automatic(u) {
			return false
		}
		fail(errors.New("not supported automatically"), u)
		return true
	})
	for len(ups) > 0 {
		first := ups[0]
		n := slices.IndexFunc(ups, func(u Upgrade) bool { return u.Ecosystem != first.Ecosystem || u.File != first.File })
		if n < 0 {
			n = len(ups)
		}
		batch := ups[:n]
		ups = ups[n:]

		apply := appliers[first.Ecosystem]
		files, err := apply(ctx, dir, first.File, batch)
		changedFiles = append(changedFiles, files...)
		switch {
		case err == nil:
		case len(batch) == 1 || ctx.Err() != nil:
			fail(err, batch...)
		default:
			for _, u := range batch {
				files, err := apply(ctx, dir, u.File, []Upgrade{u})
				changedFiles = append(changedFiles, files...)
				if err != nil {
					fail(err, u)
				}
			}
		}
	}
	slices.Sort(changedFiles)
	return slices.Compact(changedFiles), errors.Join(errs...)
}

// resolvePath maps a slash-separated path of the untrusted repository to a
// path on disk, refusing anything that leaves dir or goes through a symlink.
func resolvePath(dir, file string) (string, error) {
	if !cleanPath(file) {
		return "", fmt.Errorf("unsafe path %q", file)
	}
	p := dir
	for part := range strings.SplitSeq(file, "/") {
		p = filepath.Join(p, part)
		info, err := os.Lstat(p)
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return "", fmt.Errorf("%q is or goes through a symbolic link", file)
		}
	}
	return p, nil
}

func readFile(dir, file string) ([]byte, error) {
	p, err := resolvePath(dir, file)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return nil, fmt.Errorf("%q is not a regular file of a sane size", file)
	}
	return os.ReadFile(p)
}

// exists reports whether something, even a dangling symlink, has that name.
func exists(dir, file string) bool {
	_, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(file)))
	return err == nil
}

// writeFiles replaces existing files. If one write fails all are put back.
func writeFiles(dir string, before, after map[string][]byte) (changed []string, err error) {
	for file, data := range after {
		if bytes.Equal(before[file], data) {
			continue
		}
		p, err := resolvePath(dir, file)
		if err == nil {
			changed = append(changed, file)
			err = os.WriteFile(p, data, 0o644)
		}
		if err != nil {
			for _, file := range changed {
				err = errors.Join(err, os.WriteFile(filepath.Join(dir, filepath.FromSlash(file)), before[file], 0o644))
			}
			return nil, err
		}
	}
	return changed, nil
}

// allowedEnv is what package managers may see. The repository can choose which
// registry is contacted, so credentials of the environment must stay out.
var allowedEnv = []string{
	"PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "COMSPEC", "PATHEXT",
	"TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
	"NPM_CONFIG_REGISTRY", "NPM_CONFIG_CACHE", "NPM_CONFIG_USERCONFIG",
	"GOROOT", "GOPATH", "GOMODCACHE", "GOCACHE", "GOENV", "GOPROXY", "GOPRIVATE",
	"GONOPROXY", "GONOSUMDB", "GOSUMDB", "GOINSECURE", "NETRC",
}

func run(ctx context.Context, dir string, extraEnv []string, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if slices.Contains(allowedEnv, strings.ToUpper(key)) {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=https:ssh")
	cmd.Env = append(cmd.Env, extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		msg := strings.TrimSpace(cmp.Or(stderr.String(), stdout.String()))
		return nil, fmt.Errorf("%s %s: %w: %s", name, args[0], err, msg[max(0, len(msg)-2000):])
	}
	return stdout.Bytes(), nil
}

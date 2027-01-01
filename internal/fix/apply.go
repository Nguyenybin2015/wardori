package fix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	commandTimeout = 5 * time.Minute
	VerifyTimeout  = 5 * time.Minute // for verify_cmd, unless the caller says otherwise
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
	case interface{ Unwrap() error }:
		return Failed(e.Unwrap())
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

// writeFileAtomic replaces dst via a same-directory temporary file, preserving mode.
func writeFileAtomic(dst string, data []byte, mode fs.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".wardori-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(mode.Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return moveFile(tmpName, dst, mode)
}

// writeFiles replaces existing files atomically while preserving file modes. If
// one write fails all previously written files are put back.
func writeFiles(dir string, before, after map[string][]byte) (changed []string, err error) {
	type writtenFile struct {
		file string
		path string
		mode fs.FileMode
	}
	var written []writtenFile
	for _, file := range slices.Sorted(maps.Keys(after)) {
		data := after[file]
		if bytes.Equal(before[file], data) {
			continue
		}
		p, err := resolvePath(dir, file)
		var mode fs.FileMode
		if err == nil {
			var info fs.FileInfo
			info, err = os.Lstat(p)
			if err == nil && !info.Mode().IsRegular() {
				err = fmt.Errorf("%q is not a regular file", file)
			}
			if err == nil {
				mode = info.Mode().Perm()
				err = writeFileAtomic(p, data, mode)
			}
		}
		if err != nil {
			for _, wf := range written {
				err = errors.Join(err, writeFileAtomic(wf.path, before[wf.file], wf.mode))
			}
			return nil, err
		}
		written = append(written, writtenFile{file: file, path: p, mode: mode})
		changed = append(changed, file)
	}
	return changed, nil
}

// allowedEnv is what package managers may see. The repository can choose which
// registry is contacted, so credentials of the environment must stay out.
var allowedEnv = []string{
	"PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "HOMEDRIVE", "HOMEPATH",
	"COMSPEC", "PATHEXT", "OS", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "COMMONPROGRAMFILES",
	"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
	"TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
	"NPM_CONFIG_REGISTRY", "NPM_CONFIG_CACHE", "NPM_CONFIG_USERCONFIG",
	"PNPM_HOME", "COREPACK_HOME", "YARN_CACHE_FOLDER",
	"POETRY_CACHE_DIR", "UV_CACHE_DIR",
	"GOROOT", "GOPATH", "GOMODCACHE", "GOCACHE", "GOENV", "GOPROXY", "GOPRIVATE",
	"GONOPROXY", "GONOSUMDB", "GOSUMDB", "GOINSECURE", "NETRC",
}

func sanitizedEnv(extraEnv []string) []string {
	var env []string
	index := make(map[string]int)
	set := func(kv string) {
		key, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(key)
		if i, ok := index[upper]; ok {
			env[i] = kv
		} else {
			index[upper] = len(env)
			env = append(env, kv)
		}
	}
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if slices.Contains(allowedEnv, strings.ToUpper(key)) {
			set(kv)
		}
	}
	set("GIT_TERMINAL_PROMPT=0")
	set("GIT_ALLOW_PROTOCOL=https:ssh")
	for _, kv := range extraEnv {
		set(kv)
	}
	return env
}

func run(ctx context.Context, dir string, extraEnv []string, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	execName := name
	if !filepath.IsAbs(name) {
		if p, err := resolveTool(name); err == nil {
			execName = p
		}
	}
	cmd := exec.CommandContext(ctx, execName, args...)
	cmd.Dir = dir
	configureProcess(cmd)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = sanitizedEnv(extraEnv)
	var stdout bytes.Buffer
	all := &outputTail{limit: 2000}
	cmd.Stdout, cmd.Stderr = io.MultiWriter(&stdout, all), all
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if len(args) > 0 {
			name += " " + args[0]
		}
		if len(args) > 1 && args[0] == "-m" {
			name += " " + args[1]
		}
		return nil, &commandError{name, all.String(), err}
	}
	return stdout.Bytes(), nil
}

type commandError struct {
	command, output string
	err             error
}

func (e *commandError) Error() string { return fmt.Sprintf("%s: %v: %s", e.command, e.err, e.output) }
func (e *commandError) Unwrap() error { return e.err }

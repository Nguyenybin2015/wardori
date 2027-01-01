package fix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// jsProjectDirs returns the directories whose node_modules ups make stale.
func jsProjectDirs(ups []Upgrade) []string {
	var dirs []string
	for _, u := range ups {
		if u.Ecosystem == "npm" && !slices.Contains(dirs, path.Dir(u.File)) {
			dirs = append(dirs, path.Dir(u.File))
		}
	}
	return dirs
}

// inProjects reports whether the slash-separated path lies in one of dirs.
func inProjects(dirs []string, slash string) bool {
	return slices.ContainsFunc(dirs, func(p string) bool { return p == "." || strings.HasPrefix(slash, p+"/") })
}

// removeInstalled removes the node_modules that installUpgraded created in the
// projects dirs. copyProject leaves theirs out, and linked ones stay.
func removeInstalled(stage string, dirs []string) error {
	return filepath.WalkDir(stage, func(name string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || d.Name() != "node_modules" {
			return err
		}
		rel, err := filepath.Rel(stage, name)
		if err != nil {
			return err
		}
		if inProjects(dirs, filepath.ToSlash(rel)) {
			if err := removeAll(name); err != nil {
				return err
			}
		}
		return filepath.SkipDir
	})
}

// copyProject copies src to dst for a trial run, including files git ignores,
// which tests may need. Installed dependencies are left out where they are
// about to be replaced: node_modules of the staleJS projects and Python
// virtual environments. Other node_modules are linked. skip is never entered.
func copyProject(ctx context.Context, src, dst, skip string, staleJS []string) error {
	if real, err := filepath.EvalSymlinks(skip); err == nil {
		skip = real
	}
	return filepath.WalkDir(src, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, err := filepath.Rel(src, name)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		slash := filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if real, err := filepath.EvalSymlinks(name); err == nil && real == skip {
				return filepath.SkipDir
			}
			if d.Name() == "node_modules" {
				if inProjects(staleJS, slash) {
					return filepath.SkipDir
				}
				if err := os.Symlink(name, to); err != nil {
					if runtime.GOOS == "windows" {
						if cerr := copyDirFallback(ctx, name, to); cerr != nil {
							return cerr
						}
						return filepath.SkipDir
					}
					return err
				}
				return filepath.SkipDir
			}
			if isVenv(name) {
				return filepath.SkipDir
			}
			if err := os.MkdirAll(to, info.Mode().Perm()|0o700); err != nil {
				return err
			}
			if slash == ".git/objects" { // borrow the history instead of copying it
				if err := os.MkdirAll(filepath.Join(to, "info"), 0o700); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(to, "info", "alternates"), []byte(filepath.ToSlash(name)+"\n"), 0o600); err != nil {
					return err
				}
				return filepath.SkipDir
			}
			return nil
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(name)
			if err != nil {
				return err
			}
			if filepath.IsAbs(target) { // keep links into the project inside the copy
				if in, err := filepath.Rel(src, target); err == nil && filepath.IsLocal(in) {
					target = filepath.Join(dst, in)
				}
			}
			if err := os.Symlink(target, to); err != nil {
				if runtime.GOOS == "windows" {
					resolved := target
					if !filepath.IsAbs(resolved) {
						resolved = filepath.Join(filepath.Dir(name), resolved)
					}
					if in, rerr := filepath.Rel(src, resolved); rerr == nil && filepath.IsLocal(in) {
						if st, serr := os.Stat(resolved); serr == nil && st.Mode().IsRegular() {
							return copyFile(resolved, to, st.Mode().Perm()|0o600)
						}
					}
				}
				return err
			}
			return nil
		case info.Mode().IsRegular():
			if d.Name() == ".git" {
				// The .git file of a worktree names the real repository, whose
				// index a command in the copy could then change.
				data, err := os.ReadFile(name)
				if err != nil {
					return err
				}
				if filepath.IsAbs(strings.TrimSpace(string(bytes.TrimPrefix(data, []byte("gitdir:"))))) {
					return nil
				}
			}
			return copyFile(name, to, info.Mode().Perm()|0o600)
		}
		return nil // sockets and the like
	})
}

func isVenv(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, "pyvenv.cfg"))
	return err == nil
}

func copyFile(src, dst string, mode fs.FileMode) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	_, err = io.Copy(out, in)
	return err
}

func copyDirFallback(ctx context.Context, src, dst string) error {
	return filepath.WalkDir(src, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, err := filepath.Rel(src, name)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(to, info.Mode().Perm()|0o700)
		case info.Mode().IsRegular():
			return copyFile(name, to, info.Mode().Perm()|0o600)
		}
		return nil
	})
}

// removeAll also removes trees that hold read-only files or directories, and
// retries briefly on Windows when child processes or scanners hold transient handles.
func removeAll(dir string) error {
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

func venvBinDir(venv, goos string) string {
	if goos == "windows" {
		return filepath.Join(venv, "Scripts")
	}
	return filepath.Join(venv, "bin")
}

func venvPythonPath(venv, goos string) string {
	bin := venvBinDir(venv, goos)
	if goos == "windows" {
		return filepath.Join(bin, "python.exe")
	}
	return filepath.Join(bin, "python")
}

func findPython(goos string, lookup func(string) (string, error)) string {
	candidates := []string{"python3", "python"}
	if goos == "windows" {
		candidates = []string{"python", "python3"}
	}
	for _, c := range candidates {
		if _, err := lookup(c); err == nil {
			return c
		}
	}
	return "python3"
}

// installUpgraded installs the dependencies of the projects that ups changed,
// exactly as locked, so that the test runs with the new versions and not with
// what happened to be installed before. It returns the environment to test in.
// Go needs no step: the go command reads go.mod. With noScripts, JavaScript
// packages cannot run lifecycle scripts while they are installed.
func installUpgraded(ctx context.Context, stage, venv string, ups []Upgrade, noScripts bool) ([]string, error) {
	in := func(dir string) string { return filepath.Join(stage, filepath.FromSlash(dir)) }
	jsEnv := []string{"COREPACK_ENABLE_DOWNLOAD_PROMPT=0"}
	var scriptFlags []string
	if noScripts {
		jsEnv = append(jsEnv, "YARN_ENABLE_SCRIPTS=false") // Yarn 2+ has no --ignore-scripts
		scriptFlags = []string{"--ignore-scripts"}
	}
	var done, requirements, projects, managed []string // managed: "tool:directory"
	add := func(list *[]string, s string) {
		if !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	for _, u := range ups {
		dir, base := path.Dir(u.File), path.Base(u.File)
		switch u.Ecosystem {
		case "npm":
			if slices.Contains(done, u.File) {
				continue
			}
			done = append(done, u.File)
			var err error
			switch base {
			case "pnpm-lock.yaml":
				_, err = run(ctx, in(dir), jsEnv, "pnpm", append([]string{"install", "--frozen-lockfile"}, scriptFlags...)...)
			case "yarn.lock":
				var version []byte
				if version, err = run(ctx, in(dir), jsEnv, "yarn", "--version"); err != nil {
					break
				}
				if strings.HasPrefix(strings.TrimSpace(string(version)), "1.") {
					_, err = run(ctx, in(dir), jsEnv, "yarn", append([]string{"install", "--frozen-lockfile", "--non-interactive", "--no-progress"}, scriptFlags...)...)
				} else {
					_, err = run(ctx, in(dir), jsEnv, "yarn", "install", "--immutable")
				}
			case "bun.lock":
				_, err = run(ctx, in(dir), jsEnv, "bun", "install", "--frozen-lockfile", "--ignore-scripts")
			default:
				_, err = run(ctx, in(dir), nil, "npm", append([]string{"ci", "--no-audit", "--no-fund", "--no-update-notifier", "--loglevel=error"}, scriptFlags...)...)
			}
			if err != nil {
				return nil, err
			}
		case "pypi":
			switch {
			case base == "poetry.lock" || base == "pyproject.toml" && exists(stage, path.Join(dir, "poetry.lock")):
				add(&managed, "poetry:"+dir)
			case base == "uv.lock" || base == "pyproject.toml" && exists(stage, path.Join(dir, "uv.lock")):
				add(&managed, "uv:"+dir)
			case base == "pyproject.toml":
				add(&projects, dir)
			default:
				// requirements-dev.txt alone is rarely enough to run anything.
				if main := path.Join(dir, "requirements.txt"); exists(stage, main) {
					add(&requirements, main)
				}
				add(&requirements, u.File)
			}
		}
	}

	pip := len(requirements)+len(projects) > 0
	if !pip && len(managed) == 0 {
		return nil, nil
	}
	if len(managed) > 1 || pip && len(managed) > 0 {
		return nil, errors.New("the upgrades belong to several Python projects with an environment each; run wardori fix in each project directory")
	}
	bin := venvBinDir(venv, runtime.GOOS)
	env := []string{"VIRTUAL_ENV=" + venv, "UV_PROJECT_ENVIRONMENT=" + venv, "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}
	tool, dir := "", ""
	if len(managed) == 1 {
		tool, dir, _ = strings.Cut(managed[0], ":")
	}
	if tool == "uv" { // creates the environment, with the Python the project wants
		_, err := run(ctx, in(dir), env, "uv", "sync", "--frozen", "--no-progress")
		return env, err
	}
	py := findPython(runtime.GOOS, resolveTool)
	if _, err := run(ctx, stage, nil, py, "-m", "venv", venv); err != nil {
		return nil, fmt.Errorf("create a virtual environment: %w", err)
	}
	if tool == "poetry" {
		_, err := run(ctx, in(dir), append(env, "POETRY_NO_INTERACTION=1"), "poetry", "install")
		return env, err
	}
	args := []string{"-m", "pip", "install", "--disable-pip-version-check", "--quiet"}
	for _, r := range requirements {
		args = append(args, "-r", in(r))
	}
	for _, p := range projects {
		args = append(args, "-e", in(p))
	}
	_, err := run(ctx, stage, env, venvPythonPath(venv, runtime.GOOS), args...)
	return env, err
}

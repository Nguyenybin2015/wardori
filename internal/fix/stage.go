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
	"slices"
	"strings"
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
				if slices.ContainsFunc(staleJS, func(p string) bool { return p == "." || strings.HasPrefix(slash, p+"/") }) {
					return filepath.SkipDir
				}
				if err := os.Symlink(name, to); err != nil {
					return err
				}
				return filepath.SkipDir
			}
			if _, err := os.Lstat(filepath.Join(name, "pyvenv.cfg")); err == nil {
				return filepath.SkipDir
			}
			if err := os.MkdirAll(to, info.Mode().Perm()|0o700); err != nil {
				return err
			}
			if slash == ".git/objects" { // borrow the history instead of copying it
				if err := os.MkdirAll(filepath.Join(to, "info"), 0o700); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(to, "info", "alternates"), []byte(name+"\n"), 0o600); err != nil {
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
			return os.Symlink(target, to)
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

// removeAll also removes trees that hold read-only directories.
func removeAll(dir string) error {
	if os.RemoveAll(dir) == nil {
		return nil
	}
	_ = filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if d != nil && d.IsDir() {
			_ = os.Chmod(name, 0o700)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

// installUpgraded installs the dependencies of the projects that ups changed,
// exactly as locked, so that the test runs with the new versions and not with
// what happened to be installed before. It returns the environment to test in.
// Go needs no step: the go command reads go.mod.
func installUpgraded(ctx context.Context, stage, venv string, ups []Upgrade) ([]string, error) {
	in := func(dir string) string { return filepath.Join(stage, filepath.FromSlash(dir)) }
	jsEnv := []string{"COREPACK_ENABLE_DOWNLOAD_PROMPT=0"}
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
				_, err = run(ctx, in(dir), jsEnv, "pnpm", "install", "--frozen-lockfile")
			case "yarn.lock":
				var version []byte
				if version, err = run(ctx, in(dir), jsEnv, "yarn", "--version"); err != nil {
					break
				}
				if strings.HasPrefix(strings.TrimSpace(string(version)), "1.") {
					_, err = run(ctx, in(dir), jsEnv, "yarn", "install", "--frozen-lockfile", "--non-interactive", "--no-progress")
				} else {
					_, err = run(ctx, in(dir), jsEnv, "yarn", "install", "--immutable")
				}
			default:
				_, err = run(ctx, in(dir), nil, "npm", "ci", "--no-audit", "--no-fund", "--no-update-notifier", "--loglevel=error")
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
	bin := filepath.Join(venv, "bin")
	env := []string{"VIRTUAL_ENV=" + venv, "UV_PROJECT_ENVIRONMENT=" + venv, "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}
	tool, dir := "", ""
	if len(managed) == 1 {
		tool, dir, _ = strings.Cut(managed[0], ":")
	}
	if tool == "uv" { // creates the environment, with the Python the project wants
		_, err := run(ctx, in(dir), env, "uv", "sync", "--frozen", "--no-progress")
		return env, err
	}
	if _, err := run(ctx, stage, nil, "python3", "-m", "venv", venv); err != nil {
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
	_, err := run(ctx, stage, env, filepath.Join(bin, "python"), args...)
	return env, err
}

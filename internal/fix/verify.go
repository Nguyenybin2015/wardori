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
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"time"
)

// VerifyError reports that verify_cmd exited non-zero after Apply updated files
// and that all changed files were atomically rolled back.
type VerifyError struct {
	Command    string
	Upgrades   []Upgrade
	RolledBack []string
	Output     string
	Err        error
}

func (e *VerifyError) Error() string {
	var b strings.Builder
	b.WriteString("verification failed")
	if len(e.Upgrades) > 0 {
		names := make([]string, len(e.Upgrades))
		for i, u := range e.Upgrades {
			names[i] = fmt.Sprintf("%s %s -> %s (%s)", u.Name, u.From, u.To, u.File)
		}
		fmt.Fprintf(&b, " for %s", strings.Join(names, ", "))
	}
	if len(e.RolledBack) > 0 {
		fmt.Fprintf(&b, "; rolled back %s", strings.Join(e.RolledBack, ", "))
	}
	if e.Err != nil {
		fmt.Fprintf(&b, ": %v", e.Err)
	}
	if out := strings.TrimSpace(e.Output); out != "" {
		fmt.Fprintf(&b, ": %s", out)
	}
	return b.String()
}

func (e *VerifyError) Unwrap() error { return e.Err }

type fileSnapshot struct {
	exists bool
	data   []byte
	mode   fs.FileMode
}

// ApplyVerified runs Apply and then executes verifyCmd inside dir using a
// sanitized environment (allowedEnv only). If verifyCmd exits non-zero, every
// modified or newly created file is atomically restored to its exact pre-apply
// state and a *VerifyError naming the affected upgrades is returned.
func ApplyVerified(ctx context.Context, dir string, p Plan, verifyCmd string) (changedFiles []string, err error) {
	verifyCmd = strings.TrimSpace(verifyCmd)
	if verifyCmd == "" {
		return nil, errors.New("verify command is empty")
	}
	if strings.ContainsAny(verifyCmd, "\x00\r\n") {
		return nil, errors.New("verify command must be a single-line command without control characters")
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}

	snapshots := snapshotPlanFiles(dir, p)

	changed, applyErr := Apply(ctx, dir, p)
	if len(changed) == 0 {
		return changed, applyErr
	}

	failed := Failed(applyErr)
	applied := slices.DeleteFunc(slices.Clone(p.Upgrades), func(u Upgrade) bool {
		return slices.ContainsFunc(failed, func(f Upgrade) bool { return reflect.DeepEqual(u, f) })
	})

	out, verifyErr := runVerify(ctx, dir, verifyCmd)
	if verifyErr == nil {
		return changed, applyErr
	}

	rolledBack, rbErr := rollbackFiles(dir, changed, snapshots)
	ve := &VerifyError{
		Command:    verifyCmd,
		Upgrades:   applied,
		RolledBack: rolledBack,
		Output:     out,
		Err:        verifyErr,
	}
	return nil, errors.Join(applyErr, ve, rbErr)
}

func snapshotPlanFiles(dir string, p Plan) map[string]fileSnapshot {
	snaps := map[string]fileSnapshot{}
	record := func(rel string) {
		rel = path.Clean(rel)
		if _, seen := snaps[rel]; seen || !cleanPath(rel) {
			return
		}
		snap, ok := captureSnapshot(dir, rel)
		if ok {
			snaps[rel] = snap
		}
	}
	for _, u := range p.Upgrades {
		if !cleanPath(u.File) {
			continue
		}
		record(u.File)
		base := path.Dir(u.File)
		switch u.Ecosystem {
		case "go":
			record(path.Join(base, "go.sum"))
		case "npm":
			record(path.Join(base, npmManifest))
			if lb := path.Base(u.File); lb == "package-lock.json" || lb == "npm-shrinkwrap.json" {
				if data, err := readFile(dir, u.File); err == nil {
					if lock, err := parseLock(data); err == nil {
						for key := range lock.Packages {
							if key == "" || slices.Contains(strings.Split(key, "/"), "node_modules") {
								continue
							}
							record(path.Join(base, key, npmManifest))
						}
					}
				}
			}
		case "pypi":
			record(path.Join(base, "pyproject.toml"))
			record(path.Join(base, "poetry.lock"))
			record(path.Join(base, "uv.lock"))
		}
	}
	return snaps
}

// captureSnapshot reads a regular file or records its absence without ever
// following symlinks or escaping dir.
func captureSnapshot(dir, rel string) (fileSnapshot, bool) {
	if !cleanPath(rel) {
		return fileSnapshot{}, false
	}
	parts := strings.Split(rel, "/")
	cur := dir
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			if i == len(parts)-1 {
				return fileSnapshot{exists: false}, true
			}
			return fileSnapshot{}, false
		}
		if err != nil || info.Mode()&fs.ModeSymlink != 0 {
			return fileSnapshot{}, false
		}
		if i == len(parts)-1 {
			if !info.Mode().IsRegular() || info.Size() > maxFileSize {
				return fileSnapshot{}, false
			}
			data, err := os.ReadFile(cur)
			if err != nil {
				return fileSnapshot{}, false
			}
			return fileSnapshot{exists: true, data: data, mode: info.Mode().Perm()}, true
		}
	}
	return fileSnapshot{}, false
}

// resolveRollbackTarget verifies that rel stays inside dir and that no parent
// directory component is a symlink.
func resolveRollbackTarget(dir, rel string) (string, error) {
	if !cleanPath(rel) {
		return "", fmt.Errorf("unsafe rollback path %q", rel)
	}
	parts := strings.Split(rel, "/")
	cur := dir
	for _, part := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return "", fmt.Errorf("rollback path %q goes through a symbolic link", rel)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("rollback parent for %q is not a directory", rel)
		}
	}
	return filepath.Join(cur, parts[len(parts)-1]), nil
}

func rollbackFiles(dir string, changed []string, snapshots map[string]fileSnapshot) ([]string, error) {
	var rolledBack []string
	var errs []error
	for _, rel := range changed {
		dst, err := resolveRollbackTarget(dir, rel)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		snap, ok := snapshots[rel]
		if !ok {
			errs = append(errs, fmt.Errorf("rollback %s: refusing to remove file without a pre-apply snapshot", rel))
			continue
		}
		if snap.exists {
			if err := writeFileAtomic(dst, snap.data, snap.mode); err != nil {
				errs = append(errs, fmt.Errorf("rollback %s: %w", rel, err))
				continue
			}
			rolledBack = append(rolledBack, rel)
			continue
		}
		// File was proven absent before Apply (e.g. newly generated go.sum): remove it.
		info, err := os.Lstat(dst)
		if errors.Is(err, fs.ErrNotExist) {
			rolledBack = append(rolledBack, rel)
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("rollback %s: %w", rel, err))
			continue
		}
		if info.IsDir() {
			errs = append(errs, fmt.Errorf("rollback %s: refusing to remove directory", rel))
			continue
		}
		if err := os.Remove(dst); err != nil {
			errs = append(errs, fmt.Errorf("rollback %s: %w", rel, err))
			continue
		}
		rolledBack = append(rolledBack, rel)
	}
	return rolledBack, errors.Join(errs...)
}

func runVerify(ctx context.Context, dir, verifyCmd string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd", "/C", verifyCmd)
	} else {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-c", verifyCmd)
	}
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = sanitizedEnv(nil)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		msg := strings.TrimSpace(cmp.Or(stderr.String(), stdout.String()))
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		return msg, err
	}
	return strings.TrimSpace(stdout.String()), nil
}

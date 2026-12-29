package fix

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

// VerifyError reports that the upgraded dependencies could not be installed or
// that verify_cmd failed with them. The project itself was not changed.
type VerifyError struct {
	Command  string
	Upgrades []Upgrade
	Output   string
	Err      error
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
	b.WriteString("; no files were changed")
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

// ApplyVerified applies p to a temporary copy of dir, installs the upgraded
// dependencies there and runs verifyCmd in the copy with a sanitized
// environment. Only if that succeeds are the changed manifests and lockfiles
// written to dir. Otherwise dir stays as it was and the error holds a
// *VerifyError naming the upgrades.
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

	tmp, err := os.MkdirTemp("", "wardori-verify-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, removeAll(tmp)) }()
	stage := filepath.Join(tmp, "project", filepath.Base(dir)) // some tools use the name of the directory
	if err := copyProject(ctx, dir, stage, tmp, jsProjectDirs(p.Upgrades)); err != nil {
		return nil, fmt.Errorf("copy project for verification: %w", err)
	}

	snapshots := snapshotPlanFiles(stage, p)
	changed, applyErr := Apply(ctx, stage, p)
	if len(changed) == 0 {
		return nil, applyErr
	}
	// Read the result now: the commands below may touch these files.
	after := make(map[string][]byte, len(changed))
	for _, rel := range changed {
		if after[rel], err = readFile(stage, rel); err != nil {
			return nil, errors.Join(applyErr, err)
		}
	}

	failed := Failed(applyErr)
	applied := slices.DeleteFunc(slices.Clone(p.Upgrades), func(u Upgrade) bool {
		return slices.ContainsFunc(failed, func(f Upgrade) bool { return reflect.DeepEqual(u, f) })
	})
	env, err := installUpgraded(ctx, stage, filepath.Join(tmp, "venv"), applied)
	if err != nil {
		return nil, errors.Join(applyErr, &VerifyError{Command: verifyCmd, Upgrades: applied, Err: fmt.Errorf("install upgraded dependencies: %w", err)})
	}
	if out, err := runVerify(ctx, stage, verifyCmd, env); err != nil {
		return nil, errors.Join(applyErr, &VerifyError{Command: verifyCmd, Upgrades: applied, Output: out, Err: err})
	}
	if err := writeVerified(dir, changed, after, snapshots); err != nil {
		return nil, errors.Join(applyErr, err)
	}
	return changed, applyErr
}

// writeVerified writes the tested files to dir, all or none. It refuses if one
// of them no longer is what the test started from.
func writeVerified(dir string, changed []string, after map[string][]byte, before map[string]fileSnapshot) error {
	for _, rel := range changed {
		old, known := before[rel]
		now, ok := captureSnapshot(dir, rel)
		if !known || !ok || now.exists != old.exists || !bytes.Equal(now.data, old.data) {
			return fmt.Errorf("%s changed during verification; no files were changed, run the command again", rel)
		}
	}
	for i, rel := range changed {
		dst, err := resolveRollbackTarget(dir, rel)
		if err == nil {
			mode := fs.FileMode(0o644)
			if before[rel].exists {
				mode = before[rel].mode
			}
			err = writeFileAtomic(dst, after[rel], mode)
		}
		if err != nil {
			_, rbErr := rollbackFiles(dir, changed[:i], before)
			return errors.Join(fmt.Errorf("write %s: %w", rel, err), rbErr)
		}
	}
	return nil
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

func verifyShellSpec(goos, verifyCmd string, getenv func(string) string) (prog string, args []string) {
	if goos != "windows" {
		return "/bin/sh", []string{"-c", verifyCmd}
	}
	switch strings.ToLower(strings.TrimSpace(getenv("WARDORI_SHELL"))) {
	case "powershell":
		return "powershell.exe", []string{"-NoProfile", "-NonInteractive", "-Command", verifyCmd}
	case "pwsh":
		return "pwsh.exe", []string{"-NoProfile", "-NonInteractive", "-Command", verifyCmd}
	default:
		comspec := strings.TrimSpace(getenv("COMSPEC"))
		if comspec == "" {
			comspec = "cmd.exe"
		}
		return comspec, []string{"/D", "/S", "/C", verifyCmd}
	}
}

func runVerify(ctx context.Context, dir, verifyCmd string, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := buildVerifyCmd(ctx, verifyCmd)
	cmd.Dir = dir
	configureProcess(cmd)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = sanitizedEnv(env)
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

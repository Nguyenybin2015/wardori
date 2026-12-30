package fix

import (
	"context"
	"errors"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/gitsafe"
)

type fileState struct {
	size int64
	mode fs.FileMode
	mod  time.Time
}

// treeState tells one state of a project from another without reading its files.
type treeState map[string]fileState

// projectState leaves out what git keeps for itself and installed dependencies. skip is never entered.
func projectState(dir, skip string) (treeState, error) {
	if real, err := filepath.EvalSymlinks(skip); err == nil {
		skip = real
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	state := treeState{}
	err := filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && name != dir {
			return nil // just removed
		} else if err != nil {
			return err
		}
		if d.IsDir() {
			if name == skip || name != dir && (d.Name() == ".git" || d.Name() == "node_modules" || isVenv(name)) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(dir, name)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		state[filepath.ToSlash(rel)] = fileState{info.Size(), info.Mode(), info.ModTime()}
		return nil
	})
	return state, err
}

// changed lists the files that are new, gone or different in now.
func (s treeState) changed(now treeState) []string {
	var out []string
	for name, old := range s {
		if new, ok := now[name]; !ok || new.size != old.size || new.mode != old.mode || !new.mod.Equal(old.mod) {
			out = append(out, name)
		}
	}
	for name := range now {
		if _, ok := s[name]; !ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// notIgnored drops the files that git ignores, such as logs and build output,
// which other programs may write at any time. Without git it keeps all.
func notIgnored(ctx context.Context, dir string, files []string) []string {
	if len(files) == 0 {
		return nil
	}
	if gitsafe.Check(dir) != nil {
		return files
	}
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "-c", "safe.bareRepository=explicit", "-c", "core.fsmonitor=false", "check-ignore", "-z", "--stdin")
	cmd.Stdin = strings.NewReader(strings.Join(files, "\x00") + "\x00.\x00")
	out, err := cmd.Output()
	if err != nil {
		return files
	}
	ignored := strings.Split(string(out), "\x00")
	if slices.Contains(ignored, ".") {
		return files // an outer repository ignores the whole project, which says nothing about its files
	}
	return slices.DeleteFunc(files, func(f string) bool { return slices.Contains(ignored, f) })
}

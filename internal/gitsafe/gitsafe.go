// Package gitsafe keeps git from obeying a repository that is hidden in the
// files of another one.
package gitsafe

import (
	"fmt"
	"os"
	"path/filepath"
)

// Check returns an error if git, run in dir, would use the files there or in a
// parent directory as a bare repository. A clone can contain such files, with a
// config that names commands to run. Git 2.38 and later refuse them when
// safe.bareRepository is "explicit", but older versions ignore that setting.
func Check(dir string) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil { // git looks at the parents of the real directory
		dir = real
	}
	for {
		if info, err := os.Stat(filepath.Join(dir, ".git")); err == nil && (!info.IsDir() || exists(dir, ".git", "HEAD")) {
			return nil
		}
		if exists(dir, "HEAD") && (exists(dir, "commondir") || exists(dir, "objects") && exists(dir, "refs")) {
			return fmt.Errorf("%s has the files of a bare git repository, whose configuration is not trusted", dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

func exists(elem ...string) bool {
	_, err := os.Lstat(filepath.Join(elem...))
	return err == nil
}

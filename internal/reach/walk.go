package reach

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const maxFileSize = 2 << 20

var skipDirs = map[string]bool{
	"node_modules": true, "bower_components": true, "vendor": true, "dist": true,
	".git": true, ".hg": true, ".svn": true, "__pycache__": true, "site-packages": true,
	".venv": true, "venv": true, "virtualenv": true, ".tox": true, ".nox": true,
	".next": true, ".nuxt": true, ".yarn": true, ".pnpm-store": true, ".cache": true,
}

// tree is the first-party part of a scan target.
type tree struct {
	dir   string
	files []string // slash-separated, relative, regular files up to maxFileSize
	// unread lists files and directories that were seen but not examined. A
	// claim that something is absent does not hold for their parents.
	unread []string
	// skipped lists vendor and dist directories. They may hold first-party
	// JavaScript or Python; Go gives vendor a fixed meaning.
	skipped []string
}

func walk(ctx context.Context, target string) (*tree, error) {
	root, err := os.OpenRoot(target)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	t := &tree{dir: target}
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if name == "." {
				return err
			}
			t.unread = append(t.unread, name)
			return nil
		}
		switch {
		case d.IsDir():
			if name == "." {
				return nil
			}
			if skipDirs[d.Name()] {
				if d.Name() == "vendor" || d.Name() == "dist" {
					t.skipped = append(t.skipped, name)
				}
				return fs.SkipDir
			}
			if _, err := root.Lstat(path.Join(name, "pyvenv.cfg")); err == nil {
				return fs.SkipDir
			}
		case d.Type()&fs.ModeSymlink != 0:
			// A link to somewhere inside the target is covered by the walk itself.
			link, err := root.Readlink(name)
			if err != nil || !filepath.IsLocal(path.Join(path.Dir(name), filepath.ToSlash(link))) || filepath.IsAbs(link) {
				t.unread = append(t.unread, name)
			}
		case d.Type().IsRegular():
			info, err := d.Info()
			if err != nil || info.Size() > maxFileSize {
				t.unread = append(t.unread, name)
				return nil
			}
			t.files = append(t.files, name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return t, nil
}

// read returns nil, and records the gap, when a file cannot be read.
func (t *tree) read(name string) []byte {
	data, err := t.readFile(name)
	if err != nil {
		t.unread = append(t.unread, name)
		return nil
	}
	return data
}

func (t *tree) readFile(name string) ([]byte, error) {
	// OpenInRoot: a directory may have been swapped for a link since the walk.
	f, err := os.OpenInRoot(t.dir, filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxFileSize))
}

// complete reports whether everything relevant below dir was examined.
func (t *tree) complete(dir string, relevant func(name string) bool) bool {
	for _, name := range t.unread {
		if within(dir, name) && (path.Ext(name) == "" || relevant(name)) {
			return false
		}
	}
	return true
}

// hasSkipped reports whether a skipped directory below dir may hold first-party code.
func (t *tree) hasSkipped(dir string) bool {
	return slices.ContainsFunc(t.skipped, func(name string) bool { return within(dir, name) })
}

func hasExt(name string, exts ...string) bool {
	ext := strings.ToLower(path.Ext(name))
	for _, e := range exts {
		if ext == e {
			return true
		}
	}
	return false
}

// Package reach estimates whether first-party code uses a vulnerable package.
//
// Every answer other than "unknown" is backed by evidence: an import statement
// for "imported", a complete search without a hit for "not_imported", and a
// symbol level govulncheck run for "called" and "not_called".
package reach

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// Analyze sets Reachability in place on dependency findings below the
// directory target. With deep it also runs govulncheck on the Go modules. After
// an error the findings are still valid, only less precise.
func Analyze(ctx context.Context, target string, pkgs []model.Package, fs []model.Finding, deep bool) error {
	byEcosystem := map[string][]*model.Finding{}
	for i := range fs {
		f := &fs[i]
		if f.Reachability == "" {
			f.Reachability = model.ReachUnknown
		}
		if f.Kind == model.KindSCA && f.Package != nil {
			byEcosystem[f.Package.Ecosystem] = append(byEcosystem[f.Package.Ecosystem], f)
		}
	}
	npm, pypi, golang := byEcosystem["npm"], byEcosystem["pypi"], byEcosystem["go"]
	if len(npm)+len(pypi)+len(golang) == 0 {
		return nil
	}
	t, err := walk(ctx, target)
	if err != nil {
		return err
	}
	if len(npm) > 0 {
		analyzeJS(ctx, t, projectDirs(pkgs, npm, "npm"), npm)
	}
	if len(pypi) > 0 {
		analyzePython(ctx, t, projectDirs(pkgs, pypi, "pypi"), pypi)
	}
	var deepErr error
	if len(golang) > 0 {
		modules := loadModules(t)
		analyzeGo(ctx, t, modules, golang)
		if deep {
			deepErr = runGovulncheck(ctx, t, modules, golang)
		}
	}
	return errors.Join(ctx.Err(), deepErr)
}

// projectDirs returns the directories that hold a manifest or lockfile.
func projectDirs(pkgs []model.Package, fs []*model.Finding, ecosystem string) map[string]bool {
	dirs := map[string]bool{}
	for _, p := range pkgs {
		if p.Ecosystem == ecosystem && p.File != "" {
			dirs[path.Dir(p.File)] = true
		}
	}
	for _, f := range fs {
		if f.Package.File != "" {
			dirs[path.Dir(f.Package.File)] = true
		}
	}
	return dirs
}

// scopeOf returns the directory whose dependencies include f.
func scopeOf(f *model.Finding) string {
	if f.Package.File == "" {
		return "."
	}
	return path.Dir(f.Package.File)
}

func within(dir, file string) bool {
	return dir == "." || file == dir || strings.HasPrefix(file, dir+"/")
}

// owner returns the deepest of dirs that contains file, or "" if none does.
func owner(dirs map[string]bool, file string) string {
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		if dirs[dir] {
			return dir
		}
		if dir == "." || dir == "/" {
			return ""
		}
	}
}

// uses reports whether an import found in file is evidence for a package that
// belongs to scope. Nested projects have their own copy of a package.
func uses(dirs map[string]bool, scope, file string) bool {
	return within(scope, file) && (owner(dirs, file) == scope || owner(dirs, file) == "")
}

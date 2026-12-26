package reach

import (
	"context"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

type goModule struct {
	dir       string
	path      string
	direct    map[string]bool   // required module -> not marked "// indirect"
	requires  map[string]string // required module -> version
	replaced  map[string]string // replacement module path -> import path
	replaceTo map[string]string // import path -> replacement module path or local directory
	hasTools  bool
	imports   map[string]bool
	partial   bool // some source could not be examined, or is generated and missing
	// cgoRisk: first-party code exists that a CGO_ENABLED=0 scan cannot see,
	// so absence of a call in that scan proves nothing.
	cgoRisk bool
}

// loadModules parses every go.mod and the imports of the code that belongs to it.
func loadModules(t *tree) map[string]*goModule {
	modules, dirs := map[string]*goModule{}, map[string]bool{}
	for _, name := range t.files {
		if path.Base(name) != "go.mod" {
			continue
		}
		data := t.read(name)
		mod, err := modfile.ParseLax(name, data, nil)
		if err != nil || mod.Module == nil {
			continue
		}
		m := &goModule{
			dir: path.Dir(name), path: mod.Module.Mod.Path,
			direct: map[string]bool{}, requires: map[string]string{},
			replaced: map[string]string{}, replaceTo: map[string]string{},
			imports: map[string]bool{},
		}
		for _, r := range mod.Require {
			m.direct[r.Mod.Path] = !r.Indirect
			m.requires[r.Mod.Path] = r.Mod.Version
		}
		// ParseLax skips replace and tool directives, so read them strictly.
		if full, err := modfile.Parse(name, data, nil); err == nil {
			for _, r := range full.Replace {
				m.replaced[r.New.Path] = r.Old.Path
				m.replaceTo[r.Old.Path] = r.New.Path
				if r.New.Version != "" {
					m.requires[r.Old.Path] = r.New.Version
				}
			}
			m.hasTools = len(full.Tool) > 0
		} else {
			m.partial = true
		}
		modules[m.dir], dirs[m.dir] = m, true
	}

	sourceDirs := map[string]bool{}
	for _, name := range t.files {
		if !hasExt(name, ".go") || ignoredByGo(name) {
			continue
		}
		sourceDirs[path.Dir(name)] = true
		m := modules[owner(dirs, name)]
		if m == nil {
			continue
		}
		src := t.read(name)
		if src != nil && fileCgoRisk(src) {
			m.cgoRisk = true
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ImportsOnly)
		if err != nil || src == nil {
			m.partial = true
		}
		if file == nil {
			continue
		}
		for _, spec := range file.Imports {
			if p, err := strconv.Unquote(spec.Path.Value); err == nil {
				m.imports[p] = true
			}
		}
	}
	for _, m := range modules {
		if !t.complete(m.dir, func(name string) bool { return hasExt(name, ".go") }) {
			m.partial = true
		}
		for p := range m.imports {
			if rest, ok := strings.CutPrefix(p, m.path+"/"); ok && !sourceDirs[path.Join(m.dir, rest)] {
				m.partial = true // e.g. protobuf code that is not committed
			}
		}
	}
	return modules
}

// ignoredByGo tells whether the go command skips a file because of its path.
func ignoredByGo(name string) bool {
	for seg := range strings.SplitSeq(name, "/") {
		if seg == "testdata" || seg[0] == '_' || seg[0] == '.' {
			return true
		}
	}
	return false
}

func analyzeGo(ctx context.Context, t *tree, modules map[string]*goModule, fs []*model.Finding) {
	for _, f := range fs {
		if ctx.Err() != nil {
			return
		}
		if f.Package.Name == "stdlib" {
			continue
		}
		if path.Base(f.Package.File) != "go.mod" && path.Base(f.Package.File) != "go.sum" {
			for _, m := range modules { // no known owner: only a hit counts
				if _, imported := m.importsModule(f.Package.Name); imported {
					f.Reachability = model.ReachImported
				}
			}
			continue
		}
		m := modules[path.Dir(f.Package.File)]
		if m == nil {
			continue
		}
		direct, imported := m.importsModule(f.Package.Name)
		switch {
		case imported:
			f.Reachability = model.ReachImported
		case direct && f.Package.Direct && !m.partial && !m.hasTools && len(m.imports) > 0:
			f.Reachability = model.ReachNotImported
		}
	}
}

// importsModule attributes each import to the longest required module path, as
// the go command does: aws-sdk-go-v2/service/s3 is not part of aws-sdk-go-v2.
func (m *goModule) importsModule(name string) (direct, imported bool) {
	if original, ok := m.replaced[name]; ok {
		name = original
	}
	direct, required := m.direct[name]
	if !required {
		return false, false
	}
	for imp := range m.imports {
		best := ""
		for mod := range m.direct {
			if (imp == mod || strings.HasPrefix(imp, mod+"/")) && len(mod) > len(best) {
				best = mod
			}
		}
		if best == name {
			return direct, true
		}
	}
	return direct, false
}

// fileCgoRisk reports whether a Go source file can take part in a cgo build
// while being invisible to a CGO_ENABLED=0 scan: it imports "C", or its build
// constraint can hold with cgo enabled and fail with cgo disabled. A file
// whose constraint cannot hold with cgo enabled (//go:build ignore, !cgo)
// is not a risk.
func fileCgoRisk(src []byte) bool {
	expr := buildConstraint(src)
	if expr != nil && !constraintCanHold(expr, true) {
		return false
	}
	if expr != nil && constraintCanHold(expr, true) && !constraintCanHold(expr, false) {
		return true
	}
	file, err := parser.ParseFile(token.NewFileSet(), "", src, parser.ImportsOnly)
	if err != nil {
		return true // unexamined source: absence proves nothing
	}
	for _, spec := range file.Imports {
		if p, err := strconv.Unquote(spec.Path.Value); err == nil && p == "C" {
			return true
		}
	}
	return false
}

// buildConstraint returns the file's //go:build or // +build constraint, or
// nil when it has none that parses. An unparsable constraint mentioning cgo
// is treated as satisfiable only with cgo, the safe direction.
func buildConstraint(src []byte) constraint.Expr {
	var plus []string
	for line := range strings.Lines(string(src)) {
		line = strings.TrimSpace(line)
		switch {
		case constraint.IsGoBuild(line):
			if expr, err := constraint.Parse(line); err == nil {
				return expr
			}
			if strings.Contains(line, "cgo") {
				return &constraint.TagExpr{Tag: "cgo"}
			}
			return nil
		case constraint.IsPlusBuild(line):
			plus = append(plus, line)
		case strings.HasPrefix(line, "package "):
			if len(plus) == 0 {
				return nil
			}
			// // +build lines are ORed; space-separated groups are ANDed
			// and comma-separated options within a group are ORed.
			var lines []string
			for _, l := range plus {
				var groups []string
				for _, group := range strings.Fields(strings.TrimSpace(strings.TrimPrefix(l, "// +build"))) {
					groups = append(groups, "("+strings.ReplaceAll(group, ",", " || ")+")")
				}
				lines = append(lines, "("+strings.Join(groups, " && ")+")")
			}
			expr, err := constraint.Parse("//go:build " + strings.Join(lines, " || "))
			if err != nil {
				if strings.Contains(strings.Join(plus, " "), "cgo") {
					return &constraint.TagExpr{Tag: "cgo"}
				}
				return nil
			}
			return expr
		}
	}
	return nil
}

// constraintCanHold reports whether expr can be true with the cgo tag fixed
// as given, over every assignment of the other tags it mentions.
func constraintCanHold(expr constraint.Expr, cgo bool) bool {
	var tags []string
	var collect func(constraint.Expr)
	collect = func(e constraint.Expr) {
		switch e := e.(type) {
		case *constraint.TagExpr:
			if e.Tag != "cgo" && e.Tag != "ignore" {
				tags = append(tags, e.Tag)
			}
		case *constraint.NotExpr:
			collect(e.X)
		case *constraint.AndExpr:
			collect(e.X)
			collect(e.Y)
		case *constraint.OrExpr:
			collect(e.X)
			collect(e.Y)
		}
	}
	collect(expr)
	if len(tags) > 16 {
		// Too many combinations to enumerate: assume it can hold either way,
		// which suppresses the negative conclusion.
		return true
	}
	for mask := range 1 << len(tags) {
		set := map[string]bool{"cgo": cgo}
		for i, tag := range tags {
			set[tag] = mask&(1<<i) != 0
		}
		if expr.Eval(func(tag string) bool { return set[tag] }) {
			return true
		}
	}
	return false
}

// depsCgoRisk reports whether any dependency of m may contain code that a
// CGO_ENABLED=0 scan cannot see. Dependencies are examined where the build
// would find them: the vendor directory, a local replace directory, or the
// module cache (govulncheck has already run, so modules it loaded are
// there). Anything that cannot be examined counts as a risk.
func depsCgoRisk(t *tree, m *goModule) bool {
	budget := 20000 // files examined across all dependencies
	moduleDir := filepath.Join(t.dir, filepath.FromSlash(m.dir))
	if _, err := os.Stat(filepath.Join(moduleDir, "vendor", "modules.txt")); err == nil {
		return scanDirCgoRisk(filepath.Join(moduleDir, "vendor"), &budget)
	}
	for modPath, version := range m.requires {
		dir := ""
		if repl, ok := m.replaceTo[modPath]; ok && modfile.IsDirectoryPath(repl) {
			dir = filepath.Join(moduleDir, filepath.FromSlash(repl))
		} else {
			if ok {
				modPath = repl // replaced by another module at the recorded version
			}
			escaped, err := module.EscapePath(modPath)
			if err != nil || version == "" {
				return true
			}
			dir = filepath.Join(moduleCacheDir(), filepath.FromSlash(escaped)+"@"+version)
		}
		if scanDirCgoRisk(dir, &budget) {
			return true
		}
	}
	return false
}

func moduleCacheDir() string {
	if dir := os.Getenv("GOMODCACHE"); dir != "" {
		return dir
	}
	if gopath := os.Getenv("GOPATH"); gopath != "" {
		return filepath.Join(filepath.SplitList(gopath)[0], "pkg", "mod")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "go", "pkg", "mod")
}

// scanDirCgoRisk examines the Go files below root. Missing, unreadable or
// oversized input is a risk: the negative conclusion needs a complete look.
func scanDirCgoRisk(root string, budget *int) bool {
	risk := false
	err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			risk = true
			return nil
		}
		if d.IsDir() {
			if name != root && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		if *budget <= 0 {
			risk = true
			return filepath.SkipAll
		}
		*budget--
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
			risk = true
			return nil
		}
		f, err := os.Open(name)
		if err != nil {
			risk = true
			return nil
		}
		src, err := io.ReadAll(io.LimitReader(f, maxFileSize))
		f.Close()
		if err != nil || fileCgoRisk(src) {
			risk = true
		}
		return nil
	})
	return risk || err != nil
}

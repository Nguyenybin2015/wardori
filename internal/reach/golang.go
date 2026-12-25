package reach

import (
	"context"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

type goModule struct {
	dir      string
	path     string
	direct   map[string]bool   // required module -> not marked "// indirect"
	replaced map[string]string // replacement module path -> import path
	hasTools bool
	imports  map[string]bool
	partial  bool // some source could not be examined, or is generated and missing
	usesCgo  bool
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
			direct: map[string]bool{}, replaced: map[string]string{}, imports: map[string]bool{},
		}
		for _, r := range mod.Require {
			m.direct[r.Mod.Path] = !r.Indirect
		}
		// ParseLax skips replace and tool directives, so read them strictly.
		if full, err := modfile.Parse(name, data, nil); err == nil {
			for _, r := range full.Replace {
				m.replaced[r.New.Path] = r.Old.Path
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
				m.usesCgo = m.usesCgo || p == "C"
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

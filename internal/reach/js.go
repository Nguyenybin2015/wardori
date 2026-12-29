package reach

import (
	"bytes"
	"context"
	"encoding/json"
	"path"
	"regexp"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// nodeBuiltins resolve to Node itself, or to an npm package of the same name
// when bundled for a browser. An import alone does not tell which.
var nodeBuiltins = set("assert async_hooks buffer child_process cluster console constants crypto " +
	"dgram diagnostics_channel dns domain events fs http http2 https inspector module net os path " +
	"perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls " +
	"trace_events tty url util v8 vm wasi worker_threads zlib")

// toolingName matches packages that are normally loaded by a tool through a
// config file, often under a shortened name, and never imported.
var toolingName = regexp.MustCompile(`(^|[-/@])(plugins?|presets?|loaders?|configs?|cli|types|eslint|babel|grunt|gulp|karma|jest|postcss|stylelint|prettier|webpack|rollup|vite|parcel|polyfills?|typescript)([-/]|$)`)

var (
	scriptTag = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script\s*>`)
	scriptSrc = regexp.MustCompile(`(?is)<script\b[^>]*\ssrc\s*=`)
)

type jsFile struct {
	name    string
	imports map[string]bool
	dynamic bool // loads a module whose name is computed
	uses    map[string][]model.Use
	loads   []jsLoad
}

func set(words string) map[string]bool {
	m := map[string]bool{}
	for w := range strings.FieldsSeq(words) {
		m[w] = true
	}
	return m
}

func isJS(name string) bool {
	return hasExt(name, ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro")
}

func isMinified(name string) bool {
	return strings.HasSuffix(name, ".min.js") || strings.HasSuffix(name, ".min.mjs") || strings.HasSuffix(name, ".bundle.js")
}

func analyzeJS(ctx context.Context, t *tree, dirs map[string]bool, fs []*model.Finding) {
	var files []jsFile
	for _, name := range t.files {
		if ctx.Err() != nil {
			return
		}
		if isJS(name) {
			if src := t.read(name); src != nil {
				files = append(files, parseJS(name, string(src)))
			}
		}
	}
	absent := map[useKey]bool{}
	used := map[useKey][]model.Use{}
	for _, f := range fs {
		name, scope := f.Package.Name, scopeOf(f)
		if nodeBuiltins[name] {
			continue
		}
		if importedJS(files, dirs, scope, name) {
			f.Reachability = model.ReachImported
			k := useKey{scope, name}
			if _, done := used[k]; !done {
				var all []model.Use
				for _, file := range files {
					if !isMinified(file.name) && uses(dirs, scope, file.name) {
						all = append(all, file.uses[name]...)
					}
				}
				used[k] = firstUses(all)
			}
			setUses(f, used[k], true)
			continue
		}
		if !f.Package.Direct || f.Package.File == "" {
			continue
		}
		k := useKey{scope, name}
		if _, done := absent[k]; !done {
			absent[k] = absentJS(ctx, t, files, scope, name)
		}
		if absent[k] {
			f.Reachability = model.ReachNotImported
		}
	}
}

func importedJS(files []jsFile, dirs map[string]bool, scope, name string) bool {
	for _, f := range files {
		// A committed bundle is third-party code more often than not.
		if f.imports[name] && !isMinified(f.name) && uses(dirs, scope, f.name) {
			return true
		}
	}
	return false
}

// absentJS reports whether it is safe to say that nothing in scope loads the
// direct dependency name. Any doubt gives false: computed module names, a
// mention in a config, string, stylesheet or npm script, a dependency that needs the
// package itself, or a file that could not be read.
func absentJS(ctx context.Context, t *tree, files []jsFile, scope, name string) bool {
	if toolingName.MatchString(name) || t.hasSkipped(scope) || !t.complete(scope, func(string) bool { return true }) {
		return false
	}
	searched := false
	for _, f := range files {
		if !within(scope, f.name) {
			continue
		}
		if f.dynamic || f.imports[name] {
			return false
		}
		searched = searched || !isMinified(f.name)
	}
	if !searched {
		return false
	}

	// Raw text, comments included, so a parser mistake cannot hide a use.
	inCode := regexp.MustCompile("([\"'`!~,]|node_modules/)" + regexp.QuoteMeta(name) + "[\"'`/!,?@]")
	mention := regexp.MustCompile(`(^|[^\w@/.-])` + regexp.QuoteMeta(name) + `($|[^\w-])|node_modules/` + regexp.QuoteMeta(name) + `($|[^\w-])`)
	declared, locked := false, false
	for _, file := range t.files {
		if ctx.Err() != nil {
			return false
		}
		if !within(scope, file) || hasExt(file, ".md", ".txt", ".rst", ".map", ".go", ".py", ".sum") {
			continue
		}
		data := t.read(file)
		if data == nil {
			return false
		}
		if isJS(file) {
			if inCode.Match(data) {
				return false
			}
			continue
		}
		switch path.Base(file) {
		case "package.json":
			direct, other := manifestMentions(data, name, mention)
			if other {
				return false
			}
			declared = declared || direct
		case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml":
			locked = true
			if hasDependent(path.Base(file), data, name) {
				return false
			}
		default:
			if mention.Match(data) {
				return false
			}
		}
	}
	return declared && locked
}

// manifestMentions looks for name in a package.json: as a dependency, and
// anywhere else (scripts, embedded tool config, npm aliases, overrides).
func manifestMentions(data []byte, name string, mention *regexp.Regexp) (dependency, other bool) {
	var manifest map[string]json.RawMessage
	if json.Unmarshal(data, &manifest) != nil {
		return false, true
	}
	for field, raw := range manifest {
		switch field {
		case "name", "description", "keywords", "version", "repository", "homepage", "bugs":
		case "dependencies", "devDependencies", "optionalDependencies":
			var deps map[string]string
			if json.Unmarshal(raw, &deps) != nil {
				return false, true
			}
			for dep, version := range deps {
				if dep == name {
					dependency = true
				}
				if strings.HasPrefix(version, "npm:"+name+"@") || version == "npm:"+name {
					other = true
				}
			}
		default:
			other = other || mention.Match(raw)
		}
	}
	return dependency, other
}

// hasDependent reports whether another locked package depends on name, in
// which case it can be loaded without any first-party import.
func hasDependent(lockfile string, data []byte, name string) bool {
	quoted := regexp.QuoteMeta(name)
	switch lockfile {
	case "yarn.lock": // dependencies are indented by four spaces
		if bytes.Contains(data[:min(len(data), 200)], []byte("yarn lockfile v1")) { // lacks peers
			return true
		}
		return regexp.MustCompile(`(?m)^ {4}["']?` + quoted + `["']?[ :]`).Match(data)
	case "pnpm-lock.yaml": // a version on the same line; the project's own entries are maps
		return regexp.MustCompile(`(?m)^ {6,}["']?` + quoted + `["']?:( *\S| *\n +optional:)`).Match(data)
	}
	type entry struct {
		Dependencies         map[string]json.RawMessage `json:"dependencies"`
		OptionalDependencies map[string]json.RawMessage `json:"optionalDependencies"`
		PeerDependencies     map[string]json.RawMessage `json:"peerDependencies"`
		PeerMeta             map[string]json.RawMessage `json:"peerDependenciesMeta"` // optional peers may only be here
		Requires             json.RawMessage            `json:"requires"`
	}
	var lock struct {
		Packages map[string]entry `json:"packages"`
	}
	if json.Unmarshal(data, &lock) != nil || len(lock.Packages) == 0 { // lockfile v1 lacks peers
		return true
	}
	for where, e := range lock.Packages {
		if !strings.Contains(where, "node_modules/") { // the project and its workspaces
			continue
		}
		if e.Dependencies[name] != nil || e.OptionalDependencies[name] != nil || e.PeerDependencies[name] != nil || e.PeerMeta[name] != nil {
			return true
		}
	}
	return false
}

func parseJS(name, src string) jsFile {
	f, code := jsFile{name: name, imports: map[string]bool{}}, src
	if hasExt(name, ".vue", ".svelte", ".astro") {
		only := blankLines(src)                            // only scripts stay, in their place
		if rest, ok := strings.CutPrefix(src, "---"); ok { // Astro front matter
			front, _, _ := strings.Cut(rest, "\n---")
			copy(only[len("---"):], front)
		}
		for _, m := range scriptTag.FindAllStringSubmatchIndex(src, -1) {
			copy(only[m[2]:], src[m[2]:m[3]])
			only[m[3]] = '\n' // ends a comment
		}
		f.dynamic = scriptSrc.MatchString(src) // the address may lead anywhere
		code = string(only)
	}
	toks := lexJS(code)
	f.scan(toks)
	f.uses = jsUses(name, src, toks, f.loads)
	return f
}

func (f *jsFile) scan(toks []jsToken) {
	at := func(i int) jsToken {
		if i < 0 || i >= len(toks) {
			return jsToken{kind: tokPunct}
		}
		return toks[i]
	}
	is := func(i int, kind tokenKind, text string) bool { t := at(i); return t.kind == kind && t.text == text }
	load := func(i int) {
		for spec := range strings.SplitSeq(at(i).text, "!") { // webpack inline loaders
			if name := npmName(spec); name != "" {
				f.imports[name] = true
				f.loads = append(f.loads, jsLoad{at(i).pos, name})
			}
		}
	}

	statement := false // inside "import ... from" or "export ... from"
	typeOnly := false
	for i, t := range toks {
		if t.kind == tokPunct {
			switch t.text {
			case ";", "=", "(":
				statement = false
			}
			continue
		}
		if t.kind != tokIdent {
			continue
		}
		member := is(i-1, tokPunct, ".") && !is(i-2, tokPunct, ".")
		switch {
		case (t.text == "import" || t.text == "export") && !member:
			next := at(i + 1)
			if t.text == "import" && next.kind == tokString {
				load(i + 1)
				continue
			}
			statement = true
			// Type imports are erased. "import type from 'x'" is not one.
			typeOnly = next.kind == tokIdent && next.text == "type" && !is(i+2, tokIdent, "from") && !is(i+2, tokPunct, ",")
		case t.text == "from" && statement && at(i+1).kind == tokString:
			if !typeOnly {
				load(i + 1)
			}
			statement = false
		}

		// require(x), require.resolve(x), module.require(x), import(x)
		arg := -1
		switch {
		case t.text == "import" && !member && is(i+1, tokPunct, "("):
			arg = i + 2
		case t.text == "require" && (!member || is(i-2, tokIdent, "module")):
			if is(i+1, tokPunct, "(") {
				arg = i + 2
			} else if is(i+1, tokPunct, ".") && is(i+2, tokIdent, "resolve") && is(i+3, tokPunct, "(") {
				arg = i + 4
			} else if !is(i+1, tokPunct, ".") {
				f.dynamic = true // passed around under another name
			}
		case t.text == "createRequire":
			f.dynamic = true
		}
		if arg < 0 {
			continue
		}
		switch a := at(arg); {
		case a.kind == tokString || a.kind == tokTemplate:
			partial := a.kind == tokTemplate || is(arg+1, tokPunct, "+")
			if !partial {
				load(arg)
			} else if name := npmName(a.text); name != "" && strings.HasPrefix(a.text, name+"/") {
				load(arg) // 'moment/locale/' + lang
			} else if !strings.HasPrefix(a.text, ".") {
				f.dynamic = true
			}
		case a.kind == tokIdent && (a.text == "path" || a.text == "__dirname" || a.text == "__filename"):
		default:
			f.dynamic = true
		}
	}
}

// blankLines keeps the length and the line breaks of s, and nothing else.
func blankLines(s string) []byte {
	b := []byte(s)
	for i := range b {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
	return b
}

// npmName returns the package part of a module specifier, or "".
func npmName(spec string) string {
	if rest, ok := strings.CutPrefix(spec, "npm:"); ok { // Deno
		at := strings.LastIndexByte(rest, '@')
		if at > 0 && !strings.Contains(rest[at:], "/") {
			rest = rest[:at]
		}
		spec = rest
	}
	if spec == "" || strings.ContainsAny(spec[:1], "./#~") || strings.ContainsAny(spec, ": \t\n\\") {
		return ""
	}
	spec, _, _ = strings.Cut(spec, "?") // Vite: "x/file?raw"
	first, rest, scoped := strings.Cut(spec, "/")
	if strings.HasPrefix(first, "@") {
		if second, _, _ := strings.Cut(rest, "/"); scoped && second != "" && first != "@" {
			return first + "/" + second
		}
		return ""
	}
	return first
}

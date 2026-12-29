package reach

import (
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

const (
	maxUses         = 10
	maxUseName      = 300  // characters, as the server accepts
	maxImportTokens = 1000 // of one statement, so that broken code takes no longer than its size
)

// useKey names a package in one project of the tree.
type useKey struct{ scope, name string }

// firstUses keeps the first use of each name, outside of tests if possible.
func firstUses(all []model.Use) []model.Use {
	tests := map[string]bool{}
	for _, u := range all {
		if _, ok := tests[u.File]; !ok {
			tests[u.File] = scanner.IsTestPath(u.File)
		}
	}
	before := func(a, b model.Use) int {
		if tests[a.File] != tests[b.File] {
			if tests[b.File] {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	}
	first := map[string]model.Use{}
	for _, u := range all {
		if old, ok := first[u.Name]; !ok || before(u, old) < 0 {
			first[u.Name] = u
		}
	}
	if len(first) > 1 {
		delete(first, "") // names say more than an import
	}
	return slices.SortedFunc(maps.Values(first), func(a, b model.Use) int { return cmp.Or(before(a, b), cmp.Compare(a.Name, b.Name)) })
}

// setUses says which names of an imported package the code uses, first those
// that the advisory mentions. Advisories do not say in a reliable way which
// function is vulnerable, so this proves nothing: it is for people and
// assistants that compare it with the advisory. Without names it points at an
// import. uses is from firstUses.
func setUses(f *model.Finding, uses []model.Use, anyFirstPart bool) {
	named := advisoryNames(f.Title + "\n" + f.Description)
	var others []model.Use
	f.Uses = nil
	for _, u := range uses {
		parts := strings.Split(u.Name, ".")
		if u.Name != "" && slices.ContainsFunc(named[parts[len(parts)-1]], func(n []string) bool { return sameName(parts, n, anyFirstPart) }) {
			u.InAdvisory = true
			f.Uses = append(f.Uses, u)
		} else {
			others = append(others, u)
		}
	}
	f.Uses = append(f.Uses, others...)
	f.Uses = slices.Clip(f.Uses[:min(maxUses, len(f.Uses))])
}

var (
	codeBlock = regexp.MustCompile("(?s)```.*?(```|$)")
	codeSpan  = regexp.MustCompile("`+([^`\n]+)`+")
	codeName  = regexp.MustCompile(`[\pL_$][\pL\pN_$]*(\.[\pL_$][\pL\pN_$]*)*`)
)

// advisoryNames returns what the text writes as code, split at the dots, by the last part.
func advisoryNames(text string) map[string][][]string {
	names := map[string][][]string{}
	add := func(name string) {
		parts := strings.Split(name, ".")
		last := parts[len(parts)-1]
		names[last] = append(names[last], parts)
	}
	text = codeBlock.ReplaceAllString(text, " ")
	for _, m := range codeSpan.FindAllStringSubmatch(text, -1) {
		for _, name := range codeName.FindAllString(m[1], -1) {
			add(name)
		}
	}
	for _, m := range codeName.FindAllStringIndex(text, -1) {
		if name := text[m[0]:m[1]]; strings.Contains(name, ".") || strings.HasPrefix(text[m[1]:], "(") {
			add(name)
		}
	}
	return names
}

// sameName compares from the end, as far as the shorter name goes. With
// anyFirstPart the advisory may start with a variable: "_.template".
func sameName(used, named []string, anyFirstPart bool) bool {
	n := min(len(used), len(named))
	for i := 1; i <= n; i++ {
		if used[len(used)-i] != named[len(named)-i] && !(anyFirstPart && i > 1 && i == len(named)) {
			return false
		}
	}
	return true
}

// lineCounter turns growing offsets into line numbers.
type lineCounter struct {
	src       string
	pos, line int
}

func (l *lineCounter) at(pos int) int {
	if pos < l.pos {
		l.pos, l.line = 0, 0
	}
	l.line += strings.Count(l.src[l.pos:pos], "\n")
	l.pos = pos
	return l.line + 1
}

type useList struct {
	file string
	list map[string][]model.Use // by package or module
	seen map[[2]string]bool
}

func newUseList(file string) useList {
	return useList{file, map[string][]model.Use{}, map[[2]string]bool{}}
}

func (u *useList) add(pkg, name string, line int) {
	if k := [2]string{pkg, name}; len(name) <= maxUseName && !u.seen[k] {
		u.seen[k] = true
		u.list[pkg] = append(u.list[pkg], model.Use{Name: name, File: u.file, Line: line})
	}
}

// ---- JavaScript

const maxJSParts = 3

type jsBinding struct {
	pkg  string
	path []string
}

// jsExport is what a module specifier stands for: the package, or the file of
// it that carries the name of an export, such as lodash/template.
func jsExport(spec string) (b jsBinding) {
	b.pkg = npmName(spec)
	spec = strings.TrimPrefix(spec, "npm:")
	if _, rest, ok := strings.Cut(spec, b.pkg+"/"); ok && b.pkg != "" {
		rest, _, _ = strings.Cut(rest, "?")
		name := path.Base(rest)
		name = strings.TrimSuffix(name, path.Ext(name))
		if name != "" && codeName.FindString(name) == name && name != "index" {
			b.path = []string{name}
		}
	}
	return b
}

func (b jsBinding) member(names ...string) jsBinding {
	p := slices.Clone(b.path)
	for _, n := range names {
		if n != "default" && len(p) < maxJSParts {
			p = append(p, n)
		}
	}
	return jsBinding{b.pkg, p}
}

func (b jsBinding) name() string {
	if len(b.path) == 0 {
		return b.pkg
	}
	return strings.Join(b.path, ".")
}

// jsLoad is a place that loads a package.
type jsLoad struct {
	pos int
	pkg string
}

func declares(t jsToken) bool {
	return t.kind == tokIdent && (t.text == "const" || t.text == "let" || t.text == "var")
}

// jsUses finds the names of packages that the tokens of a file use. others
// are all places that load one.
func jsUses(file, src string, toks []jsToken, others []jsLoad) map[string][]model.Use {
	at := func(i int) jsToken {
		if i < 0 || i >= len(toks) {
			return jsToken{kind: tokPunct}
		}
		return toks[i]
	}
	is := func(i int, text string) bool { return at(i).kind == tokPunct && at(i).text == text }
	word := func(i int, text string) bool { return at(i).kind == tokIdent && at(i).text == text }
	member := func(i int) bool { return is(i-1, ".") && !is(i-2, ".") }
	// chain reads ".a?.b!.c" from i.
	chain := func(i int) (names []string) {
		for {
			switch {
			case is(i, "?") && is(i+1, "."), is(i, "!") && is(i+1, "."):
				i++
			}
			if !is(i, ".") || at(i+1).kind != tokIdent {
				return names
			}
			name := at(i + 1).text
			if len(name) > maxUseName {
				name = name[:maxUseName+1] // too long to be reported
			}
			names = append(names, name)
			if len(names) > 2*maxJSParts {
				return names
			}
			i += 2
		}
	}
	bound := map[string]jsBinding{}
	skip := make([]bool, len(toks)) // tokens of imports
	skipTo := func(from, to int) {
		for i := max(0, from); i < min(to, len(toks)); i++ {
			skip[i] = true
		}
	}
	// names reads "{ a, b as c, d: e = 1 }" from i up to the brace that closes it.
	type pair struct{ export, local string }
	names := func(i int, separator string) (out []pair, end int) {
		depth := 0
		for last := min(len(toks), i+maxImportTokens); i+1 < last; {
			i++
			switch {
			case is(i, "{"), is(i, "["), is(i, "("):
				depth++
			case depth > 0 && (is(i, "}") || is(i, "]") || is(i, ")")):
				depth--
			case is(i, "}"), word(i, "import"), word(i, "export"): // the next statement: this one is broken
				return out, i + 1
			case depth == 0 && at(i).kind == tokIdent && (is(i-1, "{") || is(i-1, ",")):
				if separator == "as" && word(i, "type") && at(i+1).kind == tokIdent && !word(i+1, "as") {
					continue
				}
				p := pair{at(i).text, at(i).text}
				if at(i+1).text == separator && at(i+2).kind == tokIdent {
					p.local = at(i + 2).text
				}
				out = append(out, p)
			}
		}
		return out, i
	}
	var loads []jsLoad // imports, by offset

	for i, t := range toks {
		if t.kind != tokIdent || member(i) {
			continue
		}
		switch t.text {
		case "import":
			j := i + 1
			if is(j, "(") {
				break
			}
			if at(j).kind == tokString {
				loads = append(loads, jsLoad{t.pos, npmName(at(j).text)})
				continue
			}
			if word(j, "type") && !word(j+1, "from") && !is(j+1, ",") && !is(j+1, "=") {
				for last := min(len(toks), i+maxImportTokens); j < last && at(j).kind != tokString && !is(j, ";") && !word(j, "import"); {
					j++
				}
				skipTo(i, j+1)
				continue
			}
			var found []pair
			if at(j).kind == tokIdent {
				found = append(found, pair{"default", at(j).text})
				if j++; is(j, ",") {
					j++
				}
			}
			if is(j, "*") && word(j+1, "as") {
				found = append(found, pair{"default", at(j + 2).text})
				j += 3
			} else if is(j, "{") {
				var more []pair
				more, j = names(j, "as")
				found = append(found, more...)
			}
			if !word(j, "from") || at(j+1).kind != tokString {
				continue
			}
			b := jsExport(at(j + 1).text)
			loads = append(loads, jsLoad{t.pos, b.pkg})
			for _, p := range found {
				bound[p.local] = b.member(p.export)
			}
			skipTo(i, j+2)
			continue
		case "export":
			j := i + 1
			if is(j, "*") {
				for j++; j < i+4 && !word(j, "from"); {
					j++
				}
			} else if is(j, "{") {
				_, j = names(j, "as")
			}
			if word(j, "from") && at(j+1).kind == tokString {
				loads = append(loads, jsLoad{t.pos, npmName(at(j + 1).text)})
				skipTo(i, j+2)
			}
			continue
		}
		// require("x") and import("x")
		if (t.text != "require" && t.text != "import") || !is(i+1, "(") || at(i+2).kind != tokString || !is(i+3, ")") {
			continue
		}
		b := jsExport(at(i + 2).text)
		if b.pkg == "" {
			continue
		}
		loads = append(loads, jsLoad{t.pos, b.pkg})
		left := i - 1
		if t.text == "import" {
			if !word(left, "await") {
				continue
			}
			left--
		}
		if !is(left, "=") {
			continue
		}
		direct := b.member(chain(i + 4)...)
		// const x: T = require("x")
		typed := left - 1
		for typed > max(0, i-50) && !is(typed, ";") && !declares(at(typed)) {
			typed--
		}
		if typed++; declares(at(typed-1)) && is(typed, "{") {
			found, end := names(typed, ":")
			if end <= left {
				for _, p := range found {
					bound[p.local] = direct.member(p.export)
				}
				skipTo(typed, left)
				continue
			}
		}
		if declares(at(typed-1)) && at(typed).kind == tokIdent && is(typed+1, ":") {
			bound[at(typed).text] = direct
			skipTo(typed, left)
		} else if at(left-1).kind == tokIdent && !member(left-1) && !is(left-2, ":") {
			bound[at(left-1).text] = direct
			skipTo(left-1, left)
		} else if is(left-1, "}") {
			open := left - 2
			for depth := 0; open > max(0, i-maxImportTokens) && (depth > 0 || !is(open, "{")); open-- {
				if is(open, "}") {
					depth++
				} else if is(open, "{") {
					depth--
				}
			}
			found, _ := names(open, ":")
			for _, p := range found {
				bound[p.local] = direct.member(p.export)
			}
			skipTo(open, left)
		}
	}

	// isKey tells whether the name at i is a key, a member of a type, a method or a parameter with a type.
	isKey := func(i int) bool {
		if !is(i-1, "{") && !is(i-1, "}") && !is(i-1, ";") && !is(i-1, ",") && !is(i-1, "(") {
			return false
		}
		if is(i+1, ":") || is(i+1, "?") && is(i+2, ":") {
			return true
		}
		if !is(i+1, "(") || is(i-1, "(") {
			return false
		}
		depth := 0
		for j := i + 1; j < min(len(toks), i+100); j++ {
			if is(j, "(") {
				depth++
			} else if is(j, ")") {
				if depth--; depth == 0 {
					return is(j+1, "{")
				}
			}
		}
		return false
	}
	out := newUseList(file)
	lines := lineCounter{src: src}
	for i, t := range toks {
		for len(loads) > 0 && loads[0].pos == t.pos {
			if loads[0].pkg != "" {
				out.add(loads[0].pkg, "", lines.at(t.pos))
			}
			loads = loads[1:]
		}
		if t.kind != tokIdent || skip[i] || member(i) {
			continue
		}
		if t.text == "require" && is(i+1, "(") && at(i+2).kind == tokString && is(i+3, ")") {
			// Used on the spot: require("x").y, require("x")()
			if b := jsExport(at(i + 2).text); b.pkg != "" && (is(i+4, ".") || is(i+4, "(")) {
				b = b.member(chain(i + 4)...)
				out.add(b.pkg, b.name(), lines.at(t.pos))
			}
			continue
		}
		b, ok := bound[t.text]
		if !ok || declares(at(i-1)) || word(i-1, "function") || word(i-1, "class") || isKey(i) {
			continue
		}
		b = b.member(chain(i + 1)...)
		out.add(b.pkg, b.name(), lines.at(t.pos))
	}
	for _, l := range others { // found in another way, such as require.resolve
		if len(out.list[l.pkg]) == 0 {
			out.add(l.pkg, "", lines.at(l.pos))
		}
	}
	return out.list
}

// ---- Python

var (
	pythonBinding = regexp.MustCompile(`(?m)(?:^|[;:])[ \t]*(?:from[ \t]+([\w.]+)[ \t]+(import)\b|import[ \t]+([^\n;]*))`)
	pythonMembers = regexp.MustCompile(`^(?:\s*\.\s*[\pL_][\pL\pN_]*)+`)
	spaces        = regexp.MustCompile(`\s+`)
)

// pythonCode blanks comments, the text of strings and joined lines. Every byte keeps its place.
func pythonCode(src string) string {
	b := []byte(src)
	blank := func(from, to int, keepLines bool) {
		for i := from; i < min(to, len(b)); i++ {
			if b[i] != '\n' || !keepLines {
				b[i] = ' '
			}
		}
	}
	for i := 0; i < len(src); {
		switch c := src[i]; c {
		case '#':
			n := strings.IndexByte(src[i:], '\n')
			if n < 0 {
				n = len(src) - i
			}
			blank(i, i+n, true)
			i += n
		case '\\':
			n := 1
			if strings.HasPrefix(src[i:], "\\\r\n") {
				n = 3
			} else if strings.HasPrefix(src[i:], "\\\n") {
				n = 2
			}
			blank(i, i+n, false)
			i += n
		case '"', '\'':
			quote := src[i : i+1]
			if strings.HasPrefix(src[i:], strings.Repeat(quote, 3)) {
				quote = strings.Repeat(quote, 3)
			}
			end := i + len(quote)
			for end < len(src) && !strings.HasPrefix(src[end:], quote) && (len(quote) == 3 || src[end] != '\n') {
				if src[end] == '\\' {
					end++
				}
				end++
			}
			blank(i+1, end+len(quote)-1, len(quote) == 1)
			if end < len(src) && len(quote) == 1 && src[end] == '\n' {
				i = end
				continue
			}
			i = end + len(quote)
		default:
			i++
		}
	}
	return string(b)
}

// pythonUses finds the names of modules that a file uses, by their full names.
func pythonUses(file, src string) (uses []model.Use, imports []model.Use) {
	code := pythonCode(src)
	bound := map[string]string{}
	found := pythonBinding.FindAllStringSubmatchIndex(code, -1)
	group := func(m []int, n int) string {
		if m[2*n] < 0 {
			return ""
		}
		return code[m[2*n]:m[2*n+1]]
	}
	lines := lineCounter{src: src}
	closing := 0 // the next ")", or the end of the file when there is none
	for i, m := range found {
		from, list := group(m, 1), group(m, 3)
		if from != "" {
			end := m[1]
			for end < len(code) && (code[end] == ' ' || code[end] == '\t') {
				end++
			}
			if end < len(code) && code[end] == '(' {
				if closing <= end {
					if n := strings.IndexByte(code[end:], ')'); n >= 0 {
						closing = end + n
					} else {
						closing = len(code)
					}
				}
				if closing == len(code) {
					continue // broken
				}
				end = closing
			} else if n := strings.IndexAny(code[end:], "\n;"); n >= 0 {
				end += n
			} else {
				end = len(code)
			}
			list = code[m[1]:end]
			found[i][1] = end
		}
		if strings.HasPrefix(from, ".") {
			continue
		}
		start := m[2]
		if start < 0 {
			start = m[6]
		}
		line := lines.at(start)
		for item := range strings.SplitSeq(strings.Trim(list, "() \t\r\n"), ",") {
			words := strings.Fields(item)
			if len(words) == 0 || !dottedName.MatchString(words[0]) {
				if from != "" {
					imports = append(imports, model.Use{Name: from, File: file, Line: line})
				}
				continue
			}
			name, local := words[0], words[0]
			if from != "" {
				name = from + "." + name
			}
			imports = append(imports, model.Use{Name: name, File: file, Line: line})
			switch {
			case len(words) == 3 && words[1] == "as":
				local = words[2]
			case from == "":
				name, _, _ = strings.Cut(name, ".")
				local = name
			}
			if len(name) <= maxUseName {
				bound[local] = name
			}
		}
	}
	lines = lineCounter{src: src}
	for _, m := range pythonDynamic.FindAllStringSubmatchIndex(src, -1) {
		imports = append(imports, model.Use{Name: src[m[2]:m[3]], File: file, Line: lines.at(m[0])})
	}

	lines = lineCounter{src: src}
	seen := map[string]bool{}
	next := 0
	for pos := 0; pos < len(code); {
		if !isIdent(code[pos]) {
			pos++
			continue
		}
		start, end := pos, pos
		for end < len(code) && isIdent(code[end]) {
			end++
		}
		pos = end
		first := code[start:end]
		name, ok := bound[first]
		if !ok {
			continue
		}
		for next < len(found) && found[next][1] <= start {
			next++
		}
		if next < len(found) && end > found[next][0] {
			continue // inside of an import
		}
		var rest string
		if m := pythonMembers.FindString(code[end:min(len(code), end+4*maxUseName)]); m != "" {
			rest = spaces.ReplaceAllString(m, "")
			end += len(m)
			pos = end
		}
		before, after := strings.TrimRight(code[:start], " \t"), strings.TrimLeft(code[end:min(len(code), end+20)], " \t")
		if strings.HasSuffix(before, ".") {
			continue
		}
		if rest == "" && (strings.HasPrefix(after, "=") && !strings.HasPrefix(after, "==") || strings.HasSuffix(before, "def") || strings.HasSuffix(before, "class")) {
			continue // a keyword argument, or another thing with this name
		}
		parts := strings.Split(name+rest, ".")
		name = strings.Join(parts[:min(5, len(parts))], ".")
		if len(name) <= maxUseName && !seen[name] {
			seen[name] = true
			uses = append(uses, model.Use{Name: name, File: file, Line: lines.at(start)})
		}
	}
	return uses, imports
}

func inModule(name, module string) bool {
	return name == module || strings.HasPrefix(name, module+".")
}

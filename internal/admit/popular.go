package admit

import (
	"embed"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed popular/*.txt
var popularFiles embed.FS

var (
	separators = regexp.MustCompile(`[-_.]+`)
	goMajor    = regexp.MustCompile(`/v[0-9]+$`)
	homoglyphs = strings.NewReplacer("rn", "m", "vv", "w", "0", "o", "1", "l")
)

// Words that are added to a popular name to make a plausible new one.
var affixes = []string{"js", "py", "python", "python3", "node", "nodejs", "lib", "libs", "util", "utils", "core", "official", "dev", "sdk"}

type match struct {
	to       string
	kind     string
	distance int
}

type known struct {
	name   string // as in the corpus
	key    string // normalized and lower case
	joined string // key without separators
	glyphs string
	tokens string // its words, sorted
}

type corpus struct {
	exact  map[string]bool
	list   []known // most popular first
	scopes []string
}

var corpora = map[Ecosystem]func() *corpus{
	NPM:   sync.OnceValue(func() *corpus { return load(NPM, "npm") }),
	PyPI:  sync.OnceValue(func() *corpus { return load(PyPI, "pypi") }),
	Go:    sync.OnceValue(func() *corpus { return load(Go, "go") }),
	Cargo: sync.OnceValue(func() *corpus { return load(Cargo, "crates") }),
}

func load(e Ecosystem, file string) *corpus {
	data, err := popularFiles.ReadFile("popular/" + file + ".txt")
	if err != nil {
		panic(err) // embedded
	}
	c := &corpus{exact: map[string]bool{}}
	for line := range strings.Lines(string(data)) {
		name := strings.TrimSpace(line)
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		c.exact[normalize(e, name)] = true
		k := known{name: name, key: compareKey(e, name)}
		k.joined = join(k.key)
		k.glyphs = homoglyphs.Replace(k.joined)
		k.tokens = sortedWords(k.key)
		c.list = append(c.list, k)
		if scope, _, ok := strings.Cut(k.key, "/"); ok && e == NPM && !slices.Contains(c.scopes, scope) {
			c.scopes = append(c.scopes, scope)
		}
	}
	return c
}

// normalize gives the names that a registry treats as one the same form.
func normalize(e Ecosystem, name string) string {
	switch e {
	case PyPI:
		return strings.ToLower(separators.ReplaceAllString(name, "-")) // PEP 503
	case Cargo:
		return strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	}
	return name
}

func compareKey(e Ecosystem, name string) string {
	key := strings.ToLower(normalize(e, name))
	if e == Go {
		key = goMajor.ReplaceAllString(key, "") // v4 and v5 are one module
	}
	return key
}

func join(key string) string {
	return strings.NewReplacer("-", "", "_", "", ".", "", "@", "", "/", "").Replace(key)
}

func words(key string) []string {
	return strings.FieldsFunc(key, func(r rune) bool { return strings.ContainsRune("-_.@/", r) })
}

func sortedWords(key string) string {
	w := words(key)
	slices.Sort(w)
	return strings.Join(w, "-")
}

func isPopular(e Ecosystem, name string) bool {
	c, ok := corpora[e]
	return ok && c().exact[normalize(e, name)]
}

// combosquat reports the popular package that name imitates, if name is not
// popular itself.
func combosquat(e Ecosystem, name string) (match, bool) {
	load, ok := corpora[e]
	if !ok || name == "" || len(name) > maxName || isPopular(e, name) {
		return match{}, false
	}
	c := load()
	key := compareKey(e, name)
	// Only the owner of an npm scope can publish in it, so a scoped name can
	// only imitate with its scope.
	if e == NPM && strings.HasPrefix(key, "@") {
		return c.scopeSquat(key)
	}
	find := func(kind string, same func(known) bool) (match, bool) {
		if i := slices.IndexFunc(c.list, same); i >= 0 {
			return match{to: c.list[i].name, kind: kind}, true
		}
		return match{}, false
	}
	if e == Go && slices.ContainsFunc(c.list, func(k known) bool { return k.key == key }) {
		return match{}, false // another major version
	}
	joined := join(key)
	if len(joined) < 4 {
		return match{}, false
	}
	if e != Go {
		if m, ok := find("separator", func(k known) bool { return k.joined == joined }); ok {
			return m, true
		}
		glyphs := homoglyphs.Replace(joined)
		if m, ok := find("homoglyph", func(k known) bool { return k.glyphs == glyphs }); ok {
			return m, true
		}
		if tokens := sortedWords(key); strings.Contains(tokens, "-") {
			if m, ok := find("token_order", func(k known) bool { return k.tokens == tokens }); ok {
				return m, true
			}
		}
		w := words(key)
		for len(w) > 1 && slices.Contains(affixes, w[0]) {
			w = w[1:]
		}
		for len(w) > 1 && slices.Contains(affixes, w[len(w)-1]) {
			w = w[:len(w)-1]
		}
		if base := strings.Join(w, ""); base != joined && len(base) >= 4 {
			if m, ok := find("affix", func(k known) bool { return k.joined == base }); ok {
				return m, true
			}
		}
	}
	best := match{kind: "edit_distance", distance: 3}
	for _, k := range c.list {
		limit := 1
		if e != Go && min(len(key), len(k.key)) >= 9 {
			limit = 2
		}
		limit = min(limit, best.distance-1)
		if len(k.key) < 4 || abs(len(k.key)-len(key)) > limit {
			continue
		}
		if d := distance(key, k.key); d <= limit {
			best.to, best.distance = k.name, d
		}
	}
	return best, best.to != ""
}

// scopeSquat finds @scoep/name for @scope/name.
func (c *corpus) scopeSquat(key string) (match, bool) {
	scope, base, ok := strings.Cut(key, "/")
	if !ok || len(scope) < 5 || slices.Contains(c.scopes, scope) {
		return match{}, false
	}
	for _, k := range c.list {
		s, b, ok := strings.Cut(k.key, "/")
		if ok && b == base && distance(s, scope) == 1 {
			return match{to: k.name, kind: "scope", distance: 1}, true
		}
	}
	return match{}, false
}

func abs(n int) int { return max(n, -n) }

// distance is the Damerau-Levenshtein distance (optimal string alignment).
func distance(a, b string) int {
	prev2, prev, cur := make([]int, len(b)+1), make([]int, len(b)+1), make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return prev[len(b)]
}

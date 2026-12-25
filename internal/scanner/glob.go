package scanner

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/policy"
)

// Third-party code and tool caches, never first-party source. thirdPartyDirs
// adds the vendor directories.
var thirdParty = []string{"**/node_modules/", "**/.git/", "**/bower_components/", "**/.venv/", "**/venv/", "**/.tox/", "**/.next/", "**/.nuxt/", "**/.terraform/"}

// globs filters results by policy.MatchGlob, which defines what an exclude
// means. The translations below only save scanners from reading excluded files.
type globs []string

func (g globs) match(file string) bool {
	return slices.ContainsFunc(g, func(p string) bool { return policy.MatchGlob(p, file) })
}

// dirGlob returns the directory part of a pattern that covers a whole directory.
func dirGlob(p string) (string, bool) {
	p = strings.TrimPrefix(p, "./")
	for _, suffix := range []string{"/**", "/"} {
		if d, ok := strings.CutSuffix(p, suffix); ok && d != "" && d != "**" {
			return d, true
		}
	}
	return "", false
}

// dirGlobs returns the directories covered by patterns.
func dirGlobs(patterns ...[]string) []string {
	var out []string
	for _, p := range slices.Concat(patterns...) {
		if d, ok := dirGlob(p); ok {
			out = append(out, d)
		}
	}
	return out
}

// globExpr writes a policy glob as an unanchored regular expression.
func globExpr(glob string) string {
	glob = strings.TrimPrefix(glob, "./")
	if strings.HasSuffix(glob, "/") {
		glob += "**"
	}
	var b strings.Builder
	for i := 0; i < len(glob); {
		switch {
		case strings.HasPrefix(glob[i:], "**/") && (i == 0 || glob[i-1] == '/'):
			b.WriteString(`(?:[^/]+/)*`)
			i += 3
		case strings.HasPrefix(glob[i:], "**"):
			b.WriteString(`.*`)
			i += 2
		case glob[i] == '*':
			b.WriteString(`[^/]*`)
			i++
		case glob[i] == '?':
			b.WriteString(`[^/]`)
			i++
		default:
			n := i + 1
			for n < len(glob) && glob[n] != '*' && glob[n] != '?' {
				n++
			}
			b.WriteString(regexp.QuoteMeta(glob[i:n]))
			i = n
		}
	}
	return b.String()
}

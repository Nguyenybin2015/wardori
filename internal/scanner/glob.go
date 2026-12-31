package scanner

import (
	"io/fs"
	"path/filepath"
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
	p = policy.NormalizeGlob(p)
	if d, ok := strings.CutSuffix(p, "/**"); ok && d != "" && d != "**" {
		return d, true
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

var plainGlob = regexp.MustCompile(`^[A-Za-z0-9_.*/-]+$`)

// fileGlobs returns the patterns for files that a scanner with gitignore syntax
// can apply itself. There a pattern that matches a directory also hides all
// files in it, so **/*.js would hide next.js/server.ts: such patterns are left
// to the filter of the results, as is every pattern that may not mean the same
// in both syntaxes, for example with spaces, brackets or question marks.
func fileGlobs(root string, patterns []string) []string {
	var out []string
	for _, p := range patterns {
		if _, dir := dirGlob(p); dir || !plainGlob.MatchString(p) {
			continue
		}
		if p = policy.NormalizeGlob(p); p != "." && p != "**" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || name == root {
			return nil // what cannot be read cannot be scanned either
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if globs(thirdParty).match(rel + "/x") { // never scanned
			return filepath.SkipDir
		}
		out = slices.DeleteFunc(out, func(p string) bool { return policy.MatchGlob(p, rel) })
		return nil
	})
	if err != nil {
		return nil
	}
	return out
}

// globExpr writes a policy glob as an unanchored regular expression.
func globExpr(glob string) string {
	glob = policy.NormalizeGlob(glob)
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

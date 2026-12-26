package scanner

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

const mask = "***"

var (
	knownSecret = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[A-Z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[\w-]{16,}|xox[a-z]-[\w-]{8,}|[srp]k_(?:live|test)_[A-Za-z0-9]{8,}|sk-[\w-]{16,}|AIza[\w-]{30,}|npm_[A-Za-z0-9]{30,}|eyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?)`)
	pemBlock    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)[^-]*-----.*?(?:-----END [^-]*-----|\z)`)
	urlUserinfo = regexp.MustCompile(`(://[^\s/:@"'` + "`" + `]*:)[^\s/@"'` + "`" + `]+@`)
	bearer      = regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{12,}`)

	secretName = `[\w.\[\]"'-]*(?:passw(?:or)?d|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|credential|auth)[\w.-]*["'\]]*`
	// Multi-line Python triple-quoted strings, C# raw strings and C# verbatim
	// strings (with "" escapes), also matching truncated literals that lost
	// their closing delimiter.
	tripleExpr     = buildTripleExpr()
	assignedTriple = regexp.MustCompile(`(?is)(` + secretName + `\s*(?::\s*[\w<>\[\], |]+=|=>|:=|[:=]=*)\s*(?:[a-z]{0,2}|\$+)?)` + `(` + tripleExpr + `)`)
	// name = "value", "name": "value", name := `value`, name == 'value'
	assignedLiteral = regexp.MustCompile(`(?i)(` + secretName + `\s*(?::\s*[\w<>\[\], |]+=|=>|:=|[:=]=*)\s*[a-z@$]{0,2})("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|` + "`[^`]*`" + `)`)
	// NAME=value as in .env files, YAML and Dockerfiles
	assignedBare = regexp.MustCompile(`(?i)(` + secretName + `\s*[:=]\s*)([^\s"'` + "`" + `,;(){}\[\]$]{6,})(\s|$)`)
	// Dockerfile ENV KEY value (space-separated): multiline triple/verbatim, quoted, or continuation lines.
	dockerfileEnvTriple = regexp.MustCompile(`(?ims)(^\s*ENV\s+` + secretName + `[ \t]+)(?:[a-z]{0,2}|\$+)?(` + tripleExpr + `)`)
	dockerfileEnvQuoted = regexp.MustCompile(`(?ims)(^\s*ENV\s+` + secretName + `[ \t]+)(?:"(?:[^"\\]|\\[\s\S])*(?:"|\\?\z)|'(?:[^'\\]|\\[\s\S])*(?:'|\\?\z)|` + "`[^`]*(?:`|\\z)" + `)`)
	// One line of a bare ENV value. A backslash followed by blanks and a
	// newline is a continuation, not an escaped blank, so it must not be
	// consumed here; the continuation group below handles it.
	dockerValue   = `(?:[^\r\n\\]|\\[^\r\n \t]|\\[ \t]+[^\r\n \t])*`
	dockerfileEnv = regexp.MustCompile(`(?im)(^\s*ENV\s+` + secretName + `[ \t]+)(?:\\[ \t]*\r?\n[ \t]*)*\S` + dockerValue + `(?:\\[ \t]*\r?\n` + dockerValue + `)*(?:\\[ \t]*)?`)

	literal = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|` + "`[^`]*`")
	opaque  = regexp.MustCompile(`^[A-Za-z0-9+/_=.-]{20,}$`)
)

// Redact masks everything in s that looks like a credential.
func Redact(s string) string { return redact(s) }

// redact masks everything in s that looks like a credential.
func redact(s string) string {
	s = pemBlock.ReplaceAllString(s, mask)
	s = knownSecret.ReplaceAllString(s, mask)
	s = urlUserinfo.ReplaceAllString(s, "${1}"+mask+"@")
	s = bearer.ReplaceAllString(s, "${1} "+mask)
	s = assignedTriple.ReplaceAllString(s, `${1}"`+mask+`"`)
	s = dockerfileEnvTriple.ReplaceAllString(s, `${1}"`+mask+`"`)
	s = dockerfileEnvQuoted.ReplaceAllString(s, `${1}"`+mask+`"`)
	s = assignedLiteral.ReplaceAllString(s, `${1}"`+mask+`"`)
	s = assignedBare.ReplaceAllString(s, "${1}"+mask+"${3}")
	s = dockerfileEnv.ReplaceAllString(s, "${1}"+mask)
	return literal.ReplaceAllStringFunc(s, func(lit string) string {
		if v := lit[1 : len(lit)-1]; opaque.MatchString(v) && random(v) {
			return `"` + mask + `"`
		}
		return lit
	})
}

// buildTripleExpr matches multi-line string literals. A C# raw string opens
// with a run of N quotes (N >= 3), may contain shorter quote runs, and closes
// with a run of N; RE2 has no backreferences, so enumerate N. Longer runs
// come first so """" is not read as a triple-quoted string holding a quote.
func buildTripleExpr() string {
	var parts []string
	for n := 8; n >= 4; n-- {
		q := strings.Repeat(`"`, n)
		parts = append(parts, q+`(?:[^"]|"{1,`+strconv.Itoa(n-1)+`}[^"])*?(?:`+q+`|\z)`)
	}
	parts = append(parts,
		`"""(?:[^\\]|\\.)*?(?:"""|\\?\z)`,
		`'''(?:[^\\]|\\.)*?(?:'''|\\?\z)`,
		`(?:@\$|\$@|@)"(?:""|[^"])*(?:"|\z)`,
	)
	return strings.Join(parts, "|")
}

// redactLiterals masks every string literal, for rules about hard-coded secrets.
func redactLiterals(s string) string {
	return redact(maskLiterals(s))
}

// maskLiterals replaces each string literal in s with the mask, scanning left
// to right so a delimiter inside an earlier literal (the """ in '"""') is
// never mistaken for the start of the next one.
func maskLiterals(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		end, ok := literalEnd(s, i)
		if !ok {
			b.WriteByte(s[i])
			i++
			continue
		}
		b.WriteString(`"` + mask + `"`)
		i = end
	}
	return b.String()
}

// literalEnd returns the end of the string literal starting at s[i], or
// false when s[i] does not start one. A literal cut off by the end of the
// snippet still counts, so its contents are masked.
func literalEnd(s string, i int) (int, bool) {
	// C# verbatim strings: @"...", $@"...", @$"...", with "" as an escaped quote.
	if rest := s[i:]; strings.HasPrefix(rest, `@"`) || strings.HasPrefix(rest, `$@"`) || strings.HasPrefix(rest, `@$"`) {
		j := i + strings.IndexByte(rest, '"') + 1
		for j < len(s) {
			if s[j] != '"' {
				j++
				continue
			}
			if j+1 < len(s) && s[j+1] == '"' {
				j += 2
				continue
			}
			return j + 1, true
		}
		return len(s), true
	}
	switch c := s[i]; c {
	case '"', '\'':
		run := 0
		for i+run < len(s) && s[i+run] == c {
			run++
		}
		if run >= 3 {
			// Triple-quoted or raw string: only a run at least as long as
			// the opening one closes it.
			for j := i + run; j < len(s); {
				switch {
				case s[j] == '\\':
					j += 2
				case s[j] == c:
					n := 0
					for j+n < len(s) && s[j+n] == c {
						n++
					}
					if n >= run {
						return j + n, true
					}
					j += n
				default:
					j++
				}
			}
			return len(s), true
		}
		if run == 2 {
			return i + 2, true // empty string
		}
		// An apostrophe inside a word (don't) opens nothing.
		if c == '\'' && i > 0 && isWordByte(s[i-1]) && i+1 < len(s) && isWordByte(s[i+1]) {
			return 0, false
		}
		for j := i + 1; j < len(s) && s[j] != '\n'; j++ {
			switch s[j] {
			case '\\':
				j++
			case c:
				return j + 1, true
			}
		}
		return 0, false // no closing quote on this line
	case '`':
		if j := strings.IndexByte(s[i+1:], '`'); j >= 0 {
			return i + j + 2, true
		}
		return len(s), true
	}
	return 0, false
}

func isWordByte(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// random tells keys from identifiers and paths: digits and letters, high entropy.
func random(s string) bool {
	if !strings.ContainsAny(s, "0123456789") {
		return false
	}
	var counts [256]float64
	for i := range len(s) {
		counts[s[i]]++
	}
	var bits float64
	for _, n := range counts {
		if n > 0 {
			p := n / float64(len(s))
			bits -= p * math.Log2(p)
		}
	}
	return bits > 3.3
}

const (
	maxSnippet     = 1000
	maxSnippetLine = 10
)

func snippet(s string) string {
	lines := strings.Split(strings.Trim(s, "\r\n"), "\n")
	if len(lines) > maxSnippetLine {
		lines = append(lines[:maxSnippetLine], "…")
	}
	return truncate(strings.TrimRight(strings.Join(lines, "\n"), " \t\r\n"), maxSnippet)
}

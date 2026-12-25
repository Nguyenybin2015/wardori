package scanner

import (
	"math"
	"regexp"
	"strings"
)

const mask = "***"

var (
	knownSecret = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[A-Z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[\w-]{16,}|xox[a-z]-[\w-]{8,}|[srp]k_(?:live|test)_[A-Za-z0-9]{8,}|sk-[\w-]{16,}|AIza[\w-]{30,}|npm_[A-Za-z0-9]{30,}|eyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?)`)
	pemBlock    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)[^-]*-----.*?(?:-----END [^-]*-----|\z)`)
	urlUserinfo = regexp.MustCompile(`(://[^\s/:@"'` + "`" + `]*:)[^\s/@"'` + "`" + `]+@`)
	bearer      = regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{12,}`)

	secretName = `[\w.\[\]"'-]*(?:passw(?:or)?d|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|credential|auth)[\w.-]*["'\]]*`
	// Multi-line Python triple-quoted strings and C# verbatim strings (with "" escapes),
	// also matching truncated literals that lost their closing delimiter.
	tripleExpr     = `"""(?:[^\\]|\\.)*?(?:"""|\\?\z)|'''(?:[^\\]|\\.)*?(?:'''|\\?\z)|(?:@\$|\$@|@)"(?:""|[^"])*(?:"|\z)`
	tripleLiteral  = regexp.MustCompile(`(?s)` + tripleExpr)
	assignedTriple = regexp.MustCompile(`(?is)(` + secretName + `\s*(?::\s*[\w<>\[\], |]+=|=>|:=|[:=]=*)\s*(?:[a-z]{0,2}|\$+)?)` + `(` + tripleExpr + `)`)
	// name = "value", "name": "value", name := `value`, name == 'value'
	assignedLiteral = regexp.MustCompile(`(?i)(` + secretName + `\s*(?::\s*[\w<>\[\], |]+=|=>|:=|[:=]=*)\s*[a-z@$]{0,2})("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|` + "`[^`]*`" + `)`)
	// NAME=value as in .env files, YAML and Dockerfiles
	assignedBare = regexp.MustCompile(`(?i)(` + secretName + `\s*[:=]\s*)([^\s"'` + "`" + `,;(){}\[\]$]{6,})(\s|$)`)
	// Dockerfile ENV KEY value (space-separated): multiline triple/verbatim, quoted, or continuation lines.
	dockerfileEnvTriple = regexp.MustCompile(`(?ims)(^\s*ENV\s+` + secretName + `[ \t]+)(?:[a-z]{0,2}|\$+)?(` + tripleExpr + `)`)
	dockerfileEnvQuoted = regexp.MustCompile(`(?ims)(^\s*ENV\s+` + secretName + `[ \t]+)(?:"(?:[^"\\]|\\[\s\S])*(?:"|\\?\z)|'(?:[^'\\]|\\[\s\S])*(?:'|\\?\z)|` + "`[^`]*(?:`|\\z)" + `)`)
	dockerfileEnv       = regexp.MustCompile(`(?im)(^\s*ENV\s+` + secretName + `[ \t]+)(?:\\[ \t]*\r?\n[ \t]*)*\S(?:[^\r\n\\]|\\[^\r\n])*(?:\\[ \t]*\r?\n(?:[^\r\n\\]|\\[^\r\n])*)*\\?`)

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

// redactLiterals masks every string literal, for rules about hard-coded secrets.
func redactLiterals(s string) string {
	s = tripleLiteral.ReplaceAllString(s, `"`+mask+`"`)
	return redact(literal.ReplaceAllString(s, `"`+mask+`"`))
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

package reach

import "strings"

type tokenKind byte

const (
	tokIdent    tokenKind = iota
	tokString             // text is the value, without quotes
	tokTemplate           // template literal with ${}; text is the part before it
	tokPunct
)

type jsToken struct {
	kind tokenKind
	text string
	pos  int // offset of its start
}

// lexJS splits JavaScript or TypeScript into tokens, dropping comments, regular
// expressions and numbers. It is tolerant: JSX text and syntax errors give odd
// tokens but never stop it.
func lexJS(src string) []jsToken {
	var (
		toks   []jsToken
		braces []bool // for each open "{", whether it is a template's "${"
	)
	start := 0
	add := func(k tokenKind, s string) { toks = append(toks, jsToken{k, s, start}) }

	// template reads literal text from i up to the closing backtick or "${".
	template := func(i int) (text string, next int, open bool) {
		start := i
		for i < len(src) {
			switch {
			case src[i] == '\\':
				i += 2
			case src[i] == '`':
				return src[start:i], i + 1, false
			case strings.HasPrefix(src[i:], "${"):
				return src[start:i], i + 2, true
			default:
				i++
			}
		}
		return src[start:], len(src), false
	}

	for i := 0; i < len(src); {
		c := src[i]
		start = i
		switch {
		case strings.HasPrefix(src[i:], "//"):
			n := strings.IndexByte(src[i:], '\n')
			if n < 0 {
				return toks
			}
			i += n
		case strings.HasPrefix(src[i:], "/*"):
			n := strings.Index(src[i+2:], "*/")
			if n < 0 {
				return toks
			}
			i += n + 4
		case c == '"' || c == '\'':
			end := i + 1
			for end < len(src) && src[end] != c && src[end] != '\n' {
				if src[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(src) || src[end] != c { // an apostrophe in JSX text
				add(tokPunct, string(c))
				i++
				continue
			}
			add(tokString, src[i+1:end])
			i = end + 1
		case c == '`':
			text, next, open := template(i + 1)
			i = next
			if open {
				add(tokTemplate, text)
				braces = append(braces, true)
			} else {
				add(tokString, text)
			}
		case c == '/' && regexAllowed(toks):
			if n := regexLen(src[i:]); n > 0 {
				i += n
				add(tokPunct, "/re/")
			} else {
				add(tokPunct, "/")
				i++
			}
		case c == '{':
			braces = append(braces, false)
			add(tokPunct, "{")
			i++
		case c == '}':
			i++
			if n := len(braces); n > 0 {
				inTemplate := braces[n-1]
				braces = braces[:n-1]
				if inTemplate {
					_, next, open := template(i)
					i = next
					if open {
						braces = append(braces, true)
					}
					add(tokPunct, "`")
					continue
				}
			}
			add(tokPunct, "}")
		case isIdent(c):
			end := i + 1
			for end < len(src) && isIdent(src[end]) {
				end++
			}
			add(tokIdent, src[i:end])
			i = end
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		default:
			add(tokPunct, string(c))
			i++
		}
	}
	return toks
}

func isIdent(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// regexAllowed tells whether a slash starts a regular expression, not a division.
func regexAllowed(toks []jsToken) bool {
	if len(toks) == 0 {
		return true
	}
	switch last := toks[len(toks)-1]; last.kind {
	case tokPunct:
		return last.text != ")" && last.text != "]" && last.text != "}" && last.text != "`" && last.text != "<"
	case tokIdent:
		switch last.text {
		case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "await", "yield":
			return true
		}
	}
	return false
}

// regexLen returns the length of the literal at the start of s, or 0.
func regexLen(s string) int {
	class := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\n':
			return 0
		case '\\':
			i++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				return i + 1
			}
		}
	}
	return 0
}

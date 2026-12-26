package policy

import (
	"errors"
	"path"
	"regexp"
	"strings"
	"sync"
)

var globCache sync.Map // pattern -> *regexp.Regexp

// MatchGlob reports whether a slash-separated relative path matches pattern.
// The pattern covers the whole path. * and ? stay inside one path segment, **
// spans any number of them, and a trailing slash means everything below. All
// other characters, brackets included, are literal: Next.js uses "[id]" as a
// directory name.
func MatchGlob(pattern, name string) bool {
	if pattern == "" || name == "" {
		return false
	}
	re, ok := globCache.Load(pattern)
	if !ok {
		re, _ = globCache.LoadOrStore(pattern, compileGlob(pattern))
	}
	return re.(*regexp.Regexp).MatchString(path.Clean(name))
}

// NormalizeGlob collapses duplicate slashes, "." segments, and consecutive "**"
// segments while keeping a trailing slash equivalent to "/**".
func NormalizeGlob(pattern string) string {
	trailingSlash := strings.HasSuffix(pattern, "/")
	var parts []string
	for seg := range strings.SplitSeq(pattern, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == "**" && len(parts) > 0 && parts[len(parts)-1] == "**" {
			continue
		}
		parts = append(parts, seg)
	}
	joined := strings.Join(parts, "/")
	if trailingSlash {
		if joined == "" || joined == "**" {
			return "**"
		}
		if strings.HasSuffix(joined, "/**") {
			return joined
		}
		return joined + "/**"
	}
	if joined == "" && pattern != "" {
		return "."
	}
	return joined
}

func compileGlob(pattern string) *regexp.Regexp {
	pattern = NormalizeGlob(pattern)
	var b strings.Builder
	b.WriteString(`(?s)\A`)
	for i := 0; i < len(pattern); {
		rest := pattern[i:]
		segmentStart := i == 0 || pattern[i-1] == '/'
		switch {
		case segmentStart && strings.HasPrefix(rest, "**/"):
			b.WriteString(`(?:[^/]+/)*`)
			i += 3
		case strings.HasPrefix(rest, "**"):
			b.WriteString(`.*`)
			i += 2
		case rest[0] == '*':
			b.WriteString(`[^/]*`)
			i++
		case rest[0] == '?':
			b.WriteString(`[^/]`)
			i++
		default:
			n := strings.IndexAny(rest, "*?")
			if n < 0 {
				n = len(rest)
			}
			// Stop after a slash so "**/" is seen at the start of a segment.
			if s := strings.IndexByte(rest[:n], '/'); s >= 0 {
				n = s + 1
			}
			b.WriteString(regexp.QuoteMeta(rest[:n]))
			i += n
		}
	}
	b.WriteString(`\z`)
	re, err := regexp.Compile(b.String())
	if err != nil { // invalid UTF-8
		return regexp.MustCompile(`\A` + regexp.QuoteMeta(strings.ToValidUTF8(pattern, "?")) + `\z`)
	}
	return re
}

// CheckGlob validates a relative glob pattern.
func CheckGlob(g string) error { return checkGlob(g) }

func checkGlob(g string) error {
	switch {
	case strings.TrimSpace(g) == "":
		return errors.New("empty glob")
	case strings.HasPrefix(g, "/"):
		return errors.New("glob must be relative to the scanned directory")
	case strings.HasPrefix(g, "-"), strings.HasPrefix(g, "!"):
		return errors.New("glob must not start with - or !")
	case strings.Contains(g, `\`):
		return errors.New("glob must use / as separator")
	}
	for seg := range strings.SplitSeq(g, "/") {
		if seg == ".." {
			return errors.New("glob must not contain ..")
		}
	}
	return nil
}

// wildcard matches s against a pattern in which * stands for any text.
func wildcard(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	first, last := parts[0], parts[len(parts)-1]
	if len(s) < len(first)+len(last) || !strings.HasPrefix(s, first) || !strings.HasSuffix(s, last) {
		return false
	}
	s = s[len(first) : len(s)-len(last)]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return true
}

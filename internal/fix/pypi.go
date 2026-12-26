package fix

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// name, extras, "==", version, rest of line
var pinRE = regexp.MustCompile(`^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\s*\[[^\]]*\])?(\s*==\s*)([^\s;#,\\=]+)(.*)$`)

func applyPyPI(ctx context.Context, dir, file string, ups []Upgrade) ([]string, error) {
	switch path.Base(file) {
	case "pyproject.toml":
		return applyPyProject(ctx, dir, file, ups)
	case "poetry.lock":
		return applyPoetry(ctx, dir, file, ups)
	case "uv.lock":
		return applyUV(ctx, dir, file, ups)
	}
	data, err := readFile(dir, file)
	if err != nil {
		return nil, err
	}
	out := string(data)
	for _, u := range ups {
		if out, err = bumpPin(out, u); err != nil {
			return nil, err
		}
	}
	return writeFiles(dir, map[string][]byte{file: data}, map[string][]byte{file: []byte(out)})
}

func bumpPin(text string, u Upgrade) (string, error) {
	from, ok := parseVersion("pypi", u.From)
	if !ok {
		return "", fmt.Errorf("bad version %q", u.From)
	}
	found := false
	lines := strings.SplitAfter(text, "\n")
	for i, line := range lines {
		body := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(strings.TrimSpace(body), "--require-hashes") {
			return "", errors.New("requirements are pinned by hash")
		}
		m := pinRE.FindStringSubmatch(body)
		if m == nil || normalizePyPI(m[2]) != normalizePyPI(u.Name) {
			continue
		}
		if v, ok := parseVersion("pypi", m[5]); !ok || v.compare(from) != 0 {
			continue
		}
		rest := strings.TrimSpace(m[6])
		switch {
		case strings.Contains(rest, "--hash"), strings.HasSuffix(rest, `\`):
			return "", errors.New("requirement is pinned by hash or continues on the next line")
		case rest != "" && rest[0] != ';' && rest[0] != '#':
			return "", errors.New("requirement has more than one version specifier")
		}
		lines[i] = m[1] + m[2] + m[3] + m[4] + u.To + m[6] + line[len(body):]
		found = true
	}
	if !found {
		return "", fmt.Errorf("no %s==%s pin found", u.Name, u.From)
	}
	return strings.Join(lines, ""), nil
}

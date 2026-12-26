package fix

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// PEP 621 / PEP 508 quoted dependency string inside pyproject.toml, e.g.:
//
//	"django==3.2", "django>=3.2,<4", 'requests[security]~=2.28.0'
var pyprojectPEP508RE = regexp.MustCompile(`(["'])([A-Za-z0-9][A-Za-z0-9._-]*)(\s*\[[^\]]*\])?(\s*)(==|>=|~=|<=)(\s*)([0-9][0-9A-Za-z._!+-]*)([^"']*)(["'])`)

// Poetry table dependency entry inside [tool.poetry.dependencies] or group tables, e.g.:
//
//	django = "^3.2"
//	django = { version = ">=3.2", optional = true }
var (
	poetrySimpleRE = regexp.MustCompile(`^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\s*=\s*["'])(\^|~|>=|==)?([0-9][0-9A-Za-z._!+-]*)(["']\s*(?:#.*)?)$`)
	poetryInlineRE = regexp.MustCompile(`^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\s*=\s*\{[^}]*\bversion\s*=\s*["'])(\^|~|>=|==)?([0-9][0-9A-Za-z._!+-]*)(["'][^}]*\}\s*(?:#.*)?)$`)
)

// bumpPyProject updates direct dependency pins or lower bounds matching u in a
// pyproject.toml file. It preserves formatting, comments, extras and upper
// bounds, and returns an error if no safe match is found.
func bumpPyProject(text string, u Upgrade) (string, error) {
	from, ok := parseVersion("pypi", u.From)
	if !ok {
		return "", fmt.Errorf("bad version %q", u.From)
	}
	target := normalizePyPI(u.Name)
	found := false
	lines := strings.SplitAfter(text, "\n")
	for i, line := range lines {
		body := strings.TrimRight(line, "\r\n")
		eol := line[len(body):]
		trimmed := strings.TrimSpace(body)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if m := poetrySimpleRE.FindStringSubmatch(body); m != nil && normalizePyPI(m[2]) == target {
			if v, ok := parseVersion("pypi", m[5]); ok && v.compare(from) == 0 {
				lines[i] = m[1] + m[2] + m[3] + m[4] + u.To + m[6] + eol
				found = true
				continue
			}
		}

		if m := poetryInlineRE.FindStringSubmatch(body); m != nil && normalizePyPI(m[2]) == target {
			if v, ok := parseVersion("pypi", m[5]); ok && v.compare(from) == 0 {
				lines[i] = m[1] + m[2] + m[3] + m[4] + u.To + m[6] + eol
				found = true
				continue
			}
		}

		replaced := pyprojectPEP508RE.ReplaceAllStringFunc(body, func(match string) string {
			m := pyprojectPEP508RE.FindStringSubmatch(match)
			if m == nil || m[1] != m[9] || normalizePyPI(m[2]) != target {
				return match
			}
			// Refuse wildcard pins like "==3.2.*" or "===" arbitrary equality.
			if strings.HasSuffix(m[7], ".*") || m[5] == "<=" {
				return match
			}
			v, ok := parseVersion("pypi", m[7])
			if !ok || v.compare(from) != 0 {
				return match
			}
			found = true
			return m[1] + m[2] + m[3] + m[4] + m[5] + m[6] + u.To + m[8] + m[9]
		})
		if replaced != body {
			lines[i] = replaced + eol
		}
	}
	if !found {
		return "", fmt.Errorf("no %s (%s) constraint found in pyproject.toml", u.Name, u.From)
	}
	return strings.Join(lines, ""), nil
}

// applyPyProject edits pyproject.toml directly when no lockfile is present, or
// delegates to Poetry/uv so poetry.lock or uv.lock never goes stale.
func applyPyProject(ctx context.Context, dir, file string, ups []Upgrade) ([]string, error) {
	base := path.Dir(file)
	hasPoetry := exists(dir, path.Join(base, "poetry.lock"))
	hasUV := exists(dir, path.Join(base, "uv.lock"))
	if hasPoetry && hasUV {
		return nil, errors.New("both poetry.lock and uv.lock exist in the same directory")
	}
	if hasPoetry {
		return applyPoetry(ctx, dir, path.Join(base, "poetry.lock"), ups)
	}
	if hasUV {
		return applyUV(ctx, dir, path.Join(base, "uv.lock"), ups)
	}

	data, err := readFile(dir, file)
	if err != nil {
		return nil, err
	}
	out := string(data)
	for _, u := range ups {
		out, err = bumpPyProject(out, u)
		if err != nil {
			return nil, err
		}
	}
	return writeFiles(dir, map[string][]byte{file: data}, map[string][]byte{file: []byte(out)})
}

// applyPoetry updates direct constraints in pyproject.toml (if present) and
// refreshes poetry.lock in an isolated staging directory via poetry.
func applyPoetry(ctx context.Context, dir, file string, ups []Upgrade) ([]string, error) {
	if _, err := lookPath("poetry"); err != nil {
		return nil, errors.New("poetry is not installed on PATH; upgrade manually")
	}
	base := path.Dir(file)
	manifestPath := path.Join(base, "pyproject.toml")
	manifestBefore, err := readFile(dir, manifestPath)
	if err != nil {
		return nil, err
	}
	lockBefore, err := readFile(dir, file)
	if err != nil {
		return nil, err
	}

	manifestAfter := string(manifestBefore)
	args := []string{"update", "--lock", "--no-interaction"}
	seen := map[string]bool{}
	for _, u := range ups {
		if next, err := bumpPyProject(manifestAfter, u); err == nil {
			manifestAfter = next
		}
		norm := normalizePyPI(u.Name)
		if !seen[norm] {
			seen[norm] = true
			args = append(args, u.Name)
		}
	}

	stage, err := os.MkdirTemp("", "wardori-poetry-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(stage) }()

	if err := os.WriteFile(filepath.Join(stage, "pyproject.toml"), []byte(manifestAfter), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stage, "poetry.lock"), lockBefore, 0o600); err != nil {
		return nil, err
	}

	extraEnv := []string{"POETRY_VIRTUALENVS_CREATE=false", "POETRY_NO_INTERACTION=1"}
	if _, err := run(ctx, stage, extraEnv, "poetry", args...); err != nil {
		return nil, err
	}

	lockAfter, err := os.ReadFile(filepath.Join(stage, "poetry.lock"))
	if err != nil {
		return nil, err
	}
	if len(lockAfter) == 0 {
		return nil, errors.New("poetry produced an empty poetry.lock")
	}

	before := map[string][]byte{manifestPath: manifestBefore, file: lockBefore}
	after := map[string][]byte{manifestPath: []byte(manifestAfter), file: lockAfter}
	return writeFiles(dir, before, after)
}

// applyUV updates direct constraints in pyproject.toml (if present) and
// refreshes uv.lock in an isolated staging directory via uv.
func applyUV(ctx context.Context, dir, file string, ups []Upgrade) ([]string, error) {
	if _, err := lookPath("uv"); err != nil {
		return nil, errors.New("uv is not installed on PATH; upgrade manually")
	}
	base := path.Dir(file)
	manifestPath := path.Join(base, "pyproject.toml")
	manifestBefore, err := readFile(dir, manifestPath)
	if err != nil {
		return nil, err
	}
	lockBefore, err := readFile(dir, file)
	if err != nil {
		return nil, err
	}

	manifestAfter := string(manifestBefore)
	args := []string{"lock", "--no-progress"}
	for _, u := range ups {
		if next, err := bumpPyProject(manifestAfter, u); err == nil {
			manifestAfter = next
		}
		args = append(args, "--upgrade-package", fmt.Sprintf("%s==%s", u.Name, u.To))
	}

	stage, err := os.MkdirTemp("", "wardori-uv-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(stage) }()

	if err := os.WriteFile(filepath.Join(stage, "pyproject.toml"), []byte(manifestAfter), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stage, "uv.lock"), lockBefore, 0o600); err != nil {
		return nil, err
	}

	if _, err := run(ctx, stage, []string{"UV_NO_SYNC=1"}, "uv", args...); err != nil {
		return nil, err
	}

	lockAfter, err := os.ReadFile(filepath.Join(stage, "uv.lock"))
	if err != nil {
		return nil, err
	}
	if len(lockAfter) == 0 {
		return nil, errors.New("uv produced an empty uv.lock")
	}

	before := map[string][]byte{manifestPath: manifestBefore, file: lockBefore}
	after := map[string][]byte{manifestPath: []byte(manifestAfter), file: lockAfter}
	return writeFiles(dir, before, after)
}

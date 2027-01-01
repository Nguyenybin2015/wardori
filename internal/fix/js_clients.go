package fix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// otherJSLock returns the name of any other JavaScript lockfile in base that
// would become stale if activeLock is edited.
func otherJSLock(dir, base, activeLock string) string {
	candidates := []string{
		"package-lock.json",
		"npm-shrinkwrap.json",
		"pnpm-lock.yaml",
		"yarn.lock",
		"bun.lock",
		"bun.lockb",
	}
	for _, lock := range candidates {
		if lock == activeLock {
			continue
		}
		if exists(dir, path.Join(base, lock)) {
			return lock
		}
	}
	return ""
}

// applyPNPM updates package.json (direct dependencies or pnpm.overrides) and
// refreshes pnpm-lock.yaml inside an isolated staging directory via pnpm.
func applyPNPM(ctx context.Context, dir, file string, ups []Upgrade) ([]string, error) {
	if _, err := resolveTool("pnpm"); err != nil {
		return nil, errors.New("pnpm is not installed on PATH; upgrade manually")
	}
	base := path.Dir(file)
	lockName := path.Base(file)
	if stale := otherJSLock(dir, base, lockName); stale != "" {
		return nil, fmt.Errorf("%s would become stale", stale)
	}

	manifestPath := path.Join(base, npmManifest)
	manifestBefore, err := readFile(dir, manifestPath)
	if err != nil {
		return nil, err
	}
	lockBefore, err := readFile(dir, file)
	if err != nil {
		return nil, err
	}
	rc, err := readFile(dir, path.Join(base, ".npmrc"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	filteredRC := filterNPMRC(rc)

	manifestAfter := slices.Clone(manifestBefore)
	for _, u := range ups {
		next, edited, err := editDirectInManifest(manifestAfter, npmManifest, u)
		if err != nil {
			return nil, err
		}
		manifestAfter = next
		if !edited {
			manifestAfter, err = addPNPMOverride(manifestAfter, u)
			if err != nil {
				return nil, err
			}
		}
	}

	stage, err := os.MkdirTemp("", "wardori-pnpm-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = removeAll(stage) }()

	if err := os.WriteFile(filepath.Join(stage, npmManifest), manifestAfter, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stage, lockName), lockBefore, 0o600); err != nil {
		return nil, err
	}
	if len(filteredRC) > 0 {
		if err := os.WriteFile(filepath.Join(stage, ".npmrc"), filteredRC, 0o600); err != nil {
			return nil, err
		}
	}

	if _, err := run(ctx, stage, []string{"COREPACK_ENABLE_DOWNLOAD_PROMPT=0"}, "pnpm", "install", "--lockfile-only", "--ignore-scripts"); err != nil {
		return nil, err
	}
	lockAfter, err := os.ReadFile(filepath.Join(stage, lockName))
	if err != nil {
		return nil, err
	}
	if len(lockAfter) == 0 {
		return nil, fmt.Errorf("pnpm produced an empty %s", lockName)
	}

	before := map[string][]byte{manifestPath: manifestBefore, file: lockBefore}
	after := map[string][]byte{manifestPath: manifestAfter, file: lockAfter}
	return writeFiles(dir, before, after)
}

// applyYarn updates package.json (direct dependencies or resolutions) and
// refreshes yarn.lock inside an isolated staging directory via yarn.
func applyYarn(ctx context.Context, dir, file string, ups []Upgrade) ([]string, error) {
	if _, err := resolveTool("yarn"); err != nil {
		return nil, errors.New("yarn is not installed on PATH; upgrade manually")
	}
	base := path.Dir(file)
	lockName := path.Base(file)
	if stale := otherJSLock(dir, base, lockName); stale != "" {
		return nil, fmt.Errorf("%s would become stale", stale)
	}

	manifestPath := path.Join(base, npmManifest)
	manifestBefore, err := readFile(dir, manifestPath)
	if err != nil {
		return nil, err
	}
	lockBefore, err := readFile(dir, file)
	if err != nil {
		return nil, err
	}
	rc, err := readFile(dir, path.Join(base, ".npmrc"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	filteredRC := filterNPMRC(rc)

	manifestAfter := slices.Clone(manifestBefore)
	for _, u := range ups {
		next, edited, err := editDirectInManifest(manifestAfter, npmManifest, u)
		if err != nil {
			return nil, err
		}
		manifestAfter = next
		if !edited {
			manifestAfter, err = setNested(manifestAfter, "resolutions", u.Name, u.To)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", npmManifest, err)
			}
		}
	}

	stage, err := os.MkdirTemp("", "wardori-yarn-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = removeAll(stage) }()

	if err := os.WriteFile(filepath.Join(stage, npmManifest), manifestAfter, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stage, lockName), lockBefore, 0o600); err != nil {
		return nil, err
	}
	if len(filteredRC) > 0 {
		if err := os.WriteFile(filepath.Join(stage, ".npmrc"), filteredRC, 0o600); err != nil {
			return nil, err
		}
	}

	extraEnv := []string{"YARN_ENABLE_SCRIPTS=false", "COREPACK_ENABLE_DOWNLOAD_PROMPT=0"}
	verOut, err := run(ctx, stage, extraEnv, "yarn", "--version")
	if err != nil {
		return nil, err
	}
	ver := strings.TrimSpace(string(verOut))
	if strings.HasPrefix(ver, "1.") {
		_, err = run(ctx, stage, extraEnv, "yarn", "install", "--ignore-scripts", "--non-interactive", "--no-progress")
	} else {
		_, err = run(ctx, stage, extraEnv, "yarn", "install", "--mode=update-lockfile") // Yarn 2+ has no --ignore-scripts
	}
	if err != nil {
		return nil, err
	}

	lockAfter, err := os.ReadFile(filepath.Join(stage, lockName))
	if err != nil {
		return nil, err
	}
	if len(lockAfter) == 0 {
		return nil, fmt.Errorf("yarn produced an empty %s", lockName)
	}

	before := map[string][]byte{manifestPath: manifestBefore, file: lockBefore}
	after := map[string][]byte{manifestPath: manifestAfter, file: lockAfter}
	return writeFiles(dir, before, after)
}

func editDirectInManifest(data []byte, manifestName string, u Upgrade) ([]byte, bool, error) {
	from, okFrom := parseVersion("npm", u.From)
	if !okFrom {
		return nil, false, fmt.Errorf("bad version %q", u.From)
	}
	out := data
	edited := false
	for _, section := range npmSections {
		rng, ok, err := nestedString(out, section, u.Name)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", manifestName, err)
		}
		if !ok {
			continue
		}
		r, ok := parseNPMRange(rng)
		if !ok && !u.Direct {
			continue
		}
		if !ok {
			return nil, false, fmt.Errorf("%s: cannot rewrite the range %q of %s", manifestName, rng, u.Name)
		}
		if !r.matches(from) {
			continue
		}
		out, err = setNested(out, section, u.Name, r.bump(u.To))
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", manifestName, err)
		}
		edited = true
	}
	return out, edited, nil
}

// addPNPMOverride adds or updates package.json -> "pnpm" -> "overrides" -> u.Name.
func addPNPMOverride(data []byte, u Upgrade) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%s: %w", npmManifest, err)
	}
	pnpmSection, ok := root["pnpm"].(map[string]any)
	if !ok {
		if _, exists := root["pnpm"]; exists {
			return nil, fmt.Errorf("%s: pnpm field is not an object", npmManifest)
		}
		pnpmSection = map[string]any{}
		root["pnpm"] = pnpmSection
	}
	overrides, ok := pnpmSection["overrides"].(map[string]any)
	if !ok {
		if _, exists := pnpmSection["overrides"]; exists {
			return nil, fmt.Errorf("%s: pnpm.overrides is not an object", npmManifest)
		}
		overrides = map[string]any{}
		pnpmSection["overrides"] = overrides
	}
	overrides[u.Name] = u.To

	indent := "  "
	if o, err := parseObject(data, 0, len(data)); err == nil {
		if nl := strings.LastIndexByte(o.sep, '\n'); nl >= 0 {
			indent = o.sep[nl+1:]
		}
	}
	out, err := json.MarshalIndent(root, "", indent)
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// bunSupportsSafeRelockVersion reports whether a Bun version string supports
// text bun.lock with --lockfile-only and --ignore-scripts (Bun >= 1.2.0).
func bunSupportsSafeRelockVersion(ver string) bool {
	v, ok := parseVersion("npm", strings.TrimSpace(strings.TrimPrefix(ver, "v")))
	if !ok {
		return false
	}
	return v.major > 1 || (v.major == 1 && v.minor >= 2)
}

// applyBun updates package.json (direct dependencies or overrides) and
// refreshes text bun.lock inside an isolated staging directory using
// `bun install --lockfile-only --ignore-scripts`. Unsupported Bun versions are
// refused without invoking a mutating fallback.
func applyBun(ctx context.Context, dir, file string, ups []Upgrade) ([]string, error) {
	if path.Base(file) != "bun.lock" {
		return nil, fmt.Errorf("%s is not supported automatically; upgrade manually", path.Base(file))
	}
	if _, err := resolveTool("bun"); err != nil {
		return nil, errors.New("bun is not installed on PATH; upgrade manually")
	}
	base := path.Dir(file)
	lockName := path.Base(file)
	if stale := otherJSLock(dir, base, lockName); stale != "" {
		return nil, fmt.Errorf("%s would become stale", stale)
	}

	manifestPath := path.Join(base, npmManifest)
	manifestBefore, err := readFile(dir, manifestPath)
	if err != nil {
		return nil, err
	}
	lockBefore, err := readFile(dir, file)
	if err != nil {
		return nil, err
	}
	rc, err := readFile(dir, path.Join(base, ".npmrc"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	filteredRC := filterNPMRC(rc)

	manifestAfter := slices.Clone(manifestBefore)
	for _, u := range ups {
		next, edited, err := editDirectInManifest(manifestAfter, npmManifest, u)
		if err != nil {
			return nil, err
		}
		manifestAfter = next
		if !edited {
			manifestAfter, err = setNested(manifestAfter, "overrides", u.Name, u.To)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", npmManifest, err)
			}
		}
	}

	stage, err := os.MkdirTemp("", "wardori-bun-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = removeAll(stage) }()

	if err := os.WriteFile(filepath.Join(stage, npmManifest), manifestAfter, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stage, lockName), lockBefore, 0o600); err != nil {
		return nil, err
	}
	if len(filteredRC) > 0 {
		if err := os.WriteFile(filepath.Join(stage, ".npmrc"), filteredRC, 0o600); err != nil {
			return nil, err
		}
	}

	verOut, err := run(ctx, stage, nil, "bun", "--version")
	if err != nil {
		return nil, err
	}
	ver := strings.TrimSpace(string(verOut))
	if !bunSupportsSafeRelockVersion(ver) {
		return nil, fmt.Errorf("bun %s does not support safe lockfile-only relock with --ignore-scripts; upgrade manually", ver)
	}
	if _, err := run(ctx, stage, nil, "bun", "install", "--lockfile-only", "--ignore-scripts"); err != nil {
		return nil, err
	}
	lockAfter, err := os.ReadFile(filepath.Join(stage, lockName))
	if err != nil {
		return nil, err
	}
	if len(lockAfter) == 0 {
		return nil, fmt.Errorf("bun produced an empty %s", lockName)
	}

	before := map[string][]byte{manifestPath: manifestBefore, file: lockBefore}
	after := map[string][]byte{manifestPath: manifestAfter, file: lockAfter}
	return writeFiles(dir, before, after)
}

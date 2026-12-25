package fix

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const npmManifest = "package.json"

var npmSections = []string{"dependencies", "devDependencies", "optionalDependencies"}

// npmProject is an npm project held in memory. Paths are relative to the
// directory of the lockfile.
type npmProject struct {
	files map[string][]byte // manifests of the root and its workspaces, and the lockfile
	lock  string
	npmrc []byte
}

func applyNPM(ctx context.Context, dir, file string, ups []Upgrade) ([]string, error) {
	base := path.Dir(file)
	p, err := loadNPM(dir, file)
	if err != nil {
		return nil, err
	}
	before := maps.Clone(p.files)
	if err := p.upgrade(ctx, ups); err != nil {
		return nil, err
	}
	rebase := func(files map[string][]byte) map[string][]byte {
		out := make(map[string][]byte, len(files))
		for name, data := range files {
			out[path.Join(base, name)] = data
		}
		return out
	}
	return writeFiles(dir, rebase(before), rebase(p.files))
}

func loadNPM(dir, file string) (*npmProject, error) {
	base := path.Dir(file)
	for lock := range foreignNPMLocks {
		if exists(dir, path.Join(base, lock)) {
			return nil, fmt.Errorf("%s would become stale", lock)
		}
	}
	p := &npmProject{files: map[string][]byte{}, lock: path.Base(file)}
	for _, name := range []string{npmManifest, p.lock} {
		data, err := readFile(dir, path.Join(base, name))
		if err != nil {
			return nil, err
		}
		p.files[name] = data
	}
	lock, err := parseLock(p.files[p.lock])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for key := range lock.Packages {
		if key == "" || slices.Contains(strings.Split(key, "/"), "node_modules") {
			continue
		}
		name := path.Join(key, npmManifest)
		if !cleanPath(name) {
			return nil, fmt.Errorf("lockfile refers to unsafe path %q", key)
		}
		data, err := readFile(dir, path.Join(base, name))
		if err != nil {
			return nil, err
		}
		p.files[name] = data
	}
	rc, err := readFile(dir, path.Join(base, ".npmrc"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	p.npmrc = filterNPMRC(rc)
	return p, nil
}

var npmrcKeyRE = regexp.MustCompile(`^((@[A-Za-z0-9._~-]+:)?registry|legacy-peer-deps|strict-peer-deps)$`)

// filterNPMRC keeps the few settings that matter for resolving versions. A
// repository's .npmrc could otherwise run programs (git=, node-options=) or
// send environment variables to a registry of its choice (${TOKEN}).
func filterNPMRC(data []byte) []byte {
	var out bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		key, value, ok := strings.Cut(sc.Text(), "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if ok && npmrcKeyRE.MatchString(key) && !strings.Contains(value, "${") {
			fmt.Fprintf(&out, "%s=%s\n", key, value)
		}
	}
	return out.Bytes()
}

func (p *npmProject) upgrade(ctx context.Context, ups []Upgrade) error {
	lock, err := parseLock(p.files[p.lock])
	if err != nil {
		return err
	}
	before := lock.versions()
	for _, u := range ups {
		if !before[u.Name][u.From] {
			return fmt.Errorf("%s does not contain %s@%s", p.lock, u.Name, u.From)
		}
	}
	var override []Upgrade
	for _, u := range ups {
		edited, err := p.editDirect(u)
		if err != nil {
			return err
		}
		if !edited {
			override = append(override, u)
		}
	}
	if err := p.override(override, before); err != nil {
		return err
	}

	stage, err := os.MkdirTemp("", "wardori-npm-")
	if err != nil {
		return err
	}
	defer func(dir string) { _ = os.RemoveAll(dir) }(stage)
	// npm records the name of the directory if package.json has no name.
	if npmNameRE.MatchString(lock.Name) && !strings.Contains(lock.Name, "/") {
		stage = filepath.Join(stage, lock.Name)
	}

	left, err := p.install(ctx, stage, lock.Version, ups, before)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		// Other dependents still ask for the old copy of a direct dependency.
		if err := p.override(left, before); err != nil {
			return err
		}
		if left, err = p.install(ctx, stage, lock.Version, ups, before); err != nil {
			return err
		}
	}
	if len(left) > 0 {
		return fmt.Errorf("npm still resolves %s to a version older than %s", left[0].Name, left[0].To)
	}
	return nil
}

// install refreshes the lockfile in stage and returns the upgrades that did
// not take effect.
func (p *npmProject) install(ctx context.Context, stage string, lockVersion int, ups []Upgrade, before map[string]map[string]bool) ([]Upgrade, error) {
	for name, data := range p.files {
		dst := filepath.Join(stage, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(stage, ".npmrc"), p.npmrc, 0o600); err != nil {
		return nil, err
	}
	if _, err := run(ctx, stage, nil, "npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund",
		"--no-update-notifier", "--loglevel=error", "--lockfile-version="+strconv.Itoa(lockVersion)); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(stage, p.lock))
	if err != nil {
		return nil, err
	}
	lock, err := parseLock(data)
	if err != nil {
		return nil, err
	}
	p.files[p.lock] = data

	after := lock.versions()
	var left []Upgrade
	for _, u := range ups {
		to, _ := parseVersion("npm", u.To)
		for v := range after[u.Name] {
			got, ok := parseVersion("npm", v)
			// Other versions that were there before have upgrades of their own.
			if v == u.From || (!before[u.Name][v] && (!ok || got.compare(to) < 0)) {
				left = append(left, u)
				break
			}
		}
	}
	return left, nil
}

var (
	npmRangeRE  = regexp.MustCompile(`^(\^|~|>=|=|v)?\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$`)
	npmXRangeRE = regexp.MustCompile(`^[\^~]?(\d+)(?:\.(\d+|[xX*]))?(?:\.[xX*])?$`)
)

// bumpRange rewrites a declared range so that its lowest version is to. ok is
// false for ranges that cannot be rewritten safely; base is the lowest version
// the old range allowed, if it names one.
func bumpRange(rng, to string) (bumped, base string, ok bool) {
	rng = strings.TrimSpace(rng)
	if m := npmRangeRE.FindStringSubmatch(rng); m != nil {
		return m[1] + to, m[2], true
	}
	if rng == "" || rng == "*" {
		return ">=" + to, "", true
	}
	if m := npmXRangeRE.FindStringSubmatch(rng); m != nil {
		if _, err := strconv.Atoi(m[2]); err == nil && rng[0] != '^' {
			return "~" + to, m[1] + "." + m[2] + ".0", true
		}
		return "^" + to, m[1] + ".0.0", true
	}
	return "", "", false
}

// editDirect rewrites the declaration of u in every manifest that has one. It
// returns false if none does, or if those declarations are about another copy.
// Scanners do not always know what is direct, so u.Direct is only a hint.
func (p *npmProject) editDirect(u Upgrade) (edited bool, err error) {
	from, _ := parseVersion("npm", u.From)
	for _, name := range slices.Sorted(maps.Keys(p.files)) {
		if path.Base(name) != npmManifest {
			continue
		}
		for _, section := range npmSections {
			rng, ok, err := nestedString(p.files[name], section, u.Name)
			if err != nil {
				return false, fmt.Errorf("%s: %w", name, err)
			}
			if !ok {
				continue
			}
			bumped, base, ok := bumpRange(rng, u.To)
			if !ok && !u.Direct {
				continue
			}
			if !ok {
				return false, fmt.Errorf("%s: cannot rewrite the range %q of %s", name, rng, u.Name)
			}
			if b, ok := parseVersion("npm", base); ok && (b.compare(from) > 0 || (b.major != from.major && !strings.HasPrefix(rng, ">="))) {
				continue
			}
			if p.files[name], err = setNested(p.files[name], section, u.Name, bumped); err != nil {
				return false, fmt.Errorf("%s: %w", name, err)
			}
			edited = true
		}
	}
	return edited, nil
}

// override forces every request for the old versions to the new ones and makes
// npm forget what it had locked for them.
func (p *npmProject) override(ups []Upgrade, installed map[string]map[string]bool) (err error) {
	if len(ups) == 0 {
		return nil
	}
	for _, u := range ups {
		if err := p.addOverride(u, len(installed[u.Name]) == 1); err != nil {
			return err
		}
	}
	p.files[p.lock], err = withoutLocked(p.files[p.lock], ups)
	return err
}

// addOverride adds one entry to "overrides". If other versions of the package
// are installed too (!only), the key names the version to replace. It names the
// new version as well because npm 10 matches keys against requests that it has
// already overridden, and would otherwise undo the override.
func (p *npmProject) addOverride(u Upgrade, only bool) error {
	data := p.files[npmManifest]
	key, value := u.Name, u.To
	if !only {
		key = fmt.Sprintf("%s@%s || %s", u.Name, u.From, u.To)
	}
	// npm rejects an override that differs from the range of a direct
	// dependency; "$name" refers to that range.
	for _, section := range npmSections {
		if rng, ok, err := nestedString(data, section, u.Name); err == nil && ok && strings.HasSuffix(rng, u.To) {
			value = "$" + u.Name
		}
	}
	root, err := parseObject(data, 0, len(data))
	if err != nil {
		return fmt.Errorf("%s: %w", npmManifest, err)
	}
	if sec, ok := root.get("overrides"); ok {
		o, err := parseObject(data, sec.start, sec.end)
		if err != nil {
			return fmt.Errorf("%s: overrides: %w", npmManifest, err)
		}
		for _, m := range o.members {
			var pinned string
			isString := json.Unmarshal(data[m.start:m.end], &pinned) == nil
			if m.key == u.Name && !isString {
				return fmt.Errorf("%s already has nested overrides for %s", npmManifest, u.Name)
			}
			if (m.key == u.Name || strings.HasPrefix(m.key, u.Name+"@")) && isString && pinned == u.From {
				key = m.key // an earlier override is what keeps it at From
			}
		}
	}
	p.files[npmManifest], err = setNested(data, "overrides", key, value)
	return err
}

func nestedString(data []byte, section, key string) (string, bool, error) {
	root, err := parseObject(data, 0, len(data))
	if err != nil {
		return "", false, err
	}
	sec, ok := root.get(section)
	if !ok {
		return "", false, nil
	}
	o, err := parseObject(data, sec.start, sec.end)
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", section, err)
	}
	m, ok := o.get(key)
	if !ok {
		return "", false, nil
	}
	var s string
	err = json.Unmarshal(data[m.start:m.end], &s)
	return s, err == nil, err
}

type lockEntry struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type npmLock struct {
	Name         string                 `json:"name"`
	Version      int                    `json:"lockfileVersion"`
	Packages     map[string]lockEntry   `json:"packages"`     // version 2 and 3
	Dependencies map[string]lockEntryV1 `json:"dependencies"` // version 1
}

type lockEntryV1 struct {
	Version      string                 `json:"version"`
	Dependencies map[string]lockEntryV1 `json:"dependencies"`
}

func parseLock(data []byte) (npmLock, error) {
	var l npmLock
	if err := json.Unmarshal(data, &l); err != nil {
		return l, err
	}
	if l.Version < 1 || l.Version > 3 {
		return l, fmt.Errorf("unsupported lockfile version %d", l.Version)
	}
	return l, nil
}

func lockedName(key string, e lockEntry) string {
	if e.Name != "" { // alias
		return e.Name
	}
	if i := strings.LastIndex(key, "node_modules/"); i >= 0 {
		return key[i+len("node_modules/"):]
	}
	return ""
}

// versions returns the installed versions of every package.
func (l npmLock) versions() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	add := func(name, v string) {
		if out[name] == nil {
			out[name] = map[string]bool{}
		}
		out[name][v] = true
	}
	if l.Version > 1 {
		for key, e := range l.Packages {
			add(lockedName(key, e), e.Version)
		}
		return out
	}
	var walk func(map[string]lockEntryV1)
	walk = func(deps map[string]lockEntryV1) {
		for name, e := range deps {
			add(name, e.Version)
			walk(e.Dependencies)
		}
	}
	walk(l.Dependencies)
	return out
}

// withoutLocked drops the entries of ups so that npm resolves them afresh. npm
// restores the order of keys when it writes the lockfile.
func withoutLocked(data []byte, ups []Upgrade) ([]byte, error) {
	stale := func(name, version string) bool {
		return slices.ContainsFunc(ups, func(u Upgrade) bool { return u.Name == name && u.From == version })
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	str := func(v any, key string) string {
		m, _ := v.(map[string]any)
		s, _ := m[key].(string)
		return s
	}
	packages, _ := root["packages"].(map[string]any)
	maps.DeleteFunc(packages, func(key string, v any) bool {
		return stale(lockedName(key, lockEntry{Name: str(v, "name")}), str(v, "version"))
	})
	var walk func(any)
	walk = func(v any) {
		m, _ := v.(map[string]any)
		deps, _ := m["dependencies"].(map[string]any)
		maps.DeleteFunc(deps, func(name string, v any) bool { return stale(name, str(v, "version")) })
		for _, v := range deps {
			walk(v)
		}
	}
	walk(root)
	indent := "  "
	if o, err := parseObject(data, 0, len(data)); err == nil {
		if nl := strings.LastIndexByte(o.sep, '\n'); nl >= 0 {
			indent = o.sep[nl+1:]
		}
	}
	out, err := json.MarshalIndent(root, "", indent)
	return append(out, '\n'), err
}

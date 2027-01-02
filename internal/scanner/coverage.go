package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

// Coverage says what no scanner looked at, so that a gap is never mistaken for
// a clean result.
type Coverage struct {
	Unreadable []string // files and directories the user may not read
	Unlocked   []string // manifests whose dependency versions are not known
	Excluded   int      // files hidden by Options.Exclude
	Files      int      // regular readable files seen during the walk
	Walked     bool     // true when Cover walked the target directory
}

// lockfiles maps a manifest to the files that pin its versions. Without one of
// them no scanner reports the dependencies of that manifest.
var lockfiles = []struct {
	manifest  *regexp.Regexp
	declares  *regexp.Regexp // the manifest has dependencies at all
	locks     []string
	workspace *regexp.Regexp // a parent manifest that matches shares its lockfile
}{
	{
		manifest:  regexp.MustCompile(`^pyproject\.toml$`),
		declares:  regexp.MustCompile(`(?m)^\s*dependencies\s*=\s*\[\s*(#.*\s*)*["']|^\[tool\.poetry\.(group\.[^.\]]+\.)?dependencies\]`),
		locks:     []string{"poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "Pipfile.lock", "requirements.txt"},
		workspace: regexp.MustCompile(`(?m)^\[tool\.uv\.workspace\]`),
	},
	{manifest: regexp.MustCompile(`^Pipfile$`), locks: []string{"Pipfile.lock"}},
	{manifest: regexp.MustCompile(`^Gemfile$`), declares: regexp.MustCompile(`(?m)^\s*gem\b`), locks: []string{"Gemfile.lock"}},
	{
		manifest: regexp.MustCompile(`^Cargo\.toml$`), declares: regexp.MustCompile(`(?m)^\[(.+\.)?dependencies[.\]]`),
		locks: []string{"Cargo.lock"}, workspace: regexp.MustCompile(`(?m)^\[workspace\]`),
	},
	{
		manifest: regexp.MustCompile(`^build\.gradle(\.kts)?$`), declares: regexp.MustCompile(`(?m)^\s*(implementation|api|compile|compileOnly|runtimeOnly|kapt|annotationProcessor)\b`),
		locks: []string{"gradle.lockfile", "gradle/verification-metadata.xml"},
	},
	{manifest: regexp.MustCompile(`^mix\.exs$`), locks: []string{"mix.lock"}},
	{manifest: regexp.MustCompile(`^pubspec\.yaml$`), declares: regexp.MustCompile(`(?m)^dependencies:`), locks: []string{"pubspec.lock"}, workspace: regexp.MustCompile(`(?m)^workspace:`)},
	{
		manifest: regexp.MustCompile(`\.(cs|fs|vb)proj$`), declares: regexp.MustCompile(`<PackageReference\b`),
		locks: []string{"packages.lock.json"},
	},
}

var (
	npmLocks        = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
	mavenLocks      = []string{"dependencies-lock.json", "dependency-lock.json", "pom.lock", "maven.lock"}
	requirementFile = regexp.MustCompile(`^requirements.*\.txt$`)
	// A requirement with a name but no exact version.
	unpinned     = regexp.MustCompile(`(?m)^\s*[A-Za-z0-9][\w.-]*\s*(\[[^\]]*\])?\s*([<>~!][^\n]*|;[^\n]*|#[^\n]*)?$`)
	xmlCommentRe = regexp.MustCompile(`<!--[\s\S]*?-->`)
	pomDepRe     = regexp.MustCompile(`<dependency\b`)
	pomModulesRe = regexp.MustCompile(`<modules\b`)
)

const maxManifest = 4 << 20

// Cover walks a directory target.
func Cover(ctx context.Context, opts Options) (Coverage, error) {
	c := Coverage{Walked: true}
	root, err := os.OpenRoot(opts.Target)
	if err != nil {
		return c, err
	}
	defer root.Close()
	skip := thirdPartyDirs(opts.Target)
	exclude := globs(opts.Exclude)
	sca := opts.Kinds == nil || opts.Kinds[model.KindSCA] || opts.Kinds[model.KindLicense]
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if name != "." && d != nil && d.IsDir() && globs(skip).match(name+"/x") {
			return fs.SkipDir
		}
		if err != nil {
			excluded := (d != nil && d.IsDir() && dirExcluded(opts.Exclude, name)) ||
				((d == nil || !d.IsDir()) && exclude.match(name))
			if !excluded {
				c.Unreadable = append(c.Unreadable, name)
			}
			return nil
		}
		if exclude.match(name) {
			if d != nil && !d.IsDir() {
				c.Excluded++
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		f, err := root.Open(name)
		if err != nil {
			if !os.IsNotExist(err) {
				c.Unreadable = append(c.Unreadable, name)
			}
			return nil
		}
		f.Close()
		c.Files++
		if sca && unlocked(root, name) {
			c.Unlocked = append(c.Unlocked, name)
		}
		return nil
	})
	return c, err
}

// dirExcluded reports whether patterns exclude the whole directory name (not
// just the bare directory name, one file, or one level below it).
func dirExcluded(patterns []string, name string) bool {
	for _, p := range patterns {
		norm := policy.NormalizeGlob(p)
		if norm == "**" {
			return true
		}
		if strings.HasSuffix(norm, "/**") &&
			(policy.MatchGlob(strings.TrimSuffix(norm, "/**"), name) || policy.MatchGlob(norm, name)) {
			return true
		}
	}
	return false
}

func unlocked(root *os.Root, name string) bool {
	dir, base := path.Dir(name), path.Base(name)
	if base == "package.json" {
		var m struct{ Dependencies, DevDependencies, OptionalDependencies map[string]any }
		if json.Unmarshal(readManifest(root, name), &m) != nil || len(m.Dependencies)+len(m.DevDependencies)+len(m.OptionalDependencies) == 0 {
			return false
		}
		return !locked(root, dir, npmLocks, func(parent string) bool {
			var w struct{ Workspaces any }
			_ = json.Unmarshal(readManifest(root, path.Join(parent, "package.json")), &w)
			return w.Workspaces != nil || isFile(root, path.Join(parent, "pnpm-workspace.yaml"))
		})
	}
	if base == "composer.json" {
		var m struct {
			Require map[string]any
			Dev     map[string]any `json:"require-dev"`
		}
		if json.Unmarshal(readManifest(root, name), &m) != nil {
			return false
		}
		packages := 0
		for _, deps := range []map[string]any{m.Require, m.Dev} {
			for dep := range deps {
				if strings.Contains(dep, "/") { // not "php" or "ext-json"
					packages++
				}
			}
		}
		return packages > 0 && !isFile(root, path.Join(dir, "composer.lock"))
	}
	if base == "go.mod" {
		if !goModHasRequire(readManifest(root, name)) {
			return false
		}
		if isFile(root, path.Join(dir, "go.sum")) {
			return false
		}
		return !goWorkspaceLocked(root, dir)
	}
	if base == "pom.xml" {
		cleaned := xmlCommentRe.ReplaceAll(readManifest(root, name), nil)
		if !pomDepRe.Match(cleaned) {
			return false
		}
		return !locked(root, dir, mavenLocks, func(parent string) bool {
			parentClean := xmlCommentRe.ReplaceAll(readManifest(root, path.Join(parent, "pom.xml")), nil)
			return pomModulesRe.Match(parentClean)
		})
	}
	if requirementFile.MatchString(base) {
		return unpinned.Match(readManifest(root, name))
	}
	for _, l := range lockfiles {
		if !l.manifest.MatchString(base) {
			continue
		}
		data := readManifest(root, name)
		if l.declares != nil && !l.declares.Match(data) {
			return false
		}
		return !locked(root, dir, l.locks, func(parent string) bool {
			return l.workspace != nil && l.workspace.Match(readManifest(root, path.Join(parent, base)))
		})
	}
	return false
}

func goModHasRequire(data []byte) bool {
	inBlock := false
	for line := range strings.SplitSeq(string(data), "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inBlock {
			if line == ")" {
				inBlock = false
				continue
			}
			return true
		}
		if !strings.HasPrefix(line, "require") {
			continue
		}
		rest := line[len("require"):]
		if rest != "" && rest[0] != ' ' && rest[0] != '\t' && rest[0] != '(' {
			continue
		}
		rest = strings.TrimSpace(rest)
		if rest == "" {
			continue
		}
		if rest == "(" {
			inBlock = true
			continue
		}
		if strings.HasPrefix(rest, "(") {
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(rest, "("), ")"))
			if inner != "" {
				return true
			}
			if !strings.HasSuffix(rest, ")") {
				inBlock = true
			}
			continue
		}
		return true
	}
	return false
}

func goWorkspaceLocked(root *os.Root, dir string) bool {
	for {
		if isFile(root, path.Join(dir, "go.work")) && isFile(root, path.Join(dir, "go.work.sum")) {
			return true
		}
		if dir == "." {
			return false
		}
		dir = path.Dir(dir)
	}
}

// locked looks for a lockfile in dir, and in the parents that share theirs.
func locked(root *os.Root, dir string, names []string, shares func(parent string) bool) bool {
	has := func(d string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return isFile(root, path.Join(d, n)) })
	}
	if has(dir) {
		return true
	}
	for dir != "." {
		dir = path.Dir(dir)
		if has(dir) && shares(dir) {
			return true
		}
	}
	return false
}

// isFile is false for links: scanners do not follow them.
func isFile(root *os.Root, name string) bool {
	st, err := root.Lstat(name)
	return err == nil && st.Mode().IsRegular()
}

func readManifest(root *os.Root, name string) []byte {
	if st, err := root.Lstat(name); err != nil || !st.Mode().IsRegular() || st.Size() > maxManifest {
		return nil
	}
	data, _ := root.ReadFile(name)
	return data
}

// vendorMarks tell a directory of downloaded packages from first-party code
// that happens to be called vendor.
var vendorMarks = []string{"modules.txt", "autoload.php", "composer/installed.json", "bundle", "ruby", "cache"}

// thirdPartyDirs returns globs for the directories no scanner should read.
func thirdPartyDirs(target string) []string {
	out := slices.Clone(thirdParty)
	_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || p == target {
			return nil
		}
		rel, err := filepath.Rel(target, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.Name() != "vendor" {
			if globs(thirdParty).match(rel + "/x") {
				return fs.SkipDir
			}
			return nil
		}
		for _, m := range vendorMarks {
			if _, err := os.Lstat(filepath.Join(p, filepath.FromSlash(m))); err == nil {
				if !strings.ContainsAny(rel, "*?") { // would be read as a pattern
					out = append(out, rel+"/")
				}
				return fs.SkipDir
			}
		}
		return nil
	})
	return out
}

func sample(names []string) string {
	s := strings.Join(names[:min(3, len(names))], ", ")
	if len(names) > 3 {
		s += fmt.Sprintf(" and %d more", len(names)-3)
	}
	return s
}

// Run describes the gaps as a scanner run.
func (c Coverage) Run(kinds []model.Kind) model.ScannerRun {
	run := model.ScannerRun{Name: "coverage", Kinds: []model.Kind{}, Status: statusOK}
	if len(c.Unlocked) > 0 {
		run.Error = fmt.Sprintf("dependencies not checked, versions are not pinned by a lockfile: %s", sample(c.Unlocked))
	}
	if len(c.Unreadable) > 0 {
		run.Kinds, run.Status = kinds, statusError
		run.Error = strings.TrimSuffix(fmt.Sprintf("no permission to read %s; %s", sample(c.Unreadable), run.Error), "; ")
	}
	return run
}

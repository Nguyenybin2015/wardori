package receipt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/gitsafe"
	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
	"github.com/Nguyenybin2015/wardori/internal/rules"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

// ErrNoCommit indicates git HEAD could not be resolved for the target directory.
var ErrNoCommit = errors.New("git commit unresolved")

// Digest holds a lowercase hex SHA-256 digest.
type Digest struct {
	SHA256 string `json:"sha256"`
}

// Inputs holds the raw and aggregated pinned digests for a coverage receipt.
type Inputs struct {
	Commit         string            // git rev-parse HEAD (40/64 lowercase hex)
	DiffHash       string            // sha256 of git diff --binary HEAD + untracked files
	Lockfiles      map[string]string // relPath -> sha256
	LockfileDigest string            // aggregate sha256 of sorted "path\0sha\n"
	Policy         string            // sha256 of .wardori.yml bytes as loaded; sha256("") when absent
	PolicyPresent  bool              // true when .wardori.yml existed
	PolicyRef      string            // non-empty when loaded from --policy-ref
	Scanners       map[string]string // name@version -> sha256 from internal/tools manifest
	RulesDigest    string            // sha256 over embedded internal/rules/rules/**
	EngineDigest   string            // aggregate sha256 over scanners + rules
}

// ComputeOptions configures how Compute gathers pinned digests.
type ComputeOptions struct {
	PolicyDir   string   // directory containing .wardori.yml when PolicyRef is empty (default: dir)
	PolicyRef   string   // git ref for --policy-ref
	IgnorePaths []string // slash-separated paths relative to dir to ignore in untracked diff hash
}

var (
	hex64Re     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	gitCommitRe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	reqFileRe   = regexp.MustCompile(`^requirements.*\.txt$`)
)

const (
	maxPolicyBytes   = 1 << 20
	maxLockfileBytes = 64 << 20
	maxUntrackedSize = 64 << 20
)

var emptySHA256 = func() string {
	sum := sha256.Sum256(nil)
	return hex.EncodeToString(sum[:])
}()

// Compute computes all 4 pinned digests for dir:
//  1. Commit + DiffHash
//  2. Lockfiles aggregate digest
//  3. Policy (.wardori.yml) digest (respecting PolicyRef)
//  4. Scanner manifest + embedded rules digest
func Compute(ctx context.Context, dir string, _ *model.Report, opts ...ComputeOptions) (Inputs, error) {
	var opt ComputeOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return Inputs{}, err
	}
	if real, err := filepath.EvalSymlinks(absDir); err == nil {
		absDir = real
	}

	commit, err := resolveCommit(ctx, absDir)
	if err != nil {
		return Inputs{}, err
	}

	diffHash, err := computeDiffHash(ctx, absDir, opt.IgnorePaths)
	if err != nil {
		return Inputs{}, fmt.Errorf("diff hash: %w", err)
	}

	lockfiles, err := computeLockfiles(ctx, absDir)
	if err != nil {
		return Inputs{}, fmt.Errorf("lockfile digest: %w", err)
	}
	lockDigest := AggregateLockfiles(lockfiles)

	policyDir := opt.PolicyDir
	if policyDir == "" {
		policyDir = absDir
	}
	policyDigest, policyPresent, err := computePolicyDigest(ctx, absDir, policyDir, opt.PolicyRef)
	if err != nil {
		return Inputs{}, fmt.Errorf("policy digest: %w", err)
	}

	scanners := tools.ManifestDigests()
	rulesDig := rules.Digest()
	engineDig := AggregateEngine(scanners, rulesDig)

	return Inputs{
		Commit:         commit,
		DiffHash:       diffHash,
		Lockfiles:      lockfiles,
		LockfileDigest: lockDigest,
		Policy:         policyDigest,
		PolicyPresent:  policyPresent,
		PolicyRef:      opt.PolicyRef,
		Scanners:       scanners,
		RulesDigest:    rulesDig,
		EngineDigest:   engineDig,
	}, nil
}

// AggregateLockfiles computes a deterministic SHA-256 over sorted "path\0sha\n" entries.
func AggregateLockfiles(lockfiles map[string]string) string {
	keys := make([]string, 0, len(lockfiles))
	for k := range lockfiles {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(strings.ToLower(lockfiles[k])))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// AggregateEngine computes a deterministic SHA-256 over sorted scanner manifest
// digests plus the embedded rules digest.
func AggregateEngine(scanners map[string]string, rulesDigest string) string {
	keys := make([]string, 0, len(scanners))
	for k := range scanners {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte("scanner:"))
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(strings.ToLower(scanners[k])))
		h.Write([]byte{'\n'})
	}
	h.Write([]byte("rules"))
	h.Write([]byte{0})
	h.Write([]byte(strings.ToLower(rulesDigest)))
	h.Write([]byte{'\n'})
	return hex.EncodeToString(h.Sum(nil))
}

func safeGitCmd(ctx context.Context, dir string, args ...string) *exec.Cmd {
	full := append([]string{"-C", dir, "-c", "safe.bareRepository=explicit", "-c", "core.fsmonitor=false", "-c", "core.quotepath=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	if err := gitsafe.Check(dir); err != nil {
		cmd.Err = err
	}
	return cmd
}

func resolveCommit(ctx context.Context, dir string) (string, error) {
	out, err := safeGitCmd(ctx, dir, "rev-parse", "--verify", "HEAD").Output()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoCommit, err)
	}
	commit := strings.ToLower(strings.TrimSpace(string(out)))
	if !gitCommitRe.MatchString(commit) {
		return "", fmt.Errorf("%w: invalid commit hash %q", ErrNoCommit, sanitize(commit))
	}
	return commit, nil
}

func computeDiffHash(ctx context.Context, dir string, ignorePaths []string) (string, error) {
	ignore := make(map[string]bool, len(ignorePaths))
	for _, p := range ignorePaths {
		norm := strings.TrimPrefix(path.Clean("/"+filepath.ToSlash(p)), "/")
		if norm != "" {
			ignore[norm] = true
		}
	}

	diffBytes, err := safeGitCmd(ctx, dir, "diff", "--binary", "--relative", "HEAD", "--").Output()
	if err != nil {
		return "", err
	}

	untrackedRaw, err := safeGitCmd(ctx, dir, "ls-files", "--others", "--exclude-standard", "-z").Output()
	if err != nil {
		return "", err
	}
	var untracked []string
	for part := range strings.SplitSeq(string(untrackedRaw), "\x00") {
		p := strings.TrimPrefix(filepath.ToSlash(part), "./")
		if p == "" || ignore[p] {
			continue
		}
		untracked = append(untracked, p)
	}
	slices.Sort(untracked)
	untracked = slices.Compact(untracked)

	h := sha256.New()
	if len(diffBytes) > 0 {
		h.Write(diffBytes)
	}
	if len(untracked) > 0 {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return "", err
		}
		defer root.Close()
		for _, rel := range untracked {
			sum, ok, err := hashRegularInRoot(root, rel, maxUntrackedSize)
			if err != nil {
				return "", fmt.Errorf("hash untracked %s: %w", rel, err)
			}
			if !ok {
				continue
			}
			h.Write([]byte("U\x00"))
			h.Write([]byte(rel))
			h.Write([]byte{0})
			h.Write([]byte(sum))
			h.Write([]byte{'\n'})
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var skipWalkDirs = map[string]bool{
	".git":          true,
	"node_modules":  true,
	".venv":         true,
	"venv":          true,
	"__pycache__":   true,
	".tox":          true,
	".mypy_cache":   true,
	".pytest_cache": true,
	"target":        true,
	"dist":          true,
	"build":         true,
	".gradle":       true,
}

var vendorMarks = []string{"modules.txt", "autoload.php", "composer/installed.json", "bundle", "ruby", "cache"}

func isVendorThirdParty(root *os.Root, rel string) bool {
	for _, m := range vendorMarks {
		if _, err := root.Lstat(path.Join(rel, m)); err == nil {
			return true
		}
	}
	return false
}

var exactLockfiles = map[string]bool{
	"go.mod":                 true,
	"go.sum":                 true,
	"go.work.sum":            true,
	"pom.xml":                true,
	"dependencies-lock.json": true,
	"dependency-lock.json":   true,
	"pom.lock":               true,
	"maven.lock":             true,
	"package-lock.json":      true,
	"npm-shrinkwrap.json":    true,
	"yarn.lock":              true,
	"pnpm-lock.yaml":         true,
	"bun.lock":               true,
	"bun.lockb":              true,
	"poetry.lock":            true,
	"uv.lock":                true,
	"pdm.lock":               true,
	"pylock.toml":            true,
	"Pipfile.lock":           true,
	"Cargo.lock":             true,
	"Gemfile.lock":           true,
	"composer.lock":          true,
	"gradle.lockfile":        true,
	"mix.lock":               true,
	"pubspec.lock":           true,
	"packages.lock.json":     true,
}

func isLockfilePath(rel string) bool {
	base := path.Base(rel)
	if exactLockfiles[base] {
		return true
	}
	if reqFileRe.MatchString(base) {
		return true
	}
	if base == "verification-metadata.xml" && path.Base(path.Dir(rel)) == "gradle" {
		return true
	}
	return false
}

func computeLockfiles(ctx context.Context, dir string) (map[string]string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	out := map[string]string{}
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		if name != "." && d.IsDir() {
			base := d.Name()
			if skipWalkDirs[base] {
				return fs.SkipDir
			}
			if base == "vendor" && isVendorThirdParty(root, name) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if !isLockfilePath(name) {
			return nil
		}
		sum, ok, err := hashRegularInRoot(root, name, maxLockfileBytes)
		if err != nil {
			return err
		}
		if ok {
			out[name] = sum
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func hashRegularInRoot(root *os.Root, rel string, maxSize int64) (string, bool, error) {
	st, err := root.Lstat(rel)
	if err != nil {
		return "", false, err
	}
	if !st.Mode().IsRegular() {
		return "", false, nil
	}
	if st.Size() > maxSize {
		return "", false, fmt.Errorf("%s exceeds max size %d", rel, maxSize)
	}
	f, err := root.Open(rel)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxSize+1))
	if err != nil {
		return "", false, err
	}
	if n > maxSize {
		return "", false, fmt.Errorf("%s exceeds max size %d", rel, maxSize)
	}
	return hex.EncodeToString(h.Sum(nil)), true, nil
}

func computePolicyDigest(ctx context.Context, repoDir, policyDir, ref string) (string, bool, error) {
	if ref != "" {
		if strings.HasPrefix(ref, "-") {
			return "", false, fmt.Errorf("invalid --policy-ref %q", ref)
		}
		commitOut, err := safeGitCmd(ctx, repoDir, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}").Output()
		if err != nil {
			return "", false, fmt.Errorf("--policy-ref %q is not a commit in this repository", ref)
		}
		commit := strings.TrimSpace(string(commitOut))
		prefixOut, err := safeGitCmd(ctx, repoDir, "rev-parse", "--show-prefix").Output()
		if err != nil {
			return "", false, err
		}
		prefix := strings.TrimSpace(string(prefixOut))
		object := commit + ":" + prefix + policy.FileName
		typOut, err := safeGitCmd(ctx, repoDir, "cat-file", "-t", object).Output()
		if err != nil || strings.TrimSpace(string(typOut)) != "blob" {
			return emptySHA256, false, nil
		}
		data, err := safeGitCmd(ctx, repoDir, "cat-file", "blob", object).Output()
		if err != nil {
			return "", false, err
		}
		if len(data) > maxPolicyBytes {
			return "", false, fmt.Errorf("%s at %s exceeds %d bytes", policy.FileName, ref, maxPolicyBytes)
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), true, nil
	}

	p := filepath.Join(policyDir, policy.FileName)
	st, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return emptySHA256, false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !st.Mode().IsRegular() {
		return "", false, fmt.Errorf("%s is not a regular file", policy.FileName)
	}
	if st.Size() > maxPolicyBytes {
		return "", false, fmt.Errorf("%s exceeds %d bytes", policy.FileName, maxPolicyBytes)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "", false, err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), true, nil
}

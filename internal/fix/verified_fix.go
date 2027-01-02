package fix

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/mod/modfile"
	"gopkg.in/yaml.v3"

	"github.com/Nguyenybin2015/wardori/internal/engine"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

// GateStatus is the fail-closed outcome of the Gate 4 verification pipeline.
type GateStatus string

const (
	GateVerified   GateStatus = "VERIFIED"
	GateUnverified GateStatus = "UNVERIFIED"
)

// CommandResult captures the bounded, sanitized outcome of a build or test command.
type CommandResult struct {
	Command    string        `json:"command"`
	Started    bool          `json:"started"`
	ExitCode   int           `json:"exit_code"`
	Duration   time.Duration `json:"duration_ns"`
	TimedOut   bool          `json:"timed_out"`
	Error      string        `json:"error,omitempty"` // sanitized, bounded failure description
	Discovered int           `json:"discovered"`      // test counts; zero discovered tests fail the gate
	Passed     int           `json:"passed"`
	Failed     int           `json:"failed"`
}

// RelockResult records safe lockfile relock metadata and idempotency verification.
type RelockResult struct {
	Manager      string `json:"manager"`
	Version      string `json:"version"`
	Command      string `json:"command"`
	Lockfile     string `json:"lockfile"`
	BeforeSHA256 string `json:"before_sha256"`
	AfterSHA256  string `json:"after_sha256"`
	Stable       bool   `json:"stable"`
}

// ScannerReceipt is a deterministic summary of one scanner run in CoverageReceipt.
type ScannerReceipt struct {
	Name    string       `json:"name"`
	Status  string       `json:"status"`
	Kinds   []model.Kind `json:"kinds"`
	Partial bool         `json:"partial,omitempty"`
	Error   string       `json:"error,omitempty"` // sanitized summary, not raw scanner output
}

// RescanFunc scans a directory with the caller's existing scan configuration/policy.
type RescanFunc func(context.Context, string) (*model.Report, error)

// VerifiedFixOptions configures ApplyVerifiedFix.
type VerifiedFixOptions struct {
	BuildCommand string
	TestCommand  string
	Timeout      time.Duration // clamped to the hard five-minute maximum
	Rescan       RescanFunc
}

// CoverageReceipt is a deterministic, content-addressed proof of post-fix scan coverage.
type CoverageReceipt struct {
	SchemaVersion int              `json:"schema_version"`
	BaseSHA       string           `json:"base_sha"`
	PatchedTree   string           `json:"patched_tree"`
	RequiredKinds []model.Kind     `json:"required_kinds"`
	CompleteKinds []model.Kind     `json:"complete_kinds"`
	ScannerRuns   []ScannerReceipt `json:"scanner_runs"`
	Gaps          []string         `json:"gaps"`
	FindingIDs    []string         `json:"finding_ids"`
	Digest        string           `json:"digest"`
}

// VerifiedFixResult is the full outcome of ApplyVerifiedFix.
type VerifiedFixResult struct {
	Status          GateStatus      `json:"status"`
	ChangedFiles    []string        `json:"changed_files,omitempty"`
	Build           CommandResult   `json:"build"`
	Test            CommandResult   `json:"test"`
	Relock          []RelockResult  `json:"relock,omitempty"`
	CoverageReceipt CoverageReceipt `json:"coverage_receipt"`
	FailurePhase    string          `json:"failure_phase,omitempty"`
}

// RequiredDirectoryKinds returns the sorted list of scan kinds required for
// directory dependency fixes (container findings are out of scope).
func RequiredDirectoryKinds() []model.Kind {
	return []model.Kind{
		model.KindCode,
		model.KindIaC,
		model.KindLicense,
		model.KindSCA,
		model.KindSecret,
	}
}

// ApplyVerifiedFix runs the fail-closed Gate 4 verification transaction in an
// isolated temporary copy of dir. It returns GateVerified and writes the
// verified edits to dir only after baseline scan, safe relock + stability,
// install of the upgraded dependencies, build, test (>0 discovered tests), and complete regression-free post-fix
// rescan all pass. On any failure, dir is never mutated and GateUnverified is
// returned with FailurePhase populated.
func ApplyVerifiedFix(
	ctx context.Context,
	dir string,
	plan Plan,
	baseSHA string,
	opts VerifiedFixOptions,
) (res VerifiedFixResult, err error) {
	res.Status = GateUnverified
	fail := func(phase string, cause error) (VerifiedFixResult, error) {
		res.Status = GateUnverified
		res.FailurePhase = phase
		return res, cause
	}

	if len(plan.Upgrades) == 0 {
		return fail("plan", errors.New("nothing to upgrade automatically"))
	}
	buildCmd := strings.TrimSpace(opts.BuildCommand)
	testCmd := strings.TrimSpace(opts.TestCommand)
	if buildCmd == "" {
		return fail("config", errors.New("build_cmd is required for verified fix PR gate"))
	}
	if testCmd == "" {
		return fail("config", errors.New("test_cmd is required for verified fix PR gate"))
	}
	if strings.ContainsAny(buildCmd, "\x00\r\n") {
		return fail("config", errors.New("build_cmd must be a single-line command without control characters"))
	}
	if strings.ContainsAny(testCmd, "\x00\r\n") {
		return fail("config", errors.New("test_cmd must be a single-line command without control characters"))
	}
	if opts.Rescan == nil {
		return fail("rescan", errors.New("rescan callback is required for verified fix PR gate"))
	}

	timeout := opts.Timeout
	if timeout <= 0 || timeout > VerifyTimeout {
		timeout = VerifyTimeout
	}

	dir, err = filepath.Abs(dir)
	if err != nil {
		return fail("setup", err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		return fail("setup", err)
	}
	if !st.IsDir() {
		return fail("setup", fmt.Errorf("%s is not a directory", dir))
	}

	tmp, err := os.MkdirTemp("", "wardori-gate4-")
	if err != nil {
		return fail("setup", err)
	}
	defer func() { err = errors.Join(err, removeAll(tmp)) }()

	stage := filepath.Join(tmp, "project", filepath.Base(dir))
	if err := copyProject(ctx, dir, stage, tmp, jsProjectDirs(plan.Upgrades)); err != nil {
		return fail("setup", fmt.Errorf("copy project for verified fix gate: %w", err))
	}

	requiredKinds := RequiredDirectoryKinds()

	// Step 1: Baseline scan of unmodified tree.
	baseReport, scanErr := opts.Rescan(ctx, stage)
	if scanErr != nil {
		return fail("baseline_scan", fmt.Errorf("baseline scan failed (UNKNOWN_INCOMPLETE): %w", scanErr))
	}
	if gaps, ok := checkReportCompleteness(baseReport, requiredKinds); !ok {
		return fail("baseline_scan", fmt.Errorf("baseline scan incomplete (UNKNOWN_INCOMPLETE): %s", strings.Join(gaps, "; ")))
	}

	// Capture pre-apply snapshots of caller dir and stage tree.
	dirSnapshots := snapshotPlanFiles(dir, plan)
	stageBefore, err := snapshotTree(stage)
	if err != nil {
		return fail("setup", fmt.Errorf("snapshot stage tree: %w", err))
	}

	// Step 2: Apply plan in isolated stage using safe relock adapters.
	// The gate is strict: an upgrade that fails stops all of them.
	changed, applyErr := Apply(ctx, stage, plan)
	if len(changed) == 0 {
		return fail("apply", errors.Join(errors.New("no file changed"), applyErr))
	}
	if applyErr != nil {
		return fail("apply", applyErr)
	}
	applied := plan.Upgrades
	// A new file gets the mode it is published with, not one the umask chose.
	for _, rel := range changed {
		if _, ok := stageBefore[rel]; ok {
			continue
		}
		name, err := resolvePath(stage, rel)
		if err == nil {
			err = os.Chmod(name, newFileMode)
		}
		if err != nil {
			return fail("apply", err)
		}
	}

	// Step 3: Clean relock verification (allowlist, parse + target version, git diff --check, stability).
	stageAfter, err := snapshotTree(stage)
	if err != nil {
		return fail("relock", fmt.Errorf("snapshot stage tree after apply: %w", err))
	}
	if err := verifyAllowedChanges(stage, applied, changed, stageBefore, stageAfter); err != nil {
		return fail("relock", err)
	}
	afterBytes := make(map[string][]byte, len(changed))
	for _, rel := range changed {
		data, err := readFile(stage, rel)
		if err != nil {
			return fail("relock", err)
		}
		afterBytes[rel] = data
	}
	if err := verifyLockfilesAndTargets(stage, applied, afterBytes); err != nil {
		return fail("relock", err)
	}
	if err := checkDiffClean(ctx, stage, changed, stageBefore, afterBytes); err != nil {
		return fail("relock", err)
	}
	relocks, err := verifyRelockStability(ctx, stage, applied, stageBefore, afterBytes)
	res.Relock = relocks
	if err != nil {
		return fail("relock", err)
	}

	// Compute deterministic patched tree hash over clean patched files before build/test.
	patchedTreeHash := computePatchedTreeHash(stageBefore, changed, afterBytes)

	// Step 4: Install the upgraded dependencies, so that build and test use them
	// and not what happened to be installed before. Packages run no scripts.
	env, err := installUpgraded(ctx, stage, filepath.Join(tmp, "venv"), applied, true)
	if err != nil {
		return fail("install", fmt.Errorf("install upgraded dependencies: %s", RedactSensitive(err.Error())))
	}
	for _, rel := range changed {
		if data, err := readFile(stage, rel); err != nil || !bytes.Equal(data, afterBytes[rel]) {
			return fail("install", fmt.Errorf("install upgraded dependencies: %s changed during the install", rel))
		}
	}

	// Step 5: Run build and test commands independently with bounded timeouts and sanitized env.
	res.Build, err = runGateCommand(ctx, stage, env, buildCmd, timeout, false)
	if err != nil {
		return fail("build", fmt.Errorf("build command failed: %w", err))
	}
	res.Test, err = runGateCommand(ctx, stage, env, testCmd, timeout, true)
	if err != nil {
		return fail("test", fmt.Errorf("test command failed: %w", err))
	}

	// Step 6: Post-fix rescan, completeness, regression check, and planned-fix verification.
	// What gets published is the original tree with afterBytes. Build and test
	// must have run on exactly that, and the rescan gets a fresh copy of it.
	tested, err := snapshotTree(stage)
	if err != nil {
		return fail("rescan", fmt.Errorf("snapshot stage tree after test: %w", err))
	}
	if mutated := mutatedFiles(stageBefore, afterBytes, tested); len(mutated) > 0 {
		return fail("rescan", fmt.Errorf("the install, build or test changed or removed project file(s): %s", sanitizeSummary(strings.Join(mutated, ", "))))
	}
	published := filepath.Join(tmp, "published", filepath.Base(dir))
	if err := copyPublished(ctx, dir, published, tmp, jsProjectDirs(applied), afterBytes, patchedTreeHash); err != nil {
		return fail("rescan", fmt.Errorf("copy the tree to publish: %w", err))
	}
	patchedReport, scanErr := opts.Rescan(ctx, published)
	if scanErr != nil {
		return fail("rescan", fmt.Errorf("post-fix rescan failed (UNKNOWN_INCOMPLETE): %w", scanErr))
	}
	if gaps, ok := checkReportCompleteness(patchedReport, requiredKinds); !ok {
		return fail("rescan", fmt.Errorf("post-fix rescan incomplete (UNKNOWN_INCOMPLETE): %s", strings.Join(gaps, "; ")))
	}

	normBase := normalizeReportFingerprints(baseReport)
	normPatched := normalizeReportFingerprints(patchedReport)
	added, _ := engine.Diff(normBase, normPatched)
	if len(added) > 0 {
		rules := make([]string, 0, min(len(added), 5))
		for i := 0; i < len(added) && i < 5; i++ {
			rules = append(rules, added[i].RuleID)
		}
		return fail("rescan", fmt.Errorf("post-fix rescan introduced %d new finding(s): %s", len(added), strings.Join(rules, ", ")))
	}
	if remaining := remainingPlannedFixes(applied, patchedReport); len(remaining) > 0 {
		return fail("rescan", fmt.Errorf("planned fix(es) still present after rescan: %s", strings.Join(remaining, ", ")))
	}

	res.CoverageReceipt = BuildCoverageReceipt(baseSHA, patchedTreeHash, normPatched, requiredKinds)

	// Step 7: All checks passed — write verified changes atomically to dir.
	// Refresh snapshots for any newly allowed files (e.g., workspace manifests or go.sum).
	for _, rel := range changed {
		if _, ok := dirSnapshots[rel]; !ok {
			if snap, ok := captureSnapshot(dir, rel); ok {
				dirSnapshots[rel] = snap
			}
		}
	}
	if err := writeVerified(dir, changed, afterBytes, dirSnapshots); err != nil {
		return fail("write", err)
	}

	res.Status = GateVerified
	res.ChangedFiles = slices.Clone(changed)
	return res, nil
}

// BuildCoverageReceipt constructs a canonical, deterministic CoverageReceipt
// and computes its SHA-256 Digest over the sorted JSON payload (excluding Digest).
func BuildCoverageReceipt(baseSHA, patchedTree string, r *model.Report, requiredKinds []model.Kind) CoverageReceipt {
	req := slices.Clone(requiredKinds)
	if len(req) == 0 {
		req = RequiredDirectoryKinds()
	}
	slices.Sort(req)
	req = slices.Compact(req)

	complete := []model.Kind{}
	runs := []ScannerReceipt{}
	findingIDs := []string{}
	gaps := []string{}

	if r != nil {
		for _, k := range req {
			if r.Complete(k) {
				complete = append(complete, k)
			}
		}
		for _, s := range r.Scanners {
			ks := slices.Clone(s.Kinds)
			if ks == nil {
				ks = []model.Kind{}
			}
			slices.Sort(ks)
			ks = slices.Compact(ks)
			runs = append(runs, ScannerReceipt{
				Name:    s.Name,
				Status:  s.Status,
				Kinds:   ks,
				Partial: s.Status == "ok" && strings.TrimSpace(s.Error) != "",
				Error:   sanitizeSummary(s.Error),
			})
		}
		slices.SortFunc(runs, func(a, b ScannerReceipt) int {
			return cmp.Or(
				strings.Compare(a.Name, b.Name),
				compareKinds(a.Kinds, b.Kinds),
				strings.Compare(a.Status, b.Status),
				compareBool(a.Partial, b.Partial),
				strings.Compare(a.Error, b.Error),
			)
		})

		seenFP := map[string]bool{}
		for i := range r.Findings {
			fp := findingFingerprint(&r.Findings[i])
			if !seenFP[fp] {
				seenFP[fp] = true
				findingIDs = append(findingIDs, fp)
			}
		}
		slices.Sort(findingIDs)

		gaps, _ = checkReportCompleteness(r, req)
		if gaps == nil {
			gaps = []string{}
		}
	} else {
		gaps = []string{"scan returned nil report"}
	}

	rec := CoverageReceipt{
		SchemaVersion: 1,
		BaseSHA:       strings.TrimSpace(baseSHA),
		PatchedTree:   strings.TrimSpace(patchedTree),
		RequiredKinds: req,
		CompleteKinds: complete,
		ScannerRuns:   runs,
		Gaps:          gaps,
		FindingIDs:    findingIDs,
	}

	type digestPayload struct {
		SchemaVersion int              `json:"schema_version"`
		BaseSHA       string           `json:"base_sha"`
		PatchedTree   string           `json:"patched_tree"`
		RequiredKinds []model.Kind     `json:"required_kinds"`
		CompleteKinds []model.Kind     `json:"complete_kinds"`
		ScannerRuns   []ScannerReceipt `json:"scanner_runs"`
		Gaps          []string         `json:"gaps"`
		FindingIDs    []string         `json:"finding_ids"`
	}
	payload, _ := json.Marshal(digestPayload{
		SchemaVersion: rec.SchemaVersion,
		BaseSHA:       rec.BaseSHA,
		PatchedTree:   rec.PatchedTree,
		RequiredKinds: rec.RequiredKinds,
		CompleteKinds: rec.CompleteKinds,
		ScannerRuns:   rec.ScannerRuns,
		Gaps:          rec.Gaps,
		FindingIDs:    rec.FindingIDs,
	})
	sum := sha256.Sum256(payload)
	rec.Digest = "sha256:" + hex.EncodeToString(sum[:])
	return rec
}

func compareKinds(a, b []model.Kind) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := strings.Compare(string(a[i]), string(b[i])); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case !a && b:
		return -1
	default:
		return 1
	}
}

func checkReportCompleteness(r *model.Report, required []model.Kind) ([]string, bool) {
	if r == nil {
		return []string{"scan returned nil report"}, false
	}
	var gaps []string
	for _, s := range r.Scanners {
		upperStatus := strings.ToUpper(strings.TrimSpace(s.Status))
		upperErr := strings.ToUpper(strings.TrimSpace(s.Error))
		if strings.Contains(upperStatus, "INCOMPLETE") || strings.Contains(upperErr, "UNKNOWN_INCOMPLETE") {
			gaps = append(gaps, fmt.Sprintf("scanner %s reported UNKNOWN_INCOMPLETE", s.Name))
			continue
		}
		if s.Name == "coverage" {
			if s.Status != "ok" || strings.TrimSpace(s.Error) != "" {
				gaps = append(gaps, fmt.Sprintf("coverage gap: %s", sanitizeSummary(cmp.Or(s.Error, s.Status))))
			}
			continue
		}
		if s.Name == model.HistoryScanner || s.IsEnrichment() || s.Name == "reach-deep" || s.Name == "licences" {
			continue
		}
		if s.Status != "ok" || strings.TrimSpace(s.Error) != "" {
			detail := sanitizeSummary(cmp.Or(s.Error, s.Status))
			gaps = append(gaps, fmt.Sprintf("scanner %s incomplete (%s): %s", s.Name, s.Status, detail))
		}
	}
	for _, note := range r.Notes {
		if strings.Contains(strings.ToUpper(note), "UNKNOWN_INCOMPLETE") {
			gaps = append(gaps, sanitizeSummary(note))
		}
	}
	for _, k := range required {
		if !r.Complete(k) {
			gaps = append(gaps, fmt.Sprintf("required kind %s not completely covered", k))
		}
	}
	slices.Sort(gaps)
	gaps = slices.Compact(gaps)
	return gaps, len(gaps) == 0
}

func normalizeReportFingerprints(r *model.Report) *model.Report {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Findings = make([]model.Finding, len(r.Findings))
	for i := range r.Findings {
		cp.Findings[i] = r.Findings[i]
		if cp.Findings[i].Fingerprint == "" {
			cp.Findings[i].Fingerprint = findingFingerprint(&cp.Findings[i])
		}
	}
	return &cp
}

func findingFingerprint(f *model.Finding) string {
	if f.Fingerprint != "" {
		return f.Fingerprint
	}
	parts := []string{string(f.Kind), f.RuleID, f.Location.File, strconv.Itoa(f.Location.StartLine), f.Location.Resource}
	if f.Package != nil {
		parts = append(parts, f.Package.Ecosystem, f.Package.Name, f.Package.File)
	}
	b, _ := json.Marshal(parts)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

func remainingPlannedFixes(applied []Upgrade, patched *model.Report) []string {
	if patched == nil {
		return nil
	}
	var remaining []string
	for _, u := range applied {
		for _, rule := range u.Fixes {
			for _, f := range patched.Findings {
				if f.Ignored || f.Package == nil {
					continue
				}
				if !sameUpgradePackage(u, f.Package) {
					continue
				}
				if findingMatchesRule(f, rule) {
					remaining = append(remaining, fmt.Sprintf("%s in %s", rule, u.Name))
					break
				}
			}
		}
	}
	slices.Sort(remaining)
	return slices.Compact(remaining)
}

func sameUpgradePackage(u Upgrade, p *model.Package) bool {
	if !strings.EqualFold(u.Ecosystem, p.Ecosystem) {
		return false
	}
	uName, pName := strings.ToLower(u.Name), strings.ToLower(p.Name)
	if u.Ecosystem == "pypi" {
		uName, pName = normalizePyPI(u.Name), normalizePyPI(p.Name)
	}
	if uName != pName {
		return false
	}
	if u.File != "" && p.File != "" && path.Clean(u.File) != path.Clean(p.File) {
		return false
	}
	return true
}

func findingMatchesRule(f model.Finding, rule string) bool {
	if strings.EqualFold(f.RuleID, rule) {
		return true
	}
	return slices.ContainsFunc(f.Aliases, func(a string) bool { return strings.EqualFold(a, rule) })
}

type treeEntry struct {
	sha256 string
	data   []byte
	mode   fs.FileMode // permission bits; zero for a symlink
	link   bool        // a symlink, hashed by its target
}

const newFileMode fs.FileMode = 0o644 // of a file that a fix creates

// state is what has to stay the same for an entry to be unchanged.
func (e treeEntry) state() string { return fmt.Sprintf("%s %o", e.sha256, e.mode) }

// patchedStates is the state of every file of before once the changed files
// hold what after says. They keep their mode.
func patchedStates(before map[string]treeEntry, changed []string, after map[string][]byte) map[string]string {
	states := make(map[string]string, len(before)+len(changed))
	for rel, entry := range before {
		states[rel] = entry.state()
	}
	for _, rel := range changed {
		mode := newFileMode
		if old, ok := before[rel]; ok {
			mode = old.mode
		}
		states[rel] = treeEntry{sha256: sha256Hex(after[rel]), mode: mode}.state()
	}
	return states
}

func snapshotTree(root string) (map[string]treeEntry, error) {
	out := map[string]treeEntry{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		slash := filepath.ToSlash(rel)
		if slash == "." {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		// Installed dependencies and the repository stay out, also when the
		// copy links them in instead of holding a directory.
		if d.Name() == ".git" || d.Name() == "node_modules" {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			entry, err := linkEntry(root, p)
			if err != nil {
				return err
			}
			out[slash] = entry
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		out[slash] = treeEntry{sha256: hex.EncodeToString(sum[:]), data: data, mode: info.Mode().Perm()}
		return nil
	})
	return out, err
}

// linkEntry hashes the target of the symlink name. The "symlink:" prefix keeps
// it apart from a file with the same content. copyProject moves absolute links
// into the project along with the copy, so those are taken relative to root.
func linkEntry(root, name string) (treeEntry, error) {
	target, err := os.Readlink(name)
	if err != nil {
		return treeEntry{}, err
	}
	kind := "to"
	if filepath.IsAbs(target) {
		if in, err := filepath.Rel(root, target); err == nil && filepath.IsLocal(in) {
			kind, target = "in", in
		}
	}
	return treeEntry{sha256: "symlink:" + sha256Hex([]byte(kind+"\x00"+filepath.ToSlash(target))), link: true}, nil
}

func computePatchedTreeHash(before map[string]treeEntry, changed []string, after map[string][]byte) string {
	states := patchedStates(before, changed, after)
	h := sha256.New()
	for _, rel := range slices.Sorted(maps.Keys(states)) {
		fmt.Fprintf(h, "%s\x00%s\n", rel, states[rel])
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// mutatedFiles lists the project files that no longer hold, or no longer have
// the mode of, what will be published. Files that did not exist before, such as
// build output, are fine; new symlinks are not, as they can change what a path
// in the project means.
func mutatedFiles(before map[string]treeEntry, changed map[string][]byte, now map[string]treeEntry) []string {
	want := patchedStates(before, slices.Collect(maps.Keys(changed)), changed)
	var mutated []string
	for rel, state := range want {
		if entry, ok := now[rel]; !ok || entry.state() != state {
			mutated = append(mutated, rel)
		}
	}
	for rel, entry := range now {
		if _, ok := want[rel]; !ok && entry.link {
			mutated = append(mutated, rel)
		}
	}
	slices.Sort(mutated)
	return mutated
}

// copyPublished copies src to dst with the changed files, and fails unless the
// result has the tree hash wantHash.
func copyPublished(ctx context.Context, src, dst, skip string, staleJS []string, changed map[string][]byte, wantHash string) error {
	if err := copyProject(ctx, src, dst, skip, staleJS); err != nil {
		return err
	}
	for rel, data := range changed {
		name, err := resolveRollbackTarget(dst, rel)
		if err != nil {
			return err
		}
		mode := newFileMode
		if info, err := os.Lstat(name); err == nil {
			mode = info.Mode().Perm()
		}
		if err := writeFileAtomic(name, data, mode); err != nil { // also replaces a read-only file
			return err
		}
	}
	tree, err := snapshotTree(dst)
	if err != nil {
		return err
	}
	if computePatchedTreeHash(tree, nil, nil) != wantHash {
		return errors.New("the project changed during verification")
	}
	return nil
}

func verifyAllowedChanges(stage string, applied []Upgrade, changed []string, before, after map[string]treeEntry) error {
	allowed := map[string]bool{}
	for _, u := range applied {
		rel := path.Clean(u.File)
		base := path.Dir(rel)
		allowed[rel] = true
		switch u.Ecosystem {
		case "go":
			allowed[path.Clean(path.Join(base, "go.mod"))] = true
			allowed[path.Clean(path.Join(base, "go.sum"))] = true
		case "npm":
			allowed[path.Clean(path.Join(base, npmManifest))] = true
			if lb := path.Base(rel); lb == "package-lock.json" || lb == "npm-shrinkwrap.json" {
				if data, err := readFile(stage, rel); err == nil {
					if lock, err := parseLock(data); err == nil {
						for key := range lock.Packages {
							if key == "" || slices.Contains(strings.Split(key, "/"), "node_modules") {
								continue
							}
							allowed[path.Clean(path.Join(base, key, npmManifest))] = true
						}
					}
				}
			}
		case "pypi":
			lb := path.Base(rel)
			if lb == "poetry.lock" || lb == "uv.lock" || lb == "pyproject.toml" {
				allowed[path.Clean(path.Join(base, "pyproject.toml"))] = true
			}
		}
	}

	var unexpected []string
	for _, rel := range changed {
		if !allowed[path.Clean(rel)] {
			unexpected = append(unexpected, rel)
		}
	}
	for rel, afterEntry := range after {
		beforeEntry, existed := before[rel]
		if !existed || beforeEntry.sha256 != afterEntry.sha256 {
			if !allowed[path.Clean(rel)] {
				unexpected = append(unexpected, rel)
			}
		}
	}
	for rel := range before {
		if _, exists := after[rel]; !exists && !allowed[path.Clean(rel)] {
			unexpected = append(unexpected, rel)
		}
	}
	if len(unexpected) > 0 {
		slices.Sort(unexpected)
		unexpected = slices.Compact(unexpected)
		return fmt.Errorf("unexpected file(s) outside manifest/lockfile allowlist: %s", strings.Join(unexpected, ", "))
	}
	return nil
}

func verifyLockfilesAndTargets(stage string, applied []Upgrade, after map[string][]byte) error {
	byFile := map[string][]Upgrade{}
	for _, u := range applied {
		byFile[u.File] = append(byFile[u.File], u)
	}
	for file, ups := range byFile {
		data, ok := after[file]
		if !ok {
			var err error
			if data, err = readFile(stage, file); err != nil {
				return fmt.Errorf("read %s: %w", file, err)
			}
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return fmt.Errorf("%s is empty after relock", file)
		}
		if !utf8.Valid(data) {
			return fmt.Errorf("%s is not valid UTF-8 after relock", file)
		}
		base := path.Base(file)
		switch {
		case base == "package-lock.json" || base == "npm-shrinkwrap.json":
			lock, err := parseLock(data)
			if err != nil {
				return fmt.Errorf("%s is malformed: %w", file, err)
			}
			vers := lock.versions()
			for _, u := range ups {
				if !hasTargetOrNewer(u.Ecosystem, vers[u.Name], u.To) {
					return fmt.Errorf("%s does not contain target version %s@%s", file, u.Name, u.To)
				}
			}
		case base == "pnpm-lock.yaml":
			var doc map[string]any
			if err := yaml.Unmarshal(data, &doc); err != nil || len(doc) == 0 {
				return fmt.Errorf("%s is malformed YAML: %v", file, err)
			}
			if _, ok := doc["lockfileVersion"]; !ok {
				return fmt.Errorf("%s missing lockfileVersion", file)
			}
			text := string(data)
			for _, u := range ups {
				if !strings.Contains(text, u.Name) || !strings.Contains(text, u.To) {
					return fmt.Errorf("%s does not contain target version %s@%s", file, u.Name, u.To)
				}
			}
		case base == "yarn.lock":
			text := string(data)
			if strings.Contains(text, "__metadata:") {
				var doc map[string]any
				if err := yaml.Unmarshal(data, &doc); err != nil || len(doc) == 0 {
					return fmt.Errorf("%s is malformed Yarn Berry lockfile: %v", file, err)
				}
			} else if !strings.Contains(text, "version ") {
				return fmt.Errorf("%s is malformed Yarn Classic lockfile", file)
			}
			for _, u := range ups {
				if !strings.Contains(text, u.Name) || !strings.Contains(text, u.To) {
					return fmt.Errorf("%s does not contain target version %s@%s", file, u.Name, u.To)
				}
			}
		case base == "bun.lock":
			cleaned := stripJSONC(data)
			var doc map[string]any
			if err := json.Unmarshal(cleaned, &doc); err != nil || len(doc) == 0 {
				return fmt.Errorf("%s is malformed JSONC: %v", file, err)
			}
			if _, hasVer := doc["lockfileVersion"]; !hasVer {
				if _, hasPkgs := doc["packages"]; !hasPkgs {
					return fmt.Errorf("%s missing lockfileVersion/packages", file)
				}
			}
			text := string(data)
			for _, u := range ups {
				if !strings.Contains(text, u.Name) || !strings.Contains(text, u.To) {
					return fmt.Errorf("%s does not contain target version %s@%s", file, u.Name, u.To)
				}
			}
		case base == "go.mod":
			if _, err := modfile.Parse(file, data, nil); err != nil {
				return fmt.Errorf("%s is malformed: %w", file, err)
			}
			text := string(data)
			for _, u := range ups {
				if !strings.Contains(text, u.Name) || !strings.Contains(text, u.To) {
					return fmt.Errorf("%s does not contain target version %s@%s", file, u.Name, u.To)
				}
			}
		case base == "poetry.lock" || base == "uv.lock":
			text := string(data)
			for _, u := range ups {
				if !strings.Contains(strings.ToLower(text), strings.ToLower(u.Name)) || !strings.Contains(text, u.To) {
					return fmt.Errorf("%s does not contain target version %s@%s", file, u.Name, u.To)
				}
			}
		default:
			text := string(data)
			for _, u := range ups {
				if !strings.Contains(text, u.To) {
					return fmt.Errorf("%s does not contain target version %s@%s", file, u.Name, u.To)
				}
			}
		}
	}
	return nil
}

func hasTargetOrNewer(eco string, got map[string]bool, target string) bool {
	if got[target] {
		return true
	}
	want, okWant := parseVersion(eco, target)
	if !okWant {
		return false
	}
	for v := range got {
		if pv, ok := parseVersion(eco, v); ok && pv.compare(want) >= 0 {
			return true
		}
	}
	return false
}

// stripJSONC strips // and /* */ comments and trailing commas from JSONC (used by bun.lock).
func stripJSONC(in []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(in))
	inString := false
	escaped := false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if inString {
			buf.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			buf.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '/' {
			for i < len(in) && in[i] != '\n' {
				i++
			}
			if i < len(in) {
				buf.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '*' {
			i += 2
			for i+1 < len(in) && !(in[i] == '*' && in[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		buf.WriteByte(c)
	}
	// Strip trailing commas before '}' or ']'.
	raw := buf.Bytes()
	var out bytes.Buffer
	out.Grow(len(raw))
	inString = false
	escaped = false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(raw) && (raw[j] == ' ' || raw[j] == '\t' || raw[j] == '\n' || raw[j] == '\r') {
				j++
			}
			if j < len(raw) && (raw[j] == '}' || raw[j] == ']') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.Bytes()
}

var conflictMarkerRE = regexp.MustCompile(`(?m)^(<<<<<<< |=======$|>>>>>>> )`)

func checkDiffClean(ctx context.Context, stage string, changed []string, before map[string]treeEntry, after map[string][]byte) error {
	for _, rel := range changed {
		if conflictMarkerRE.Match(after[rel]) {
			return fmt.Errorf("git diff --check failed: conflict marker in %s", rel)
		}
	}
	if _, err := resolveTool("git"); err != nil {
		return nil
	}
	tmpDiff, err := os.MkdirTemp("", "wardori-diffcheck-")
	if err != nil {
		return err
	}
	defer func() { _ = removeAll(tmpDiff) }()

	for i, rel := range changed {
		oldPath := filepath.Join(tmpDiff, fmt.Sprintf("old-%d", i))
		newPath := filepath.Join(tmpDiff, fmt.Sprintf("new-%d", i))
		if err := os.WriteFile(oldPath, before[rel].data, 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(newPath, after[rel], 0o600); err != nil {
			return err
		}
		ctxCmd, cancel := context.WithTimeout(ctx, 30*time.Second)
		cmd := exec.CommandContext(ctxCmd, "git", "diff", "--no-index", "--check", "--", oldPath, newPath)
		cmd.Dir = stage
		cmd.Env = sanitizedEnv(nil)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		runErr := cmd.Run()
		cancel()
		if runErr != nil {
			if ee, ok := errors.AsType[*exec.ExitError](runErr); ok && ee.ExitCode() == 1 && stdout.Len() == 0 {
				continue // exit 1 with empty stdout means normal clean diff without whitespace errors
			}
			msg := sanitizeSummary(cmp.Or(stdout.String(), stderr.String(), runErr.Error()))
			return fmt.Errorf("git diff --check failed on %s: %s", rel, msg)
		}
	}
	return nil
}

func verifyRelockStability(ctx context.Context, stage string, applied []Upgrade, before map[string]treeEntry, after map[string][]byte) ([]RelockResult, error) {
	seen := map[string]bool{}
	var results []RelockResult

	for _, u := range applied {
		if u.Ecosystem != "npm" {
			file := relockFile(stage, u)
			if seen[file] {
				continue
			}
			seen[file] = true
			res, err := relockAgain(ctx, stage, file, applied, before)
			results = append(results, res)
			if err != nil {
				return results, err
			}
			continue
		}
		if seen[u.File] {
			continue
		}
		base := path.Base(u.File)
		seen[u.File] = true
		afterData, ok := after[u.File]
		if !ok {
			var err error
			if afterData, err = readFile(stage, u.File); err != nil {
				return results, err
			}
		}
		afterSum := sha256Hex(afterData)
		res := RelockResult{
			Lockfile:     u.File,
			BeforeSHA256: before[u.File].sha256,
			AfterSHA256:  afterSum,
		}

		dir := path.Dir(u.File)
		manifestRel := path.Join(dir, npmManifest)
		manifestData, err := readFile(stage, manifestRel)
		if err != nil {
			return results, err
		}
		rc, err := readFile(stage, path.Join(dir, ".npmrc"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return results, err
		}
		filteredRC := filterNPMRC(rc)

		secondStage, err := os.MkdirTemp("", "wardori-relock-check-")
		if err != nil {
			return results, err
		}
		cleanupStage := secondStage
		writeErr := func() error {
			defer func() { _ = removeAll(cleanupStage) }()
			switch base {
			case "package-lock.json", "npm-shrinkwrap.json":
				lock, err := parseLock(afterData)
				if err != nil {
					return err
				}
				workDir := secondStage
				if npmNameRE.MatchString(lock.Name) && !strings.Contains(lock.Name, "/") {
					workDir = filepath.Join(secondStage, lock.Name)
					if err := os.MkdirAll(workDir, 0o700); err != nil {
						return err
					}
				}
				if err := os.WriteFile(filepath.Join(workDir, npmManifest), manifestData, 0o600); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(workDir, base), afterData, 0o600); err != nil {
					return err
				}
				for key := range lock.Packages {
					if key == "" || slices.Contains(strings.Split(key, "/"), "node_modules") {
						continue
					}
					wsRel := path.Join(dir, key, npmManifest)
					if wsData, err := readFile(stage, wsRel); err == nil {
						dst := filepath.Join(workDir, filepath.FromSlash(path.Join(key, npmManifest)))
						if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
							return err
						}
						if err := os.WriteFile(dst, wsData, 0o600); err != nil {
							return err
						}
					}
				}
				if err := os.WriteFile(filepath.Join(workDir, ".npmrc"), filteredRC, 0o600); err != nil {
					return err
				}
				res.Manager = "npm"
				res.Version = toolVersion(ctx, workDir, nil, "npm", "--version")
				args := []string{"install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund",
					"--no-update-notifier", "--loglevel=error", "--lockfile-version=" + strconv.Itoa(lock.Version)}
				res.Command = "npm " + strings.Join(args, " ")
				if _, err := run(ctx, workDir, nil, "npm", args...); err != nil {
					return fmt.Errorf("second npm relock failed: %w", err)
				}
				secondData, err := os.ReadFile(filepath.Join(workDir, base))
				if err != nil {
					return err
				}
				if sha256Hex(secondData) != afterSum {
					return fmt.Errorf("%s is not stable on second lockfile-only relock", u.File)
				}
				res.Stable = true
				return nil

			case "pnpm-lock.yaml":
				if err := seedJSStage(secondStage, base, manifestData, afterData, filteredRC); err != nil {
					return err
				}
				env := []string{"COREPACK_ENABLE_DOWNLOAD_PROMPT=0"}
				res.Manager = "pnpm"
				res.Version = toolVersion(ctx, secondStage, env, "pnpm", "--version")
				args := []string{"install", "--lockfile-only", "--ignore-scripts"}
				res.Command = "pnpm " + strings.Join(args, " ")
				if _, err := run(ctx, secondStage, env, "pnpm", args...); err != nil {
					return fmt.Errorf("second pnpm relock failed: %w", err)
				}
				secondData, err := os.ReadFile(filepath.Join(secondStage, base))
				if err != nil {
					return err
				}
				if sha256Hex(secondData) != afterSum {
					return fmt.Errorf("%s is not stable on second lockfile-only relock", u.File)
				}
				res.Stable = true
				return nil

			case "yarn.lock":
				if err := seedJSStage(secondStage, base, manifestData, afterData, filteredRC); err != nil {
					return err
				}
				env := []string{"YARN_ENABLE_SCRIPTS=false", "COREPACK_ENABLE_DOWNLOAD_PROMPT=0"}
				res.Manager = "yarn"
				ver := toolVersion(ctx, secondStage, env, "yarn", "--version")
				res.Version = ver
				var args []string
				if strings.HasPrefix(ver, "1.") {
					args = []string{"install", "--ignore-scripts", "--non-interactive", "--no-progress"}
				} else {
					args = []string{"install", "--mode=update-lockfile"} // Yarn 2+ has no --ignore-scripts
				}
				res.Command = "yarn " + strings.Join(args, " ")
				if _, err := run(ctx, secondStage, env, "yarn", args...); err != nil {
					return fmt.Errorf("second yarn relock failed: %w", err)
				}
				secondData, err := os.ReadFile(filepath.Join(secondStage, base))
				if err != nil {
					return err
				}
				if sha256Hex(secondData) != afterSum {
					return fmt.Errorf("%s is not stable on second lockfile-only relock", u.File)
				}
				res.Stable = true
				return nil

			case "bun.lock":
				if err := seedJSStage(secondStage, base, manifestData, afterData, filteredRC); err != nil {
					return err
				}
				res.Manager = "bun"
				ver := toolVersion(ctx, secondStage, nil, "bun", "--version")
				res.Version = ver
				if !bunSupportsSafeRelockVersion(ver) {
					return fmt.Errorf("bun %s does not support safe lockfile-only relock with --ignore-scripts", ver)
				}
				args := []string{"install", "--lockfile-only", "--ignore-scripts"}
				res.Command = "bun " + strings.Join(args, " ")
				if _, err := run(ctx, secondStage, nil, "bun", args...); err != nil {
					return fmt.Errorf("second bun relock failed: %w", err)
				}
				secondData, err := os.ReadFile(filepath.Join(secondStage, base))
				if err != nil {
					return err
				}
				if sha256Hex(secondData) != afterSum {
					return fmt.Errorf("%s is not stable on second lockfile-only relock", u.File)
				}
				res.Stable = true
				return nil
			}
			return fmt.Errorf("%s does not support deterministic relock verification", u.File)
		}()
		results = append(results, res)
		if writeErr != nil {
			return results, writeErr
		}
	}
	return results, nil
}

// relockFile is the file that a relock of u rewrites: pyproject.toml goes with
// the lockfile next to it.
func relockFile(stage string, u Upgrade) string {
	if u.Ecosystem == "pypi" && path.Base(u.File) == "pyproject.toml" {
		for _, lock := range []string{"poetry.lock", "uv.lock"} {
			if file := path.Join(path.Dir(u.File), lock); exists(stage, file) {
				return file
			}
		}
	}
	return u.File
}

// relockAgain repeats the Go or Python relock of file on a copy and fails
// unless every byte comes out the same.
func relockAgain(ctx context.Context, stage, file string, applied []Upgrade, before map[string]treeEntry) (res RelockResult, err error) {
	var ups []Upgrade
	for _, u := range applied {
		if u.Ecosystem != "npm" && relockFile(stage, u) == file {
			ups = append(ups, u)
		}
	}
	data, err := readFile(stage, file)
	if err != nil {
		return res, err
	}
	res = RelockResult{Lockfile: file, BeforeSHA256: before[file].sha256, AfterSHA256: sha256Hex(data)}

	tmp, err := os.MkdirTemp("", "wardori-relock-check-")
	if err != nil {
		return res, err
	}
	defer func() { err = errors.Join(err, removeAll(tmp)) }()
	again := filepath.Join(tmp, "project")
	files := []string{file}

	switch base := path.Base(file); {
	case ups[0].Ecosystem == "go":
		files = append(files, path.Join(path.Dir(file), "go.sum"))
		// go needs the sources to tell which modules the packages import.
		if err := copyProject(ctx, stage, again, tmp, nil); err != nil {
			return res, err
		}
		modDir := filepath.Join(again, filepath.FromSlash(path.Dir(file)))
		args := []string{"get"}
		for _, u := range ups {
			query, ok := goQuery(u)
			if !ok {
				return res, fmt.Errorf("invalid module %q", u.Name)
			}
			args = append(args, query)
		}
		res.Manager, res.Version = "go", toolVersion(ctx, modDir, goEnv, "go", "version")
		res.Command = "go " + strings.Join(args, " ")
		for _, args := range [][]string{args, {"list", "-e", "-deps", "-test", "./..."}} {
			if _, err := run(ctx, modDir, goEnv, "go", args...); err != nil {
				return res, fmt.Errorf("second go relock failed: %w", err)
			}
		}

	case ups[0].Ecosystem == "pypi":
		// A lockfile is refreshed from the result; a pin has no resolver, so the
		// edit of the original has to give the result again.
		locked := base == "poetry.lock" || base == "uv.lock"
		res.Manager, res.Command = "wardori", "rewrite the pinned version"
		if locked {
			files = append(files, path.Join(path.Dir(file), "pyproject.toml"))
			res.Manager, res.Command = "poetry", "poetry update --lock"
			if base == "uv.lock" {
				res.Manager, res.Command = "uv", "uv lock"
			}
			res.Version = toolVersion(ctx, tmp, nil, res.Manager, "--version")
		}
		for _, u := range ups {
			switch res.Manager {
			case "poetry":
				res.Command += " " + u.Name
			case "uv":
				res.Command += " --upgrade-package " + u.Name + "==" + u.To
			}
		}
		for _, rel := range files {
			seed, ok := before[rel].data, true
			if locked {
				seed, err = readFile(stage, rel)
				ok = err == nil
			}
			if !ok {
				return res, fmt.Errorf("read %s: %w", rel, err)
			}
			name := filepath.Join(again, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
				return res, err
			}
			if err := os.WriteFile(name, seed, 0o600); err != nil {
				return res, err
			}
		}
		if _, err := applyPyPI(ctx, again, file, ups); err != nil {
			return res, fmt.Errorf("second relock of %s failed: %w", file, err)
		}

	default:
		return res, fmt.Errorf("%s does not support deterministic relock verification", file)
	}

	for _, rel := range files {
		first, err1 := readFile(stage, rel)
		second, err2 := readFile(again, rel)
		if errors.Is(err1, fs.ErrNotExist) && errors.Is(err2, fs.ErrNotExist) {
			continue
		}
		if err := errors.Join(err1, err2); err != nil {
			return res, err
		}
		if !bytes.Equal(first, second) {
			return res, fmt.Errorf("%s is not stable on second relock", rel)
		}
	}
	res.Stable = true
	return res, nil
}

func seedJSStage(stage, lockName string, manifest, lock, npmrc []byte) error {
	if err := os.WriteFile(filepath.Join(stage, npmManifest), manifest, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, lockName), lock, 0o600); err != nil {
		return err
	}
	if len(npmrc) > 0 {
		if err := os.WriteFile(filepath.Join(stage, ".npmrc"), npmrc, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func toolVersion(ctx context.Context, dir string, env []string, tool string, args ...string) string {
	out, err := run(ctx, dir, env, tool, args...)
	if err != nil {
		return "unknown"
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return sanitizeSummary(line)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type boundedCapture struct {
	limit int
	mu    sync.Mutex
	buf   bytes.Buffer
}

func (b *boundedCapture) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remain := b.limit - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			b.buf.Write(p[:remain])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *boundedCapture) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.ToValidUTF8(b.buf.String(), "")
}

func runGateCommand(ctx context.Context, dir string, env []string, command string, timeout time.Duration, parseTests bool) (CommandResult, error) {
	res := CommandResult{
		Command: sanitizeSummary(command),
		Started: true,
	}
	limited, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := buildVerifyCmd(limited, command)
	cmd.Dir = dir
	configureProcess(cmd)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = sanitizedEnv(env)

	capOut := &boundedCapture{limit: 128 << 10}
	tail := &outputTail{limit: 512}
	mw := io.MultiWriter(capOut, tail)
	cmd.Stdout, cmd.Stderr = mw, mw

	start := time.Now()
	runErr := cmd.Run()
	res.Duration = time.Since(start)

	if runErr != nil {
		switch {
		case ctx.Err() != nil:
			res.ExitCode = -1
			res.Error = sanitizeSummary(ctx.Err().Error())
		case limited.Err() != nil:
			res.TimedOut = true
			res.ExitCode = -1
			res.Error = fmt.Sprintf("command timed out after %s", timeout)
		default:
			if ee, ok := errors.AsType[*exec.ExitError](runErr); ok {
				res.ExitCode = ee.ExitCode()
			} else {
				res.ExitCode = -1
			}
			res.Error = sanitizeSummary(fmt.Sprintf("exit %d", res.ExitCode))
		}
	}

	if parseTests {
		discovered, passed, failed, parseErr := parseTestCounts(capOut.String())
		res.Discovered, res.Passed, res.Failed = discovered, passed, failed
		if runErr == nil {
			if parseErr != nil {
				res.Error = sanitizeSummary("malformed test output: " + parseErr.Error())
				return res, errors.New(res.Error)
			}
			if discovered <= 0 {
				res.Error = "test command discovered 0 tests"
				return res, errors.New(res.Error)
			}
			if failed > 0 {
				res.Error = fmt.Sprintf("%d test(s) failed", failed)
				return res, errors.New(res.Error)
			}
		}
	}

	if runErr != nil {
		if res.TimedOut {
			return res, fmt.Errorf("%s: %w", res.Error, context.DeadlineExceeded)
		}
		return res, errors.New(res.Error)
	}
	return res, nil
}

var (
	goTestPassRE    = regexp.MustCompile(`(?m)^\s*--- PASS:\s+\S+`)
	goTestFailRE    = regexp.MustCompile(`(?m)^\s*--- FAIL:\s+\S+`)
	goTestSkipRE    = regexp.MustCompile(`(?m)^\s*--- SKIP:\s+\S+`)
	jestTestsLineRE = regexp.MustCompile(`(?m)^Tests:\s+(.+)$`)
	vitestTestsRE   = regexp.MustCompile(`(?m)^\s*Tests\s+(.+)$`)
	countPassedRE   = regexp.MustCompile(`(\d+)\s+passed\b`)
	countFailedRE   = regexp.MustCompile(`(\d+)\s+failed\b`)
	countTotalRE    = regexp.MustCompile(`(\d+)\s+total\b`)
	countPassingRE  = regexp.MustCompile(`(\d+)\s+passing\b`)
	countFailingRE  = regexp.MustCompile(`(\d+)\s+failing\b`)
	bunPassRE       = regexp.MustCompile(`(?m)^\s*(\d+)\s+pass\b`)
	bunFailRE       = regexp.MustCompile(`(?m)^\s*(\d+)\s+fail\b`)
	nodeTestCountRE = regexp.MustCompile(`(?m)^#\s+tests\s+(\d+)`)
	nodePassCountRE = regexp.MustCompile(`(?m)^#\s+pass\s+(\d+)`)
	nodeFailCountRE = regexp.MustCompile(`(?m)^#\s+fail\s+(\d+)`)
	unittestRanRE   = regexp.MustCompile(`(?m)^Ran\s+(\d+)\s+tests?\s+in\b`)
	unittestFailRE  = regexp.MustCompile(`failures=(\d+)`)
	unittestErrRE   = regexp.MustCompile(`errors=(\d+)`)
	cargoResultRE   = regexp.MustCompile(`test result:\s+\w+\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;`)
	tapOKRE         = regexp.MustCompile(`(?m)^ok\s+\d+`)
	tapNotOKRE      = regexp.MustCompile(`(?m)^not ok\s+\d+`)
	kvTestSummaryRE = regexp.MustCompile(`discovered=(\d+)\s+passed=(\d+)\s+failed=(\d+)`)
)

func parseTestCounts(output string) (discovered, passed, failed int, err error) {
	// 1. Structured JSON summary line (e.g. {"discovered":2,"passed":2,"failed":0}) or go test -json.
	var goJSONPass, goJSONFail, goJSONSkip int
	sawGoJSON := false
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
			continue
		}
		var raw map[string]any
		if uerr := json.Unmarshal([]byte(trimmed), &raw); uerr != nil {
			continue
		}
		if _, hasDisc := raw["discovered"]; hasDisc {
			d, okD := jsonInt(raw["discovered"])
			p, okP := jsonInt(raw["passed"])
			f, okF := jsonInt(raw["failed"])
			if !okD || !okP || !okF || d < 0 || p < 0 || f < 0 || p+f > d {
				return 0, 0, 0, errors.New("invalid JSON test counts")
			}
			return d, p, f, nil
		}
		if action, _ := raw["Action"].(string); action != "" {
			if testName, _ := raw["Test"].(string); testName != "" {
				sawGoJSON = true
				switch action {
				case "pass":
					goJSONPass++
				case "fail":
					goJSONFail++
				case "skip":
					goJSONSkip++
				}
			}
		}
	}
	if sawGoJSON {
		return goJSONPass + goJSONFail + goJSONSkip, goJSONPass, goJSONFail, nil
	}

	// 2. Explicit key=value summary.
	if m := kvTestSummaryRE.FindStringSubmatch(output); m != nil {
		d, _ := strconv.Atoi(m[1])
		p, _ := strconv.Atoi(m[2])
		f, _ := strconv.Atoi(m[3])
		if p+f > d {
			return 0, 0, 0, errors.New("inconsistent test counts")
		}
		return d, p, f, nil
	}

	// 3. go test -v output.
	gp := len(goTestPassRE.FindAllString(output, -1))
	gf := len(goTestFailRE.FindAllString(output, -1))
	gs := len(goTestSkipRE.FindAllString(output, -1))
	if gp+gf+gs > 0 {
		return gp + gf + gs, gp, gf, nil
	}

	// 4. Rust cargo test.
	if matches := cargoResultRE.FindAllStringSubmatch(output, -1); len(matches) > 0 {
		for _, m := range matches {
			p, _ := strconv.Atoi(m[1])
			f, _ := strconv.Atoi(m[2])
			passed += p
			failed += f
		}
		return passed + failed, passed, failed, nil
	}

	// 5. node:test TAP summary.
	if m := nodeTestCountRE.FindStringSubmatch(output); m != nil {
		d, _ := strconv.Atoi(m[1])
		if pm := nodePassCountRE.FindStringSubmatch(output); pm != nil {
			passed, _ = strconv.Atoi(pm[1])
		}
		if fm := nodeFailCountRE.FindStringSubmatch(output); fm != nil {
			failed, _ = strconv.Atoi(fm[1])
		}
		return d, passed, failed, nil
	}

	// 6. Jest / Vitest summary lines.
	for _, re := range []*regexp.Regexp{jestTestsLineRE, vitestTestsRE} {
		if m := re.FindStringSubmatch(output); m != nil {
			line := m[1]
			if pm := countPassedRE.FindStringSubmatch(line); pm != nil {
				passed, _ = strconv.Atoi(pm[1])
			}
			if fm := countFailedRE.FindStringSubmatch(line); fm != nil {
				failed, _ = strconv.Atoi(fm[1])
			}
			if tm := countTotalRE.FindStringSubmatch(line); tm != nil {
				discovered, _ = strconv.Atoi(tm[1])
			} else {
				discovered = passed + failed
			}
			return discovered, passed, failed, nil
		}
	}

	// 7. Python unittest.
	if m := unittestRanRE.FindStringSubmatch(output); m != nil {
		d, _ := strconv.Atoi(m[1])
		if fm := unittestFailRE.FindStringSubmatch(output); fm != nil {
			v, _ := strconv.Atoi(fm[1])
			failed += v
		}
		if em := unittestErrRE.FindStringSubmatch(output); em != nil {
			v, _ := strconv.Atoi(em[1])
			failed += v
		}
		passed = max(0, d-failed)
		return d, passed, failed, nil
	}

	// 8. Bun test.
	if pm := bunPassRE.FindStringSubmatch(output); pm != nil {
		passed, _ = strconv.Atoi(pm[1])
		if fm := bunFailRE.FindStringSubmatch(output); fm != nil {
			failed, _ = strconv.Atoi(fm[1])
		}
		return passed + failed, passed, failed, nil
	}

	// 9. Mocha / pytest / generic "N passed", "N failed", "N passing".
	if pm := countPassingRE.FindStringSubmatch(output); pm != nil {
		passed, _ = strconv.Atoi(pm[1])
		if fm := countFailingRE.FindStringSubmatch(output); fm != nil {
			failed, _ = strconv.Atoi(fm[1])
		}
		return passed + failed, passed, failed, nil
	}
	if pm := countPassedRE.FindStringSubmatch(output); pm != nil {
		passed, _ = strconv.Atoi(pm[1])
		if fm := countFailedRE.FindStringSubmatch(output); fm != nil {
			failed, _ = strconv.Atoi(fm[1])
		}
		return passed + failed, passed, failed, nil
	}
	if fm := countFailedRE.FindStringSubmatch(output); fm != nil {
		failed, _ = strconv.Atoi(fm[1])
		return failed, 0, failed, nil
	}

	// 10. TAP lines.
	tok := len(tapOKRE.FindAllString(output, -1))
	tfail := len(tapNotOKRE.FindAllString(output, -1))
	if tok+tfail > 0 {
		return tok + tfail, tok, tfail, nil
	}

	return 0, 0, 0, nil
}

func jsonInt(v any) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) {
		return 0, false
	}
	return int(f), true
}

var (
	secretURLRE   = regexp.MustCompile(`://[^/@\s]+@`)
	secretTokenRE = regexp.MustCompile(`(?i)(bearer\s+\S+|gh[pousr]_[A-Za-z0-9_]+|glpat-[A-Za-z0-9_\-]+|AKIA[0-9A-Z]{16}|(token|password|secret|apikey|api_key)\s*[:=]\s*\S+)`)
)

// RedactSensitive strips common credentials and tokens from strings before
// recording them in command summaries or PR evidence.
func RedactSensitive(s string) string {
	s = secretURLRE.ReplaceAllString(s, "://***@")
	s = secretTokenRE.ReplaceAllString(s, "***")
	return s
}

func sanitizeSummary(s string) string {
	s = RedactSensitive(strings.TrimSpace(s))
	var b strings.Builder
	b.Grow(min(len(s), 256))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
		default:
			b.WriteRune(r)
		}
		if b.Len() >= 256 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

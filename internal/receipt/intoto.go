package receipt

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

const (
	// StatementType is the in-toto Statement v1 envelope type URI.
	StatementType = "https://in-toto.io/Statement/v1"
	// PredicateType is Wardori's coverage receipt predicate type URI.
	PredicateType = "https://wardori.dev/coverage-receipt/v1"

	maxCoveragePaths = 100
)

// ResourceDescriptor identifies an artifact or input by name and digest map,
// matching the in-toto Statement v1 specification.
type ResourceDescriptor struct {
	Name        string            `json:"name"`
	Digest      map[string]string `json:"digest"`
	Annotations map[string]any    `json:"annotations,omitempty"`
}

// Statement is a bare in-toto Statement v1 carrying a Wardori coverage receipt.
// DSSE signing/wrapping (payloadType: application/vnd.in-toto+json) is a follow-up.
type Statement struct {
	Type          string               `json:"_type"`
	Subject       []ResourceDescriptor `json:"subject"`
	PredicateType string               `json:"predicateType"`
	Predicate     Predicate            `json:"predicate"`
}

// ScannerEntry records one scanner execution without raw error text.
type ScannerEntry struct {
	Name       string   `json:"name"`
	Version    string   `json:"version,omitempty"`
	Kinds      []string `json:"kinds"`
	Status     string   `json:"status"`
	DurationMs int64    `json:"durationMs"`
}

// CoverageSummary records directory walk coverage counts and capped sorted path lists.
type CoverageSummary struct {
	UnreadableCount int      `json:"unreadableCount"`
	UnlockedCount   int      `json:"unlockedCount"`
	ExcludedCount   int      `json:"excludedCount"`
	AnalyzedCount   int      `json:"analyzedCount"`
	Unreadable      []string `json:"unreadable"`
	Unlocked        []string `json:"unlocked"`
}

// Pinned holds the 4 required input digests for receipt verification.
type Pinned struct {
	Commit   ResourceDescriptor `json:"commit"`
	Lockfile ResourceDescriptor `json:"lockfile"`
	Policy   ResourceDescriptor `json:"wardoriYml"`
	Engine   ResourceDescriptor `json:"scannerRules"`
}

// Predicate is the payload of a Wardori coverage receipt.
type Predicate struct {
	Verdict   Verdict         `json:"verdict"`
	ExitCode  int             `json:"exitCode"`
	Complete  bool            `json:"complete"`
	Reasons   []Reason        `json:"reasons"`
	Pinned    Pinned          `json:"pinned"`
	Scanners  []ScannerEntry  `json:"scanners"`
	Coverage  CoverageSummary `json:"coverage"`
	Kinds     []string        `json:"kinds"`
	Timestamp string          `json:"timestamp"`
	Wardori   string          `json:"wardori"`
}

// Mismatch describes a digest difference found by Verify.
type Mismatch struct {
	Field string `json:"field"`
	Want  string `json:"want"`
	Got   string `json:"got"`
}

// Build constructs an in-toto Statement v1 coverage receipt.
// Any empty or malformed pinned digest is rejected (fail-closed).
// When r lacks FinishedAt and StartedAt, an optional caller-supplied timestamp
// in now is used instead of calling time.Now(), keeping canonical output
// deterministic.
func Build(in Inputs, r *model.Report, d Decision, cov scanner.Coverage, now ...time.Time) (Statement, error) {
	commit := strings.ToLower(strings.TrimSpace(in.Commit))
	if !gitCommitRe.MatchString(commit) {
		return Statement{}, fmt.Errorf("%w: commit digest missing or invalid", ErrNoCommit)
	}
	diffHash := strings.ToLower(strings.TrimSpace(in.DiffHash))
	if !hex64Re.MatchString(diffHash) {
		return Statement{}, errors.New("receipt: diffHash digest missing or invalid")
	}

	lockDigest := strings.ToLower(strings.TrimSpace(in.LockfileDigest))
	if lockDigest == "" {
		if in.Lockfiles == nil {
			return Statement{}, errors.New("receipt: lockfile digest missing")
		}
		lockDigest = AggregateLockfiles(in.Lockfiles)
	}
	if !hex64Re.MatchString(lockDigest) {
		return Statement{}, errors.New("receipt: lockfile digest invalid")
	}

	policyDigest := strings.ToLower(strings.TrimSpace(in.Policy))
	if !hex64Re.MatchString(policyDigest) {
		return Statement{}, errors.New("receipt: policy digest missing or invalid")
	}

	rulesDig := strings.ToLower(strings.TrimSpace(in.RulesDigest))
	if !hex64Re.MatchString(rulesDig) {
		return Statement{}, errors.New("receipt: rules digest missing or invalid")
	}
	for k, v := range in.Scanners {
		if !hex64Re.MatchString(strings.ToLower(strings.TrimSpace(v))) {
			return Statement{}, fmt.Errorf("receipt: scanner %q digest invalid", sanitize(k))
		}
	}
	engineDigest := strings.ToLower(strings.TrimSpace(in.EngineDigest))
	if engineDigest == "" {
		engineDigest = AggregateEngine(in.Scanners, rulesDig)
	}
	if !hex64Re.MatchString(engineDigest) {
		return Statement{}, errors.New("receipt: scanner/rules digest invalid")
	}

	repoName := "repository"
	toolVersion := ""
	ts := ""
	if r != nil {
		if p := sanitize(r.Project); p != "" {
			repoName = p
		} else if t := sanitize(r.Target); t != "" {
			repoName = t
		}
		toolVersion = sanitize(r.ToolVersion)
		switch {
		case !r.FinishedAt.IsZero():
			ts = r.FinishedAt.UTC().Format(time.RFC3339)
		case !r.StartedAt.IsZero():
			ts = r.StartedAt.UTC().Format(time.RFC3339)
		}
	}
	if ts == "" && len(now) > 0 && !now[0].IsZero() {
		ts = now[0].UTC().Format(time.RFC3339)
	}

	scanners := []ScannerEntry{}
	kindSet := map[string]bool{}
	if r != nil {
		for _, s := range r.Scanners {
			ks := make([]string, 0, len(s.Kinds))
			for _, k := range s.Kinds {
				ksStr := sanitize(string(k))
				if ksStr != "" {
					ks = append(ks, ksStr)
					kindSet[ksStr] = true
				}
			}
			slices.Sort(ks)
			ks = slices.Compact(ks)
			scanners = append(scanners, ScannerEntry{
				Name:       sanitize(s.Name),
				Version:    sanitize(s.Version),
				Kinds:      ks,
				Status:     sanitize(s.Status),
				DurationMs: s.Duration,
			})
		}
	}
	slices.SortStableFunc(scanners, func(a, b ScannerEntry) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Status, b.Status))
	})

	kinds := make([]string, 0, len(kindSet))
	for k := range kindSet {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)

	reasons := make([]Reason, 0, len(d.Reasons))
	for _, rs := range d.Reasons {
		reasons = append(reasons, Reason{
			Code:   sanitize(rs.Code),
			Detail: truncate(sanitize(rs.Detail), 200),
		})
	}

	policyAnn := map[string]any{
		"present": in.PolicyPresent,
	}
	if in.PolicyRef != "" {
		policyAnn["policyRef"] = sanitize(in.PolicyRef)
	}

	stmt := Statement{
		Type: StatementType,
		Subject: []ResourceDescriptor{
			{
				Name:   repoName + "@" + commit,
				Digest: map[string]string{"gitCommit": commit},
			},
			{
				Name:   "diff",
				Digest: map[string]string{"sha256": diffHash},
			},
		},
		PredicateType: PredicateType,
		Predicate: Predicate{
			Verdict:  d.Verdict,
			ExitCode: d.Verdict.ExitCode(),
			Complete: d.Complete,
			Reasons:  reasons,
			Pinned: Pinned{
				Commit: ResourceDescriptor{
					Name: "commit",
					Digest: map[string]string{
						"gitCommit": commit,
						"sha256":    diffHash,
					},
				},
				Lockfile: ResourceDescriptor{
					Name:   "lockfile",
					Digest: map[string]string{"sha256": lockDigest},
				},
				Policy: ResourceDescriptor{
					Name:        ".wardori.yml",
					Digest:      map[string]string{"sha256": policyDigest},
					Annotations: policyAnn,
				},
				Engine: ResourceDescriptor{
					Name:   "scanner-rules",
					Digest: map[string]string{"sha256": engineDigest},
				},
			},
			Scanners: scanners,
			Coverage: CoverageSummary{
				UnreadableCount: len(cov.Unreadable),
				UnlockedCount:   len(cov.Unlocked),
				ExcludedCount:   cov.Excluded,
				AnalyzedCount:   cov.Files,
				Unreadable:      cappedSortedPaths(cov.Unreadable),
				Unlocked:        cappedSortedPaths(cov.Unlocked),
			},
			Kinds:     kinds,
			Timestamp: ts,
			Wardori:   toolVersion,
		},
	}
	return stmt, nil
}

func cappedSortedPaths(paths []string) []string {
	out := make([]string, 0, min(len(paths), maxCoveragePaths))
	cleaned := make([]string, 0, len(paths))
	for _, p := range paths {
		if s := sanitize(p); s != "" {
			cleaned = append(cleaned, s)
		}
	}
	slices.Sort(cleaned)
	cleaned = slices.Compact(cleaned)
	if len(cleaned) > maxCoveragePaths {
		cleaned = cleaned[:maxCoveragePaths]
	}
	out = append(out, cleaned...)
	return out
}

// MarshalCanonical serializes the Statement as deterministic canonical JSON:
// lexicographically sorted object keys at every depth, no HTML escaping, and a
// single trailing newline.
func (s Statement) MarshalCanonical() ([]byte, error) {
	return marshalCanonicalValue(s)
}

// PredicateDigest computes the SHA-256 hex digest of the canonical predicate JSON.
func (s Statement) PredicateDigest() (string, error) {
	raw, err := marshalCanonicalValue(s.Predicate)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func marshalCanonicalValue(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParseStatement decodes and structurally validates an in-toto Statement v1 receipt.
func ParseStatement(data []byte) (Statement, error) {
	var stmt Statement
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&stmt); err != nil {
		return Statement{}, fmt.Errorf("invalid receipt JSON: %w", err)
	}
	if stmt.Type != StatementType {
		return Statement{}, fmt.Errorf("unexpected statement _type %q, want %q", stmt.Type, StatementType)
	}
	if stmt.PredicateType != PredicateType {
		return Statement{}, fmt.Errorf("unexpected predicateType %q, want %q", stmt.PredicateType, PredicateType)
	}
	if len(stmt.Subject) < 2 {
		return Statement{}, errors.New("receipt missing required subjects")
	}
	if !gitCommitRe.MatchString(stmt.Predicate.Pinned.Commit.Digest["gitCommit"]) {
		return Statement{}, errors.New("receipt has missing or invalid pinned commit digest")
	}
	for name, val := range map[string]string{
		"commit.sha256":       stmt.Predicate.Pinned.Commit.Digest["sha256"],
		"lockfile.sha256":     stmt.Predicate.Pinned.Lockfile.Digest["sha256"],
		"wardoriYml.sha256":   stmt.Predicate.Pinned.Policy.Digest["sha256"],
		"scannerRules.sha256": stmt.Predicate.Pinned.Engine.Digest["sha256"],
	} {
		if !hex64Re.MatchString(val) {
			return Statement{}, fmt.Errorf("receipt has missing or invalid pinned digest %s", name)
		}
	}
	return stmt, nil
}

// PolicyRefFromStatement extracts the recorded --policy-ref annotation if set.
func PolicyRefFromStatement(stmt Statement) string {
	if stmt.Predicate.Pinned.Policy.Annotations == nil {
		return ""
	}
	if v, ok := stmt.Predicate.Pinned.Policy.Annotations["policyRef"].(string); ok {
		return v
	}
	return ""
}

// Verify compares a parsed Statement against freshly computed Inputs across all
// 4 pinned digests and the Statement Subject.
func Verify(stmt Statement, in Inputs) ([]Mismatch, error) {
	var mismatches []Mismatch
	check := func(field, want, got string) {
		if want != got {
			mismatches = append(mismatches, Mismatch{Field: field, Want: want, Got: got})
		}
	}

	lockDig := in.LockfileDigest
	if lockDig == "" && in.Lockfiles != nil {
		lockDig = AggregateLockfiles(in.Lockfiles)
	}
	engineDig := in.EngineDigest
	if engineDig == "" {
		engineDig = AggregateEngine(in.Scanners, in.RulesDigest)
	}

	check("pinned.commit.gitCommit", stmt.Predicate.Pinned.Commit.Digest["gitCommit"], in.Commit)
	check("pinned.commit.sha256", stmt.Predicate.Pinned.Commit.Digest["sha256"], in.DiffHash)
	check("pinned.lockfile.sha256", stmt.Predicate.Pinned.Lockfile.Digest["sha256"], lockDig)
	check("pinned.wardoriYml.sha256", stmt.Predicate.Pinned.Policy.Digest["sha256"], in.Policy)
	check("pinned.scannerRules.sha256", stmt.Predicate.Pinned.Engine.Digest["sha256"], engineDig)

	// Also verify the in-toto Subject matches Commit and DiffHash so forging
	// subject independently of predicate is detected.
	var subjCommit, subjDiff string
	for _, s := range stmt.Subject {
		if c, ok := s.Digest["gitCommit"]; ok && subjCommit == "" {
			subjCommit = c
		}
		if d, ok := s.Digest["sha256"]; ok && s.Name == "diff" && subjDiff == "" {
			subjDiff = d
		}
	}
	check("subject.gitCommit", subjCommit, in.Commit)
	check("subject.diff.sha256", subjDiff, in.DiffHash)

	return mismatches, nil
}

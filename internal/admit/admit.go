// Package admit decides whether a package may be installed.
package admit

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/policy"
)

type Ecosystem string

const (
	NPM   Ecosystem = "npm"
	PyPI  Ecosystem = "pypi"
	Go    Ecosystem = "go"
	Cargo Ecosystem = "cargo"
)

type Verdict string

const (
	Allow   Verdict = "ALLOW"
	Warn    Verdict = "WARN"
	Block   Verdict = "BLOCK"
	Unknown Verdict = "UNKNOWN"
)

type SignalID string

const (
	SigNotFound      SignalID = "not_found"
	SigPlaceholder   SignalID = "security_placeholder"
	SigYoung         SignalID = "too_new"
	SigLowDownloads  SignalID = "low_downloads"
	SigCombosquat    SignalID = "combosquat"
	SigNoProvenance  SignalID = "no_provenance"
	SigInstallScript SignalID = "install_script"
	SigDenied        SignalID = "denied"
	SigAllowed       SignalID = "allowed"
	SigPopular       SignalID = "popular"
)

// Reason says why a verdict is UNKNOWN.
type Reason string

const (
	ReasonTimeout        Reason = "registry_timeout"
	ReasonRegistry       Reason = "registry_error"
	ReasonInvalidReply   Reason = "registry_invalid_response"
	ReasonTooLarge       Reason = "registry_too_large"
	ReasonOfflineMiss    Reason = "offline_cache_miss"
	ReasonNameInvalid    Reason = "name_invalid"
	ReasonVersionInvalid Reason = "version_invalid"
)

type Evidence struct {
	AgeDays          *int   `json:"ageDays,omitempty"`
	WeeklyDownloads  *int64 `json:"weeklyDownloads,omitempty"`
	SimilarTo        string `json:"similarTo,omitempty"` // only a name of the embedded corpus
	Distance         *int   `json:"distance,omitempty"`
	Kind             string `json:"kind,omitempty"`
	SdistOnly        *bool  `json:"sdistOnly,omitempty"`
	HasAttestation   *bool  `json:"hasAttestation,omitempty"`
	HasInstallScript *bool  `json:"hasInstallScript,omitempty"`
}

type Signal struct {
	ID       SignalID `json:"id"`
	Weight   float64  `json:"weight"`
	Evidence Evidence `json:"evidence"`
}

type Decision struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version,omitempty"`
	Verdict   Verdict   `json:"verdict"`
	Score     float64   `json:"score"`
	Signals   []Signal  `json:"signals"`
	Reason    Reason    `json:"reason,omitempty"`
	Message   string    `json:"message"`
	Cached    bool      `json:"cached"`
	CheckedAt time.Time `json:"checkedAt"`
}

type Spec struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type Request struct {
	Ecosystem Ecosystem
	Packages  []Spec
	Offline   bool
	NoCache   bool
	Strict    bool
	Policy    policy.Admit
}

// Registry addresses, overridable in tests.
var (
	NPMURL          = "https://registry.npmjs.org"
	NPMDownloadsURL = "https://api.npmjs.org/downloads/point/last-week"
	PyPIURL         = "https://pypi.org"
	GoProxyURL      = "https://proxy.golang.org"
	CratesURL       = "https://crates.io"
	// CacheDir replaces the user cache directory when set.
	CacheDir string
)

var (
	now           = time.Now
	budget        = 1500 * time.Millisecond
	maxBody int64 = 16 << 20
)

const (
	parallel          = 8
	defaultMinAgeDays = 30
	defaultMinWeekly  = 100
)

// Admit returns one decision per requested package, in order. A package that
// cannot be checked is UNKNOWN, never ALLOW.
func Admit(ctx context.Context, req Request) ([]Decision, error) {
	if !slices.Contains([]Ecosystem{NPM, PyPI, Go, Cargo}, req.Ecosystem) {
		return nil, errors.New("unsupported ecosystem: use npm, pypi, go or cargo")
	}
	if len(req.Packages) == 0 {
		return nil, errors.New("no packages")
	}
	if req.Policy.MinAgeDays == 0 {
		req.Policy.MinAgeDays = defaultMinAgeDays
	}
	if req.Policy.MinWeeklyDownloads == 0 {
		req.Policy.MinWeeklyDownloads = defaultMinWeekly
	}
	c := &cache{entries: map[string]entry{}}
	if !req.NoCache {
		c = loadCache()
	}
	out := make([]Decision, len(req.Packages))
	var wg sync.WaitGroup
	slots := make(chan struct{}, parallel)
	for i, p := range req.Packages {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			out[i] = check(ctx, req, p, c)
		})
	}
	wg.Wait()
	if !req.NoCache {
		c.save()
	}
	return out, nil
}

func check(ctx context.Context, req Request, p Spec, c *cache) Decision {
	d := Decision{Ecosystem: req.Ecosystem, Signals: []Signal{}, CheckedAt: now().UTC().Truncate(time.Second)}
	unknown := func(r Reason) Decision {
		d.Verdict, d.Reason = Unknown, r
		d.Message = message(d)
		return d
	}
	// Nothing is echoed or sent before it has been validated.
	if !validName(req.Ecosystem, p.Name) {
		return unknown(ReasonNameInvalid)
	}
	d.Name = p.Name
	if p.Version == "latest" {
		p.Version = ""
	}
	if p.Version != "" && !versionRE.MatchString(p.Version) {
		return unknown(ReasonVersionInvalid)
	}
	d.Version = p.Version
	key := normalize(req.Ecosystem, p.Name)

	listed := func(list []string) bool {
		return slices.ContainsFunc(list, func(e string) bool {
			eco, name, _ := strings.Cut(e, ":")
			return Ecosystem(eco) == req.Ecosystem && normalize(req.Ecosystem, name) == key
		})
	}
	switch {
	case listed(req.Policy.Deny):
		return finish(d, req, []scored{{Signal{ID: SigDenied}, 100}})
	case listed(req.Policy.Allow):
		return finish(d, req, []scored{{Signal{ID: SigAllowed}, 0}})
	case isPopular(req.Ecosystem, p.Name):
		return finish(d, req, []scored{{Signal{ID: SigPopular}, 0}})
	}

	ck := cacheKey(req.Ecosystem, key, p.Version)
	f, hit := c.get(ck, req.Policy.MinAgeDays)
	d.Cached = hit
	if !hit {
		if req.Offline {
			return unknown(ReasonOfflineMiss)
		}
		ctx, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		var err error
		if f, err = lookup(ctx, req.Ecosystem, p.Name, p.Version); err != nil {
			reason := ReasonRegistry
			if le, ok := errors.AsType[lookupError](err); ok {
				reason = Reason(le)
			}
			return unknown(reason)
		}
		c.put(ck, f)
	}
	return finish(d, req, signals(req, p.Name, f))
}

// Overall is the worst verdict: BLOCK, then UNKNOWN, WARN, ALLOW.
func Overall(ds []Decision) Verdict {
	for _, v := range []Verdict{Block, Unknown, Warn} {
		if slices.ContainsFunc(ds, func(d Decision) bool { return d.Verdict == v }) {
			return v
		}
	}
	return Allow
}

// ParseSpec splits name@version (or name==version).
func ParseSpec(s string) Spec {
	if name, version, ok := strings.Cut(s, "=="); ok {
		return Spec{name, version}
	}
	if i := strings.LastIndexByte(s, '@'); i > 0 {
		return Spec{s[:i], s[i+1:]}
	}
	return Spec{Name: s}
}

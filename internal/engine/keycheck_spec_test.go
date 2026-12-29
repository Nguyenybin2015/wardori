package engine

// The real Gitleaks finds made-up keys; the providers are fakes in memory.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/report"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

const keyCheckName = "key-check"

// fakeGitHub answers for api.github.com by key. 0 is a network error.
type fakeGitHub struct {
	*testing.T
	answers map[string]int
	mu      sync.Mutex
	sent    []string
}

func (g *fakeGitHub) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
		g.Errorf("request to %s://%s, want none", r.URL.Scheme, r.URL.Host)
		return nil, errors.New("unexpected host")
	}
	if all := fmt.Sprint(r.URL, r.Header); strings.Contains(all, "secretproject") || strings.Contains(all, "file.py") {
		g.Errorf("the request names the project or the file: %s", all)
	}
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	g.mu.Lock()
	g.sent = append(g.sent, key)
	g.mu.Unlock()
	code, ok := g.answers[key]
	if !ok {
		g.Error("a key was sent that should not be")
	}
	if code == 0 {
		return nil, errors.New("cannot connect with " + key)
	}
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
}

// scanKeys looks for secrets and checks them. change can turn that off again.
func scanKeys(t *testing.T, dir string, answers map[string]int, change func(*Config)) (*model.Report, *fakeGitHub) {
	t.Helper()
	g := &fakeGitHub{T: t, answers: answers}
	cfg := Config{Options: scanner.Options{Target: dir, TargetType: scanner.TargetDirectory, Kinds: map[model.Kind]bool{model.KindSecret: true}},
		Project: "secretproject", CheckKeys: true, KeyClient: &http.Client{Transport: g}}
	if change != nil {
		change(&cfg)
	}
	r, err := Scan(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r, g
}

func keyCheckRuns(r *model.Report) (runs []model.ScannerRun) {
	for _, s := range r.Scanners {
		if s.Name == keyCheckName {
			runs = append(runs, s)
		}
	}
	return runs
}

func wantKeyRun(t *testing.T, r *model.Report, status, msg string) {
	t.Helper()
	runs := keyCheckRuns(r)
	if len(runs) != 1 {
		t.Fatalf("%d runs %s, want 1", len(runs), keyCheckName)
	}
	if s := runs[0]; s.Status != status || s.Error != msg || s.Kinds == nil || len(s.Kinds) != 0 || !s.IsEnrichment() {
		t.Errorf("run %+v, want status %q, error %q and an enrichment without kinds", s, status, msg)
	}
	if !r.Complete(model.KindSecret) {
		t.Error("the scan for secrets is not complete")
	}
}

// keyStatuses lists "file status" of all findings, sorted.
func keyStatuses(r *model.Report) (out []string) {
	for _, f := range r.Findings {
		s := "none"
		if f.KeyCheck != nil {
			s = f.KeyCheck.Status
		}
		out = append(out, f.Location.File+" "+s)
	}
	slices.Sort(out)
	return out
}

func wantKeyStatuses(t *testing.T, r *model.Report, want ...string) {
	t.Helper()
	if got := keyStatuses(r); !slices.Equal(got, want) {
		t.Fatalf("keys %q, want %q", got, want)
	}
}

func TestK7FindingsSayWhetherTheKeyWorks(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	active, refused, unknown, past := newPAT(t), newPAT(t), newPAT(t), newPAT(t)
	sum := sha256.Sum256([]byte("a fixed value")) // not random: Gitleaks skips some values
	g.commit("2026-01-01", map[string]string{"past.py": line(past)})
	g.commit("2026-01-02", map[string]string{"past.py": "",
		"active_file.py": line(active), "again_file.py": line(active), "refused_file.py": line(refused), "unknown_file.py": line(unknown),
		"aws_file.py":     line("AKIA" + randomText(t, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)),
		"generic_file.py": "api_key = \"" + hex.EncodeToString(sum[:20]) + "\"\n"})
	before := time.Now()
	r, net := scanKeys(t, g.dir, map[string]int{active: 200, refused: 401, unknown: 500, past: 200}, func(c *Config) { c.Extra = map[string]bool{historyName: true} })
	wantKeyStatuses(t, r, "active_file.py active", "again_file.py active", "aws_file.py none", "generic_file.py none", "past.py active", "refused_file.py refused", "unknown_file.py none")
	if len(net.sent) != 4 {
		t.Errorf("%d requests, want 4: one for each key of GitHub", len(net.sent))
	}
	for _, f := range r.Findings {
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		k := f.KeyCheck
		if k == nil {
			if _, ok := out["keyCheck"]; ok {
				t.Errorf("%s: keyCheck in %s, want none", f.Location.File, b)
			}
			continue
		}
		if k.Host != "api.github.com" || k.At.Before(before.Add(-time.Second)) || k.At.After(time.Now().Add(time.Second)) {
			t.Errorf("%s: %+v, want api.github.com and the time of the scan", f.Location.File, *k)
		}
		if m, _ := out["keyCheck"].(map[string]any); len(m) != 3 || m["status"] != k.Status || m["host"] != k.Host || m["at"] == nil {
			t.Errorf("%s: JSON %v, want status, host and at", f.Location.File, m)
		}
	}
}

func TestK8OffByDefault(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	g.commit("2026-01-01", map[string]string{"file.py": line(newPAT(t))})
	r, _ := scanKeys(t, g.dir, nil, func(c *Config) { c.CheckKeys = false }) // any request fails the test
	wantKeyStatuses(t, r, "file.py none")
	if runs := keyCheckRuns(r); len(runs) != 0 {
		t.Errorf("runs %+v, want none", runs)
	}
	if b, _ := json.Marshal(r); strings.Contains(string(b), "keyCheck") {
		t.Error("the report has keyCheck")
	}
}

func TestK8Run(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	a, b, c := newPAT(t), newPAT(t), newPAT(t)
	g.commit("2026-01-01", map[string]string{"a_file.py": line(a), "b_file.py": line(b), "c_file.py": line(c)})
	for _, tc := range []struct {
		name        string
		answers     map[string]int
		status, msg string
		want        []string
	}{
		{"all checked", map[string]int{a: 200, b: 401, c: 200}, "ok", "", []string{"a_file.py active", "b_file.py refused", "c_file.py active"}},
		{"one failed", map[string]int{a: 200, b: 401, c: 0}, "error", "1 key(s) could not be checked", []string{"a_file.py active", "b_file.py refused", "c_file.py none"}},
		{"two failed", map[string]int{a: 500, b: 401, c: 403}, "error", "2 key(s) could not be checked", []string{"a_file.py none", "b_file.py refused", "c_file.py none"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := scanKeys(t, g.dir, tc.answers, nil)
			wantKeyRun(t, r, tc.status, tc.msg)
			wantKeyStatuses(t, r, tc.want...)
		})
	}
	t.Run("offline", func(t *testing.T) {
		r, _ := scanKeys(t, g.dir, nil, func(c *Config) { c.Offline = true })
		wantKeyRun(t, r, "skipped", "offline")
		wantKeyStatuses(t, r, "a_file.py none", "b_file.py none", "c_file.py none")
	})
	t.Run("secrets left out", func(t *testing.T) {
		r, _ := scanKeys(t, g.dir, nil, func(c *Config) {
			c.Kinds, c.Skip = nil, []model.Kind{model.KindSCA, model.KindCode, model.KindIaC, model.KindSecret, model.KindLicense}
		})
		if runs := keyCheckRuns(r); len(runs) != 0 || len(r.Findings) != 0 {
			t.Errorf("runs %+v and %d findings, want none", runs, len(r.Findings))
		}
	})
}

func TestK9Score(t *testing.T) {
	check := func(status string) *model.KeyCheck { return &model.KeyCheck{Status: status, Host: "api.github.com"} }
	for _, tc := range []struct {
		name string
		f    model.Finding
		want int
	}{
		{"not checked", model.Finding{Severity: model.High}, 540},
		{"active", model.Finding{Severity: model.High, KeyCheck: check("active")}, 840},
		{"refused", model.Finding{Severity: model.High, KeyCheck: check("refused")}, 540},
		{"active, below the maximum", model.Finding{Severity: model.Critical, KeyCheck: check("active")}, 980},
		{"active, above the maximum", model.Finding{CVSS: 10, KEV: true, KeyCheck: check("active")}, 1000},
	} {
		if got := score(&tc.f); got != tc.want {
			t.Errorf("%s: score %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestK9AndK10OnlyTheScoreChanges(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	active, refused := newPAT(t), newPAT(t)
	g.commit("2026-01-01", map[string]string{"a_file.py": line(active), "b_file.py": line(refused)})
	off, _ := scanKeys(t, g.dir, nil, func(c *Config) { c.CheckKeys = false })
	on, _ := scanKeys(t, g.dir, map[string]int{active: 200, refused: 401}, nil)
	byFile := func(r *model.Report) map[string]model.Finding {
		m := map[string]model.Finding{}
		for _, f := range r.Findings {
			m[f.Location.File] = f
		}
		return m
	}
	was, is := byFile(off), byFile(on)
	for file, score := range map[string]int{"a_file.py": 840, "b_file.py": 540} {
		if was[file].Fingerprint == "" || is[file].Fingerprint != was[file].Fingerprint {
			t.Errorf("%s: fingerprint %q, want %q as without the check", file, is[file].Fingerprint, was[file].Fingerprint)
		}
		if is[file].Severity != model.High || is[file].Score != score {
			t.Errorf("%s: severity %s, score %d, want high and %d", file, is[file].Severity, is[file].Score, score)
		}
	}
}

func TestK10KeysAreNeverPrinted(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	keys := []string{newPAT(t), newPAT(t), newPAT(t)}
	g.commit("2026-01-01", map[string]string{"a_file.py": line(keys[0]), "b_file.py": line(keys[1]), "c_file.py": line(keys[2])})
	hidden := func(what, s string) {
		t.Helper()
		for _, k := range keys {
			if strings.Contains(s, k) || strings.Contains(s, strings.Trim(fmt.Sprint([]byte(k)), "[]")) {
				t.Errorf("%s contains a key", what)
			}
		}
	}
	printed := func(what string, fs []model.Finding) {
		t.Helper()
		if len(fs) != len(keys) {
			t.Fatalf("%s: %d findings, want %d", what, len(fs), len(keys))
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			hidden(what+" with "+verb, fmt.Sprintf(verb, fs)+fmt.Sprintf(verb, fs[0])+fmt.Sprintf(verb, &fs[0]))
		}
		b, err := json.Marshal(fs)
		if err != nil {
			t.Fatal(err)
		}
		hidden(what+" as JSON", string(b))
	}

	// The scanner is where a key could be kept for the check.
	var found []model.Finding
	for _, res := range scanner.Run(t.Context(), scanner.Options{Target: g.dir, TargetType: scanner.TargetDirectory, Kinds: map[model.Kind]bool{model.KindSecret: true}}) {
		found = append(found, res.Findings...)
	}
	printed("the scanner's findings", found)

	r, _ := scanKeys(t, g.dir, map[string]int{keys[0]: 200, keys[1]: 401, keys[2]: 0}, nil)
	printed("the report's findings", r.Findings)
	hidden("the report", fmt.Sprintf("%v %+v %#v", r, r, *r))
	for _, format := range report.Formats {
		var out bytes.Buffer
		if err := report.Write(&out, format, r, report.Options{Verbose: true}); err != nil {
			t.Fatal(err)
		}
		hidden("the "+format+" report", out.String())
	}
}

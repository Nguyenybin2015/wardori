package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

type feeds struct {
	epssCalls, kevCalls atomic.Int32
	down                atomic.Bool
}

func start(t *testing.T) *feeds {
	t.Helper()
	fd := &feeds{}
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	mux := http.NewServeMux()
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) {
		fd.epssCalls.Add(1)
		if fd.down.Load() {
			http.Error(w, "down", 500)
			return
		}
		ids := strings.Split(r.URL.Query().Get("cve"), ",")
		if len(ids) > 100 || len(r.URL.Query().Get("cve")) > 2000 {
			t.Errorf("batch of %d ids", len(ids))
		}
		var data []map[string]string
		for _, id := range ids {
			if !cveRE.MatchString(id) {
				t.Errorf("sent %q to the API", id)
			}
			if id != "CVE-2020-9999" {
				data = append(data, map[string]string{"cve": id, "epss": "0.250000000"})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"status": "OK", "data": data})
	})
	mux.HandleFunc("/blocked", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusForbidden) })
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		fd.kevCalls.Add(1)
		if fd.down.Load() {
			fmt.Fprint(w, `{"vulnerabilities":[]}`)
			return
		}
		fmt.Fprint(w, `{"count":1,"vulnerabilities":[{"cveID":"CVE-2020-0002"}]}`)
	})
	srv := httptest.NewServer(mux)
	oldEPSS, oldKEV := EPSSURL, KEVURLs
	EPSSURL, KEVURLs = srv.URL+"/epss", []string{srv.URL + "/blocked", srv.URL + "/kev"}
	t.Cleanup(func() { srv.Close(); EPSSURL, KEVURLs, now = oldEPSS, oldKEV, time.Now })
	return fd
}

func sample() []model.Finding {
	return []model.Finding{
		{RuleID: "CVE-2020-0001"},
		{RuleID: "GHSA-aaaa", Aliases: []string{"cve-2020-0002"}},
		{RuleID: "my-private-rule", Aliases: []string{"INTERNAL-1"}},
		{RuleID: "CVE-2020-9999"},
	}
}

func check(t *testing.T, fs []model.Finding) {
	t.Helper()
	if fs[0].EPSS != 0.25 || fs[0].KEV || fs[1].EPSS != 0.25 || !fs[1].KEV || fs[2].EPSS != 0 || fs[2].KEV || fs[3].EPSS != 0 {
		t.Errorf("unexpected enrichment: %+v", fs)
	}
}

func TestEnrichAndCache(t *testing.T) {
	fd := start(t)
	for range 2 {
		fs := sample()
		if err := Enrich(context.Background(), fs); err != nil {
			t.Fatal(err)
		}
		check(t, fs)
	}
	if e, k := fd.epssCalls.Load(), fd.kevCalls.Load(); e != 1 || k != 1 {
		t.Errorf("cache not used: %d EPSS and %d KEV calls", e, k)
	}

	fd.down.Store(true)
	now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	fs := sample()
	if err := Enrich(context.Background(), fs); err != nil {
		t.Errorf("stale cache: %v", err)
	}
	check(t, fs)
	if fd.epssCalls.Load() < 2 || fd.kevCalls.Load() < 2 {
		t.Error("no refresh attempted after 24h")
	}

	now = func() time.Time { return time.Now().Add(30 * 24 * time.Hour) }
	fs = sample()
	if err := Enrich(context.Background(), fs); err == nil {
		t.Error("month-old data used without a warning")
	}
	check(t, fs)
}

func TestEnrichFailure(t *testing.T) {
	fd := start(t)
	fd.down.Store(true)
	err := Enrich(context.Background(), sample())
	if err == nil || !strings.Contains(err.Error(), "EPSS") || !strings.Contains(err.Error(), "KEV") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("XDG_CACHE_HOME"), "wardori", "kev.json")); err == nil {
		t.Error("an empty catalogue was cached")
	}
	if err := Enrich(context.Background(), sample()[2:3]); err != nil {
		t.Errorf("nothing to look up: %v", err)
	}
}

func TestBatches(t *testing.T) {
	fd := start(t)
	fs := make([]model.Finding, 250)
	for i := range fs {
		fs[i].RuleID = fmt.Sprintf("CVE-2020-%07d", 1000000+i)
	}
	if err := Enrich(context.Background(), fs); err != nil {
		t.Fatal(err)
	}
	if n := fd.epssCalls.Load(); n != 3 {
		t.Errorf("%d calls", n)
	}
	for _, f := range fs {
		if f.EPSS != 0.25 {
			t.Fatalf("%s has no score", f.RuleID)
		}
	}
}

func TestResponseLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"a":%q}`, strings.Repeat("x", 100))
	}))
	defer srv.Close()
	var v any
	if err := getJSON(context.Background(), srv.URL, 50, &v); err == nil {
		t.Error("oversized response accepted")
	}
}

// Run with WARDORI_LIVE=1 to check the real feeds.
func TestLive(t *testing.T) {
	if os.Getenv("WARDORI_LIVE") == "" {
		t.Skip("needs the network")
	}
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	fs := []model.Finding{{RuleID: "CVE-2021-44228"}, {RuleID: "GHSA-p6mc-m468-83gw", Aliases: []string{"CVE-2020-8203"}}}
	if err := Enrich(context.Background(), fs); err != nil {
		t.Fatal(err)
	}
	if fs[0].EPSS < 0.5 || !fs[0].KEV || fs[1].EPSS == 0 || fs[1].KEV {
		t.Errorf("unexpected data %+v", fs)
	}
}

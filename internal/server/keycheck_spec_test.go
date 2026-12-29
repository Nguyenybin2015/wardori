package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const keyCheckFlag = "checkKeys"

// checkedKey is a secret with the result of a key check, or without one.
func checkedKey(fp, status string) model.Finding {
	f := secretFinding(fp, "github-pat", "Hard-coded secret: github pat")
	if status != "" {
		f.KeyCheck = &model.KeyCheck{Status: status, Host: "api.github.com", At: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	}
	return f
}

func fingerprintsOf(p page[issue]) []string {
	out := []string{}
	for _, i := range p.Items {
		out = append(out, i.Fingerprint)
	}
	slices.Sort(out)
	return out
}

func TestK12FlagIsOffByDefault(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	check := func(when string, on bool) {
		t.Helper()
		var all map[string]any
		c.do("GET", "/api/features", nil, 200, &all)
		var me struct{ Features map[string]any }
		c.do("GET", "/api/me", nil, 200, &me)
		if all[keyCheckFlag] != on || me.Features[keyCheckFlag] != on {
			t.Errorf("%s: %s is %v in /api/features and %v in /api/me, want %t", when, keyCheckFlag, all[keyCheckFlag], me.Features[keyCheckFlag], on)
		}
	}
	check("at first", false)
	c.turn(true, keyCheckFlag)
	check("turned on", true)
	c.turn(false, keyCheckFlag)
	check("turned off", false)
}

func TestK12ScansNeedBothFlags(t *testing.T) {
	repo := gitServer(t)
	var asked atomic.Bool
	e := newEnv(t, func(c *Config) {
		c.Scan = func(_ context.Context, _ string, p ScanRequest) (*model.Report, error) {
			asked.Store(p.CheckKeys)
			return testReport(), nil
		}
	})
	c := e.login("acme", "a@example.com", "admin")
	p := c.newProject("app", repo)
	e.work()
	check := func(when string, want bool) {
		t.Helper()
		asked.Store(!want)
		var q struct{ ScanID int64 }
		c.do("POST", fmt.Sprintf("/api/projects/%d/scan", p), nil, 202, &q)
		if s := c.waitScan(p, q.ScanID); s.Status != "done" {
			t.Fatalf("%s: scan is %s (%s), want done", when, s.Status, s.Error)
		}
		if asked.Load() != want {
			t.Errorf("%s: ScanRequest.CheckKeys = %t, want %t", when, !want, want)
		}
	}
	check("at first", false)
	c.turn(true, keyCheckFlag)
	check("both on", true)
	c.turn(false, "scanSecrets")
	check("scanSecrets off", false)
	c.turn(false, keyCheckFlag)
	c.turn(true, "scanSecrets")
	check(keyCheckFlag+" off", false)
}

func TestK13PushedKeyChecks(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	tok := c.newToken()
	label := func(n int) string { return strings.Repeat("a", n) }
	host := func(n int) string { return label(49) + "." + label(n-50) }

	for _, status := range []string{"active", "refused"} {
		want := checkedKey(status, status)
		want.KeyCheck.Host = host(100)
		p := tok.push(testReport(want)).ProjectID
		got := c.issues(p)[status].KeyCheck
		if got == nil || got.Status != status || got.Host != host(100) || !got.At.Equal(want.KeyCheck.At) {
			t.Errorf("stored %+v, want %+v", got, want.KeyCheck)
		}
	}

	bad := map[string]model.Finding{}
	for _, status := range []string{"", "unknown", "ACTIVE", "active "} {
		f := checkedKey("bad", "active")
		f.KeyCheck.Status = status
		bad[fmt.Sprintf("status %q", status)] = f
	}
	for _, h := range []string{"", host(101), "api github.com", "https://api.github.com", "api.github.com/user", "<b>x</b>", "a.example\nb"} {
		f := checkedKey("bad", "active")
		f.KeyCheck.Host = h
		bad[fmt.Sprintf("host %q", h)] = f
	}
	for _, k := range []model.Kind{model.KindSCA, model.KindCode, model.KindContainer, model.KindIaC, model.KindLicense} {
		f := ofKind("bad", k, "fake")
		f.KeyCheck = checkedKey("x", "active").KeyCheck
		bad["kind "+string(k)] = f
	}
	for name, f := range bad {
		b, err := json.Marshal(testReport(f))
		if err != nil {
			t.Fatal(err)
		}
		if got := tok.status("POST", "/api/ingest", string(b)); got != 400 {
			t.Errorf("%s: status %d, want 400", name, got)
		}
	}
}

func TestK14Filter(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	active, refused, plain := checkedKey("active", "active"), checkedKey("refused", "refused"), checkedKey("plain", "")
	active.Location.File, refused.Location.File, plain.Location.File = "active.py", "refused.py", "plain.py"
	c.newToken().push(testReport(active, refused, plain, finding("1")))
	for _, tc := range []struct{ query, want string }{
		{"", "1 active plain refused"},
		{"key=active", "active"},
		{"key=refused", "refused"},
		{"key=active&kind=secret", "active"},
		{"key=active&kind=sca", ""},
	} {
		var p page[issue]
		c.do("GET", "/api/findings?"+tc.query, nil, 200, &p)
		if got := strings.Join(fingerprintsOf(p), " "); got != tc.want || p.Total != len(p.Items) {
			t.Errorf("findings?%s: %q, total %d, want %q", tc.query, got, p.Total, tc.want)
		}
	}
	for _, v := range []string{"active", "refused"} {
		if got := column(c.table("key="+v), "File"); !slices.Equal(got, []string{v + ".py"}) {
			t.Errorf("export with key=%s: files %q, want only %s.py", v, got, v)
		}
		_, text := c.file("/api/findings/ai-markdown?key=" + v)
		if n := strings.Count(text, "- Location: "); n != 1 || !strings.Contains(text, "- Location: "+v+".py") {
			t.Errorf("ai-markdown with key=%s: %d issues, want only the one in %s.py", v, n, v)
		}
	}
	for _, v := range []string{"yes", "1", "ACTIVE", "active,refused", "unknown"} {
		for _, path := range []string{"/api/findings?key=", exportCSV + "&key=", "/api/findings/ai-markdown?key="} {
			c.noFile(path+url.QueryEscape(v), 400)
		}
	}
}

func TestK14LocalDashboard(t *testing.T) {
	h := newLocalHandler(testReport(checkedKey("active", "active"), checkedKey("refused", "refused"), checkedKey("plain", ""), finding("1")), nil)
	for query, want := range map[string]string{"": "1 active plain refused", "?key=active": "active", "?key=refused": "refused"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/findings"+query, nil))
		var p page[issue]
		if err := json.Unmarshal(rec.Body.Bytes(), &p); rec.Code != 200 || err != nil {
			t.Fatalf("findings%s: status %d, %v", query, rec.Code, err)
		}
		if got := strings.Join(fingerprintsOf(p), " "); got != want || p.Total != len(p.Items) {
			t.Errorf("findings%s: %q, total %d, want %q", query, got, p.Total, want)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/findings?key=yes", nil))
	if rec.Code != 400 {
		t.Errorf("key=yes: status %d, want 400", rec.Code)
	}
}

func TestK14CopyForAI(t *testing.T) {
	line := func(status string) string {
		text := formatAIMarkdown([]issue{{Finding: checkedKey("1", status)}}, 1)
		for l := range strings.Lines(text) {
			if rest, ok := strings.CutPrefix(l, "- Key check: "); ok {
				return strings.TrimSpace(rest)
			}
		}
		return ""
	}
	active, refused := line("active"), line("refused")
	if active == "" || refused == "" || active == refused {
		t.Errorf("key check %q when active and %q when refused, want two different texts", active, refused)
	}
	if got := line(""); got != "" {
		t.Errorf("key check %q for a key that was not checked", got)
	}
}

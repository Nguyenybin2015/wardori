package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A project with many issues gets the most urgent ones, not an error.
func TestAIMarkdownOfManyIssues(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "export@example.com", "admin")
	e.sql(fixture)
	e.sql(`INSERT INTO findings (project_id, org_id, fingerprint, data, status, severity, severity_rank, kind, score, search, reachability, kev, fixable)
		SELECT 101, org_id, 'many-' || n, jsonb_build_object('ruleId', 'CVE-MANY-' || n, 'title', 'Many', 'severity', 'high', 'kind', 'sca',
			'description', repeat('d', 900), 'references', (SELECT jsonb_agg('https://example.com/' || r) FROM generate_series(1, 100) r)),
			'open', 'high', 3, 'sca', 100000 - n, '', 'unknown', false, false
		FROM projects, generate_series(1, 1200) n WHERE id = 101`)

	req, _ := http.NewRequest("GET", e.ts.URL+"/api/findings/ai-markdown?project=101", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.cookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	out := string(body)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %.200s", resp.StatusCode, out)
	}
	checkManyIssues(t, out)
	if !strings.Contains(out, " most urgent of 12") { // 1200 and those of the fixture
		t.Errorf("the export does not say how many issues there are: %.900s", out)
	}
}

func TestLocalAIMarkdownOfManyIssues(t *testing.T) {
	t.Parallel()
	ls := &localState{}
	for n := range 1200 {
		i := issue{ID: int64(n + 1), Status: statusOpen, Score: 100000 - n}
		i.RuleID, i.Description = "CVE-MANY-1", strings.Repeat("d", 900)
		for range 100 {
			i.References = append(i.References, "https://example.com/1")
		}
		ls.issues = append(ls.issues, i)
	}
	rec := httptest.NewRecorder()
	ls.handleAIMarkdown(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	checkManyIssues(t, rec.Body.String())
	if !strings.Contains(rec.Body.String(), " most urgent of 1200 open issues") {
		t.Errorf("the export does not say how many issues there are: %.900s", rec.Body)
	}
}

func TestAIMarkdownOfManyShortIssues(t *testing.T) {
	t.Parallel()
	out := formatAIMarkdown(make([]issue, 1001), 1001)
	if n := strings.Count(out, "\n### "); n != 1000 || !strings.Contains(out, "These are the 1000 most urgent of 1001 open issues.") {
		t.Errorf("%d issues, want 1000 and a sentence that says so", n)
	}
	if out := formatAIMarkdown(make([]issue, 1000), 1000); strings.Contains(out, "most urgent") {
		t.Error("a complete export says that issues are missing")
	}
}

func checkManyIssues(t *testing.T, out string) {
	t.Helper()
	if len(out) > 256<<10 || len(out) < 200<<10 {
		t.Errorf("%d bytes, want nearly 256 KB", len(out))
	}
	if !strings.Contains(out, "### 1. CVE-MANY-1\n") || !strings.HasSuffix(out, "\n\n") {
		t.Errorf("the most urgent issue is not the first, or the last one is cut")
	}
	first, _, _ := strings.Cut(out[strings.Index(out, "### 1."):], "### 2.")
	if n := strings.Count(first, "- Reference: "); n != 3 {
		t.Errorf("%d references, want 3", n)
	}
}

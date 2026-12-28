package server

// Tests of docs/specs/export-findings.md, and of part C of
// docs/specs/triage-sla-export-tickets.md. The code at the start of every name
// is that of the example in the specification.

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	exportCSV    = "/api/findings/export?format=csv"
	exportHTML   = "/api/findings/export?format=html"
	exportHeader = "ID,Project,Environment,Severity,Score,Type,Rule,Title,Package,Version,Fixed version,File,Line,Status,First seen,Fix by,Ignore reason,Owner"
	bom          = "\uFEFF"
)

var exportFormats = map[string]string{"csv": exportCSV, "html": exportHTML}

// ---- helpers

// get reads an answer as it is and does not judge the status.
func (c *client) get(path string) (int, http.Header, string) {
	c.Helper()
	req, _ := http.NewRequest("GET", c.ts.URL+path, nil)
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.cookie})
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		c.Fatalf("GET %s: %v", path, err)
	}
	return resp.StatusCode, resp.Header, string(b)
}

func (c *client) file(path string) (http.Header, string) {
	c.Helper()
	code, h, body := c.get(path)
	if code != 200 {
		c.Fatalf("GET %s: status %d, want 200: %.300s", path, code, body)
	}
	return h, body
}

// noFile checks a refusal: the status, an error in JSON and nothing of a file.
func (c *client) noFile(path string, want int) (http.Header, string) {
	c.Helper()
	code, h, body := c.get(path)
	if code != want {
		c.Fatalf("GET %s: status %d, want %d: %.300s", path, code, want, body)
	}
	var out struct{ Error string }
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Error == "" {
		c.Errorf("GET %s: body %.300q, want only an error in JSON", path, body)
	}
	if got := h.Get("Content-Disposition"); got != "" {
		c.Errorf("GET %s: status %d with Content-Disposition %q", path, code, got)
	}
	return h, out.Error
}

// parseCSV reads RFC 4180 strictly. Unlike encoding/csv it keeps line breaks in
// a cell as they are, and it wants CRLF after every row.
func parseCSV(t *testing.T, s string) (rows [][]string) {
	t.Helper()
	s, ok := strings.CutPrefix(s, bom)
	if !ok {
		t.Fatalf("the CSV file does not start with a BOM: %.40q", s)
	}
	if strings.HasPrefix(s, bom) {
		t.Fatal("the CSV file has two BOMs")
	}
	var row []string
	for s != "" {
		var cell string
		if quoted, ok := strings.CutPrefix(s, `"`); ok {
			var b strings.Builder
			for s = quoted; ; {
				part, rest, ok := strings.Cut(s, `"`)
				if !ok {
					t.Fatalf("row %d: a quoted cell does not end", len(rows)+1)
				}
				b.WriteString(part)
				if s, ok = strings.CutPrefix(rest, `"`); !ok {
					break
				}
				b.WriteByte('"')
			}
			cell = b.String()
		} else {
			n := strings.IndexAny(s, ",\r\n\"")
			if n < 0 {
				n = len(s)
			}
			cell, s = s[:n], s[n:]
		}
		row = append(row, cell)
		if rest, ok := strings.CutPrefix(s, ","); ok {
			s = rest
			if s == "" {
				t.Fatal("the last row does not end with CRLF")
			}
			continue
		}
		rest, ok := strings.CutPrefix(s, "\r\n")
		if !ok {
			t.Fatalf("row %d: %.20q after a cell, want a comma or CRLF", len(rows)+1, s)
		}
		s, rows, row = rest, append(rows, row), nil
	}
	return rows
}

// table exports CSV, checks the header and returns the other rows by column.
func (c *client) table(filters string) (out []map[string]string) {
	c.Helper()
	path := exportCSV
	if filters != "" {
		path += "&" + filters
	}
	_, body := c.file(path)
	names := strings.Split(exportHeader, ",")
	rows := parseCSV(c.T, body)
	if len(rows) == 0 || !slices.Equal(rows[0], names) {
		c.Fatalf("GET %s: header %q, want %q", path, rows[:min(1, len(rows))], names)
	}
	for n, row := range rows[1:] {
		if len(row) != len(names) {
			c.Fatalf("GET %s: row %d has %d cells, want %d: %q", path, n+1, len(row), len(names), row)
		}
		m := map[string]string{}
		for i, name := range names {
			m[name] = row[i]
		}
		out = append(out, m)
	}
	return out
}

func column(rows []map[string]string, name string) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r[name])
	}
	return out
}

// listIDs returns the ids of GET /api/findings in its order.
func (c *client) listIDs(filters string) []string {
	c.Helper()
	var p page[struct{ ID int64 }]
	c.do("GET", "/api/findings?limit=200&"+filters, nil, 200, &p)
	out := []string{}
	for _, i := range p.Items {
		out = append(out, strconv.FormatInt(i.ID, 10))
	}
	if p.Total != len(out) {
		c.Fatalf("findings %s: %d of %d", filters, len(out), p.Total)
	}
	return out
}

// rowOf finds the row of a finding by its rule.
func rowOf(t *testing.T, rows []map[string]string, rule string) map[string]string {
	t.Helper()
	i := slices.IndexFunc(rows, func(r map[string]string) bool { return r["Rule"] == rule })
	if i < 0 {
		t.Fatalf("no row with rule %q in %q", rule, column(rows, "Rule"))
	}
	return rows[i]
}

var (
	styleBlock = regexp.MustCompile(`(?is)<style.*?</style>`)
	anyTag     = regexp.MustCompile(`(?s)<[^>]*>`)
	activeTag  = regexp.MustCompile(`(?i)<\s*(script|link|iframe|object|embed|base|form)\b`)
	external   = regexp.MustCompile(`(?i)\b(src|srcset|href|action|data|poster)\s*=\s*["']?\s*(https?:)?//|url\(\s*["']?\s*(https?:)?//|@import`)
)

// htmlText is what a reader sees, with spaces instead of tags.
func htmlText(s string) string {
	return html.UnescapeString(anyTag.ReplaceAllString(styleBlock.ReplaceAllString(s, " "), " "))
}

// bulk stores n open high findings with ids from first on, without the API.
func (e *env) bulk(project, first int64, n, titleSize int) {
	e.Helper()
	e.sql(`INSERT INTO findings (id, org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status, first_seen) OVERRIDING SYSTEM VALUE
		SELECT $2 + i, p.org_id, p.id, 'bulk' || $2 + i, 'code', 'high', 3, 500, 'unknown', false, false, '',
			jsonb_build_object('fingerprint', 'bulk' || $2 + i, 'kind', 'code', 'ruleId', 'bulk-rule', 'title', repeat('x', $4), 'severity', 'high', 'score', 500,
				'location', jsonb_build_object('file', 'main.go', 'startLine', 7), 'sources', jsonb_build_array('fake')),
			'open', '2026-01-02T03:04:05Z'
		FROM projects p, generate_series(0, $3::int - 1) i WHERE p.id = $1`, project, first, n, titleSize)
}

func (c *client) emptyProject() int64 {
	c.Helper()
	return c.newProject("app", "https://github.com/a/b")
}

// ---- C: contents

func TestC1CSVHasTheRowsOfTheList(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	c.setFeatures(`{"sla":true}`)

	dep := finding("dep")
	dep.Severity, dep.Score = model.Critical, 300
	dep.Description, dep.Remediation, dep.Location.Snippet = "DESCRIPTION-TEXT", "REMEDIATION-TEXT", "SNIPPET-TEXT"
	code := ofKind("code", model.KindCode, "fake")
	code.RuleID, code.Severity, code.Score = "go-sql", model.Medium, 900
	code.Location = model.Location{File: "db/main.go", StartLine: 12}
	ignored, fixed := finding("ign"), finding("fix")
	ignored.Score, fixed.Score = 800, 700
	r := testReport(dep, code, ignored, fixed)
	r.Environment = "production"
	c.newToken().push(r)
	for _, fp := range []string{"dep", "code", "ign", "fix"} {
		e.since(fp, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	}
	c.do("PATCH", c.findingPath("ign"), ignoreBlank, 200, nil)
	e.sql("UPDATE findings SET status = 'fixed', fixed_at = now(), closed_at = now() WHERE fingerprint = 'fix'")

	id := func(fp string) string { return strconv.FormatInt(c.findingID(fp), 10) }
	line := func(cells ...string) string { return strings.Join(cells, ",") + "\r\n" }
	const seen = "2026-01-02T03:04:05Z"
	depLine := line(id("dep"), "app", "production", "critical", "300", "sca", "CVE-2026-dep", "Bug dep", "lodash", "1.0.0", "1.0.1", "package.json", "", "open", seen, "2026-01-09T03:04:05Z", "", "")
	codeLine := line(id("code"), "app", "production", "medium", "900", "code", "go-sql", "Bug code", "", "", "", "db/main.go", "12", "open", seen, "2026-04-02T03:04:05Z", "", "")
	ignLine := line(id("ign"), "app", "production", "high", "800", "sca", "CVE-2026-ign", "Bug ign", "lodash", "1.0.0", "1.0.1", "package.json", "", "ignored", seen, "", "test code", "a@example.com")
	fixLine := line(id("fix"), "app", "production", "high", "700", "sca", "CVE-2026-fix", "Bug fix", "lodash", "1.0.0", "1.0.1", "package.json", "", "fixed", seen, "", "", "")

	for filters, rows := range map[string]string{
		"":                                 codeLine + depLine, // without a status: open
		"&status=":                         codeLine + depLine,
		"&status=open":                     codeLine + depLine,
		"&status=open&sort=severity":       depLine + codeLine,
		"&status=ignored":                  ignLine,
		"&status=fixed":                    fixLine,
		"&status=open&kind=code&q=bug+cod": codeLine,
	} {
		_, body := v.file(exportCSV + filters)
		if want := bom + exportHeader + "\r\n" + rows; body != want {
			t.Errorf("export %q:\n%q\nwant\n%q", filters, body, want)
		}
	}

	_, page := v.file(exportHTML)
	for _, hidden := range []string{"DESCRIPTION-TEXT", "REMEDIATION-TEXT", "SNIPPET-TEXT"} {
		if strings.Contains(page, hidden) {
			t.Errorf("the HTML file contains %s", hidden)
		}
	}
}

func TestC1FileHeaders(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	for format, path := range exportFormats {
		before := time.Now().UTC()
		h, _ := c.file(path)
		names := []string{}
		for _, at := range []time.Time{before, time.Now().UTC()} { // midnight may pass in between
			names = append(names, fmt.Sprintf(`attachment; filename="wardori-issues-%s.%s"`, at.Format(time.DateOnly), format))
		}
		if got := h.Get("Content-Disposition"); !slices.Contains(names, got) {
			t.Errorf("%s: Content-Disposition %q, want %q", format, got, names[0])
		}
		if got, want := h.Get("Content-Type"), "text/"+format+"; charset=utf-8"; got != want {
			t.Errorf("%s: Content-Type %q, want %q", format, got, want)
		}
		if got := h.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control %q, want no-store", format, got)
		}
	}
}

func TestC1ExpiredIgnoreIsOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.newToken().push(testReport(finding("1")))
	c.ignoreFor("1", time.Hour)
	if got := column(c.table(""), "ID"); len(got) != 0 {
		t.Errorf("open findings %q, want none", got)
	}
	e.expire("1")
	rows := c.table("")
	if len(rows) != 1 {
		t.Fatalf("%d rows, want 1", len(rows))
	}
	if r := rows[0]; r["Status"] != "open" || r["Ignore reason"] != "" || r["Owner"] != "" {
		t.Errorf("%q, want an open finding without reason and owner", r)
	}
}

func TestC2HTMLIsSelfContained(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	c.setFeatures(`{"sla":true}`)
	dep := finding("dep")
	dep.Score, dep.References = 300, []string{"https://example.com/advisory"}
	code := ofKind("code", model.KindCode, "fake")
	code.RuleID, code.Severity, code.Score, code.Location = "go-sql", model.Medium, 900, model.Location{File: "db/main.go", StartLine: 1234}
	r := testReport(dep, code)
	r.Environment = "production"
	c.newToken().push(r)

	_, body := v.file(exportHTML)
	if m := activeTag.FindString(body); m != "" {
		t.Errorf("the file has the tag %q", m)
	}
	if m := external.FindString(body); m != "" {
		t.Errorf("the file refers to something outside: %q", m)
	}
	low := strings.ToLower(body)
	for _, tag := range []string{"<style", "<table"} {
		if !strings.Contains(low, tag) {
			t.Errorf("the file has no %s>", tag)
		}
	}
	text := strings.ToLower(htmlText(body))
	for _, want := range []string{
		strconv.FormatInt(c.findingID("dep"), 10), "app", "production", "high", "medium", "300", "900", "sca", "code", "cve-2026-dep", "go-sql",
		"bug dep", "bug code", "lodash", "1.0.0", "1.0.1", "package.json", "db/main.go", "1234", "open",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the file does not show %q", want)
		}
	}
	if a, b := strings.Index(text, "bug code"), strings.Index(text, "bug dep"); a > b {
		t.Error("the findings are not in the order of the list")
	}

	c.do("PATCH", c.findingPath("dep"), ignoreBlank, 200, nil)
	_, body = v.file(exportHTML + "&status=ignored")
	text = htmlText(body)
	for _, want := range []string{"Bug dep", "test code", "a@example.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("the file with ignored findings does not show %q", want)
		}
	}
	if strings.Contains(text, "Bug code") {
		t.Error("the file with ignored findings has an open one")
	}
}

func TestC2HTMLShowsNumberAndTime(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	e.bulk(c.emptyProject(), 1_000_000, 137, 5)
	before := time.Now().UTC()
	_, body := c.file(exportHTML)
	text := htmlText(body)
	if !regexp.MustCompile(`\b137\b`).MatchString(strings.ReplaceAll(text, "1000137", "")) {
		t.Error("the file does not show the number of findings, 137")
	}
	found := false
	for _, at := range []time.Time{before, time.Now().UTC()} {
		// The specification leaves the form open. The findings themselves are of another day.
		for _, layout := range []string{time.DateOnly, "2 Jan 2006", "02 Jan 2006", "2 January 2006", "02 January 2006", "Jan 2, 2006", "January 2, 2006", "Jan 02, 2006"} {
			found = found || strings.Contains(text, at.Format(layout))
		}
	}
	if !found {
		t.Errorf("the file does not show when it was made, %s", before.Format(time.DateOnly))
	}
}

func TestC3NoFormulasInCSV(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	starts := []string{"=", "+", "-", "@", "\t", "\r", "\n"}
	for n, start := range starts {
		fp := fmt.Sprint("f", n)
		f := finding(fp)
		f.Title = start + "title"
		f.RuleID = start + "rule"
		f.Package = &model.Package{Name: start + "package", Version: start + "version", FixedVersion: start + "fixed", Ecosystem: "npm"}
		f.Location = model.Location{File: start + "file", StartLine: 5}
		c.newToken().push(reportOf(fp, f))
		c.do("PATCH", c.findingPath(fp), ignoreBlank, 200, nil)
		var u user
		c.do("POST", "/api/users", map[string]string{"email": fp + "@example.com", "password": password, "role": "member"}, 201, &u)
		// The API does not accept all of these, older data may have them.
		e.sql("UPDATE users SET email = $2 WHERE id = $1", u.ID, start+"owner")
		e.sql("UPDATE projects SET name = $2 WHERE name = $1", fp, start+"project")
		e.sql("UPDATE findings SET ignore_owner = $2, ignore_reason = $3 WHERE fingerprint = $1", fp, u.ID, start+"reason")
	}
	rows := c.table("status=ignored")
	if len(rows) != len(starts) {
		t.Fatalf("%d rows, want %d", len(rows), len(starts))
	}
	for _, start := range starts {
		row := rowOf(t, rows, "'"+start+"rule")
		for name, word := range map[string]string{"Project": "project", "Title": "title", "Package": "package",
			"Version": "version", "Fixed version": "fixed", "File": "file", "Ignore reason": "reason", "Owner": "owner"} {
			if want := "'" + start + word; row[name] != want {
				t.Errorf("%s: %q, want %q", name, row[name], want)
			}
		}
		if _, err := strconv.ParseInt(row["ID"], 10, 64); err != nil || row["Score"] != "500" || row["Line"] != "5" {
			t.Errorf("ID %q, score %q, line %q, want plain numbers", row["ID"], row["Score"], row["Line"])
		}
		if _, err := time.Parse(time.RFC3339, row["First seen"]); err != nil {
			t.Errorf("First seen: %v", err)
		}
	}
}

func TestC3OtherCellsStayTheSame(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	f := finding("1")
	f.Title, f.RuleID, f.Location.File = "a = b + c - d @ e", "'quoted'", "src/-x/@y.go"
	c.newToken().push(testReport(f))
	row := rowOf(t, c.table(""), f.RuleID)
	if row["Title"] != f.Title || row["File"] != f.Location.File {
		t.Errorf("title %q, file %q, want %q, %q", row["Title"], row["File"], f.Title, f.Location.File)
	}
}

func TestC4HTMLIsEscaped(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	evil := func(where string) string {
		return `"'><script>alert("` + where + `")</script><img src=x onerror=alert(1)>&amp;`
	}
	f := finding("1")
	f.Title, f.RuleID, f.Description = evil("title"), evil("rule"), evil("description")
	f.Package = &model.Package{Name: evil("package"), Version: evil("version"), FixedVersion: evil("fixed"), Ecosystem: "npm"}
	f.Location = model.Location{File: evil("file"), StartLine: 5}
	c.newToken().push(testReport(f))
	c.do("PATCH", c.findingPath("1"), map[string]string{"status": "ignored", "reason": evil("reason")}, 200, nil)
	e.sql("UPDATE projects SET name = $1", evil("project"))

	_, body := c.file(exportHTML + "&status=ignored")
	low := strings.ToLower(body)
	for _, tag := range []string{"<script", "<img"} {
		if strings.Contains(low, tag) {
			t.Errorf("the file has a tag %s>", tag)
		}
	}
	text := htmlText(body)
	for _, where := range []string{"title", "rule", "package", "version", "fixed", "file", "reason", "project"} {
		if !strings.Contains(text, evil(where)) {
			t.Errorf("the %s is not shown as text", where)
		}
	}
	if strings.Contains(text, `alert("description")`) {
		t.Error("the file has the description")
	}
}

// tooLarge checks that a refusal of a too large export tells what to do.
func (c *client) tooLarge(path string) {
	c.Helper()
	_, msg := c.noFile(path, 413)
	if low := strings.ToLower(msg); !strings.Contains(low, "filter") && !strings.Contains(low, "narrow") {
		c.Errorf("GET %s: error %q does not say to narrow the filters", path, msg)
	}
}

func TestC5TooManyFindings(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	e.bulk(c.emptyProject(), 1_000_000, 10_200, 10)
	e.sql("UPDATE findings SET severity = 'low' WHERE id >= 1000000 + 10195")
	for _, path := range exportFormats {
		v.tooLarge(path)
		v.tooLarge(path + "&severity=high")
	}
	if got := len(v.table("severity=low")); got != 5 {
		t.Errorf("%d rows after narrowing, want 5", got)
	}
	// Refusals must give their place back.
	for range 3 {
		v.tooLarge(exportCSV)
	}
}

func TestC6ProjectOutOfScope(t *testing.T) {
	t.Parallel()
	e, actors := setupActors(t)
	for _, a := range actors {
		if !a.person {
			continue
		}
		for i, id := range append(slices.Clone(projectIDs), 999999) {
			if i < len(a.roles) && a.roles[i] != '-' {
				continue
			}
			q := fmt.Sprintf("&project=%d", id)
			if _, body := a.c.file(exportCSV + q); body != bom+exportHeader+"\r\n" {
				t.Errorf("%s: project %d: %q, want only the header", a.name, id, body)
			}
		}
	}
	e.sql("UPDATE findings SET data = jsonb_build_object('title', 'Needle ' || id)")
	nobody := actors[slices.IndexFunc(actors, func(a actor) bool { return a.name == "nobody" })]
	if _, body := nobody.c.file(exportHTML + "&project=101"); strings.Contains(body, "Needle") {
		t.Error("the HTML file has findings of a project that the user must not see")
	}
}

func TestC7WhoMayExport(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	for format, path := range exportFormats {
		(&client{env: e}).noFile(path, 401)
		tok.noFile(path, 403)
		for _, role := range []string{"viewer", "developer", "member"} {
			u, _ := c.addUser(role+"."+format+"@example.com", role)
			u.file(path)
		}
	}
}

func secretFinding(fp, rule, title string) model.Finding {
	f := ofKind(fp, model.KindSecret, "gitleaks")
	f.RuleID, f.Title, f.Location = rule, title, model.Location{File: "config.py", StartLine: 3}
	return f
}

func TestC8NoSecretsInFiles(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	const value, title = "wdr-example-value-1", "Hard-coded secret: generic api key"
	f := secretFinding("1", "generic-api-key", title)
	f.Location.Snippet, f.Description = "key = "+value, "found "+value
	c.newToken().push(testReport(f))
	if got := rowOf(t, c.table(""), "generic-api-key")["Title"]; got != title {
		t.Errorf("title %q, want %q", got, title)
	}
	_, page := c.file(exportHTML)
	if !strings.Contains(htmlText(page), title) {
		t.Errorf("the HTML file does not show %q", title)
	}
	_, csv := c.file(exportCSV)
	if strings.Contains(csv, value) || strings.Contains(page, value) {
		t.Error("a file has the value of the secret")
	}
}

// ---- X: additions

func TestX1FlagIsOnAfterInstallAndUpgrade(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	c.wantFlags()
	v.wantFlags()
	e.sql(`INSERT INTO org_settings (org_id, sla, flags) VALUES ($1, true, '{"trends":false}')`, orgID(e, "acme")) // of an older version
	c.wantFlags("trends")
	v.wantFlags("trends")
	c.file(exportCSV)
}

func TestX1TurnOffAndOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	c.turn(false, "export")
	c.wantFlags("export")
	v.wantFlags("export")
	c.turn(true, "export")
	c.wantFlags()
	if got, want := c.audits("features.update"), []string{"export: false -> true", "export: true -> false"}; !slices.Equal(got, want) {
		t.Errorf("audit %q, want %q", got, want)
	}
	v.file(exportCSV)
	if got := v.status("PATCH", "/api/features", `{"export":false}`); got != 403 {
		t.Errorf("PATCH by a viewer: status %d, want 403", got)
	}
}

func TestX1LocalDashboardHasNoExport(t *testing.T) {
	h := newLocalHandler(testReport(finding("1")), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/me", nil))
	var me struct{ Features map[string]any }
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || rec.Code != 200 {
		t.Fatal(rec.Code, err)
	}
	if v, ok := me.Features["export"]; !ok || v != false {
		t.Errorf("export = %v (present: %t), want false", v, ok)
	}
	for _, path := range exportFormats {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code < 400 || rec.Header().Get("Content-Disposition") != "" || strings.Contains(rec.Body.String(), "CVE-2026-1") {
			t.Errorf("GET %s: status %d, headers %v, want no file", path, rec.Code, rec.Header())
		}
	}
}

func TestX2ExportTurnedOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c, other := e.login("acme", "a@example.com", "admin"), e.login("evil", "e@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	tok := c.newToken()
	c.turn(false, "export")
	for _, path := range exportFormats {
		c.refused("GET", path, nil)
		v.refused("GET", path, nil)
		(&client{env: e}).noFile(path, 401)
		tok.noFile(path, 403)
		other.file(path)
	}
	v.do("GET", "/api/findings", nil, 200, nil)
	c.turn(true, "export")
	v.file(exportCSV)
}

func TestX3FiltersOfFeaturesThatAreOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.newToken().push(testReport(finding("open"), finding("ign")))
	e.since("open", ago(100*day))
	c.do("PATCH", c.findingPath("ign"), ignoreBlank, 200, nil)
	const expiring, byExpiry = "&status=ignored&expiring=30", "&status=ignored&sort=expiry"

	c.setFeatures(`{"sla":true}`)
	if got := rowOf(t, c.table("overdue=1"), "CVE-2026-open")["Fix by"]; got == "" {
		t.Error("Fix by is empty while sla is on")
	}
	if got := rowOf(t, c.table("status=ignored"), "CVE-2026-ign")["Owner"]; got != "a@example.com" {
		t.Errorf("Owner %q while riskOwner is on", got)
	}
	c.file(exportCSV + expiring)

	c.setFeatures(`{"sla":false,"riskOwner":false}`)
	for _, path := range exportFormats {
		c.refused("GET", path+"&overdue=1", nil)
		c.refused("GET", path+expiring, nil)
		c.refused("GET", path+byExpiry, nil) // as in the list
		c.file(path)
	}
	if got := rowOf(t, c.table(""), "CVE-2026-open")["Fix by"]; got != "" {
		t.Errorf("Fix by %q while sla is off", got)
	}
	row := rowOf(t, c.table("status=ignored"), "CVE-2026-ign")
	if row["Owner"] != "" || row["Ignore reason"] != "test code" {
		t.Errorf("owner %q, reason %q, want only the reason while riskOwner is off", row["Owner"], row["Ignore reason"])
	}
}

func TestX4BadParameters(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	queries := []string{"", "?format=", "?format=pdf", "?status=open"}
	for _, format := range []string{"csv", "html"} {
		for _, q := range []string{"severity=x", "sort=x", "kind=x", "reach=x", "status=x", "project=x", "kev=x", "fixable=x", "overdue=x",
			"status=ignored&expiring=x", "status=ignored&expiring=0", "expiring=30", "status=open&expiring=30", "sort=expiry", "q=%00"} {
			queries = append(queries, "?format="+format+"&"+q)
		}
	}
	for _, q := range queries {
		if got := c.status("GET", "/api/findings/export"+q, ""); got != 400 {
			t.Errorf("export%s: status %d, want 400", q, got)
		}
	}
}

func TestX5LimitAndOffsetAreIgnored(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	e.bulk(c.emptyProject(), 1_000_000, 250, 10) // more than a page of the list can have
	want := column(c.table(""), "ID")
	if len(want) != 250 || want[0] != "1000249" || want[249] != "1000000" {
		t.Fatalf("%d rows, want 250 from 1000249 to 1000000", len(want))
	}
	for _, q := range []string{"limit=1", "offset=5", "limit=1&offset=1", "limit=0", "offset=1000"} {
		if got := column(c.table(q), "ID"); !slices.Equal(got, want) {
			t.Errorf("export with %s: %d rows, want the same 250", q, len(got))
		}
	}
	_, body := c.file(exportHTML + "&limit=1&offset=1")
	for _, id := range []string{"1000249", "1000000"} {
		if !strings.Contains(body, id) {
			t.Errorf("the HTML file has no finding %s", id)
		}
	}
}

func TestX6SameFindingsAsTheList(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	mk := func(fp string, k model.Kind, s model.Severity, score int, reach model.Reachability) model.Finding {
		f := ofKind(fp, k, "fake")
		f.Severity, f.Score, f.Reachability = s, score, reach
		return f
	}
	a := mk("a", model.KindSCA, model.Critical, 300, model.ReachCalled)
	a.KEV, a.Title = true, "Needle 100% in lodash"
	in := func(project, env string, fs ...model.Finding) {
		r := reportOf(project, fs...)
		r.Environment = env
		c.newToken().push(r)
	}
	in("one", "production", a,
		mk("b", model.KindCode, model.High, 900, model.ReachUnknown),
		mk("c", model.KindSecret, model.Medium, 500, model.ReachUnknown))
	in("two", "staging", mk("d", model.KindLicense, model.Low, 100, model.ReachImported),
		mk("e", model.KindIaC, model.Unknown, 700, model.ReachUnknown),
		mk("f", model.KindSCA, model.High, 200, model.ReachNotImported),
		mk("g", model.KindSCA, model.High, 600, model.ReachUnknown),
		mk("h", model.KindCode, model.High, 400, model.ReachUnknown),
		mk("i", model.KindSCA, model.Medium, 650, model.ReachUnknown))
	in("three", "", mk("j", model.KindSCA, model.Low, 500, model.ReachNotCalled))
	for n, fp := range []string{"d", "a", "e", "c", "j", "b", "f", "g", "h", "i"} {
		e.since(fp, ago(time.Duration(20-n)*day))
	}
	c.ignoreFor("f", 10*day)
	c.ignoreFor("g", 0)
	c.ignoreFor("i", 5*day)
	e.sql("UPDATE findings SET status = 'fixed', fixed_at = now(), closed_at = now() WHERE fingerprint = 'h'")
	var one int64
	e.value(&one, "SELECT id FROM projects WHERE name = 'one'")

	orders := map[string]string{}
	for _, q := range []string{
		"status=open", "status=ignored", "status=fixed",
		fmt.Sprintf("status=open&project=%d", one),
		"status=open&environment=production", "status=open&environment=staging", "status=open&environment=-",
		"status=open&severity=critical", "status=open&severity=high,low",
		"status=open&kind=sca", "status=open&kind=secret,iac",
		"status=open&reach=called", "status=open&reach=imported,not_called",
		"status=open&kev=1", "status=open&fixable=1", "status=open&overdue=1",
		"status=ignored&expiring=7", "status=ignored&expiring=30", "status=ignored&expiring=never",
		"status=open&q=NEEDLE", "status=open&q=100%25", "status=open&q=bug",
		"status=open&sort=score", "status=open&sort=severity", "status=open&sort=newest", "status=ignored&sort=expiry", "status=ignored&sort=newest",
		fmt.Sprintf("status=open&project=%d&environment=production&severity=critical,high&sort=severity&q=e", one),
	} {
		want := c.listIDs(q)
		if len(want) == 0 || len(want) == 10 {
			t.Fatalf("the list with %s has %d findings, so the filter is not tested", q, len(want))
		}
		orders[q] = strings.Join(want, " ")
		if got := column(c.table(q), "ID"); !slices.Equal(got, want) {
			t.Errorf("export with %s: %q, want %q as in the list", q, got, want)
		}
	}
	for _, sort := range []string{"severity", "newest"} {
		if orders["status=open&sort="+sort] == orders["status=open"] {
			t.Errorf("sort=%s has the default order, so it is not tested", sort)
		}
	}
	if orders["status=ignored&sort=expiry"] == orders["status=ignored"] {
		t.Error("sort=expiry has the default order, so it is not tested")
	}
}

func TestX7TextSurvivesCSV(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	titles := map[string]string{
		"comma": "one, two,, three", "quote": `say "hello", "" and "`, "line": "first\nsecond\n\nlast", "crlf": "first\r\nsecond",
		"viet": "Lỗ hổng nghiêm trọng ở thư viện đăng nhập", "all": "Lỗi \"nặng\", dòng một\ndòng hai", "edge": `"`,
	}
	var fs []model.Finding
	for rule, title := range titles {
		f := finding(rule)
		f.RuleID, f.Title = rule, title
		fs = append(fs, f)
	}
	c.newToken().push(testReport(fs...))
	rows := c.table("")
	if len(rows) != len(titles) {
		t.Errorf("%d rows, want %d", len(rows), len(titles))
	}
	for rule, title := range titles {
		if got := rowOf(t, rows, rule)["Title"]; got != title {
			t.Errorf("%s: title %q, want %q", rule, got, title)
		}
	}
}

func TestX8ThirdExportIsRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c, other := e.login("acme", "a@example.com", "admin"), e.login("evil", "e@example.com", "admin")
	var releases []func()
	for range 2 {
		release, err := e.s.exports.acquire(t.Context(), 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	for _, u := range []*client{c, other} { // all organisations share the places
		for _, path := range exportFormats {
			start := time.Now()
			h, _ := u.noFile(path, 429)
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("the refusal took %s, want no waiting", took)
			}
			if n, err := strconv.Atoi(h.Get("Retry-After")); err != nil || n < 1 {
				t.Errorf("Retry-After %q, want seconds", h.Get("Retry-After"))
			}
		}
	}
	releases[0]()
	for range 3 { // every export gives its place back
		c.file(exportCSV)
		other.file(exportHTML)
	}
	releases[1]()
	c.file(exportCSV)
}

func TestX8RunningExportsTakeThePlaces(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c, other := e.login("acme", "a@example.com", "admin"), e.login("evil", "e@example.com", "admin")
	codes := make(chan int, 2)
	e.hold("LOCK TABLE findings IN ACCESS EXCLUSIVE MODE", func() {
		for range 2 {
			go func() { codes <- c.status("GET", exportCSV, "") }()
		}
		// The server gives up on the lock after 3 seconds.
		for waiting, end := 0, time.Now().Add(2*time.Second); waiting < 2; time.Sleep(10 * time.Millisecond) {
			if len(codes) > 0 || time.Now().After(end) {
				t.Fatalf("%d exports are reading findings and %d have ended, want 2 reading", waiting, len(codes))
			}
			e.value(&waiting, "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")
		}
		other.noFile(exportCSV, 429)
	})
	for range 2 {
		if code := <-codes; code != 200 {
			t.Errorf("a running export ended with status %d, want 200", code)
		}
	}
	other.file(exportCSV)
}

func TestX9TenThousandFindings(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	project := c.emptyProject()
	e.bulk(project, 1_000_000, 10_000, 10)
	ids := column(c.table(""), "ID")
	if len(ids) != 10_000 || ids[0] != "1009999" || ids[9_999] != "1000000" {
		t.Errorf("%d rows, want 10000 from 1009999 to 1000000", len(ids))
	}
	_, page := c.file(exportHTML)
	for _, id := range []string{"1009999", "1005000", "1000000"} {
		if !strings.Contains(page, id) {
			t.Errorf("the HTML file has no finding %s", id)
		}
	}
	e.bulk(project, 2_000_000, 1, 10)
	for _, path := range exportFormats {
		c.tooLarge(path)
	}
}

func TestX10TwentyMegabytes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	const limit = 20 << 20
	e.bulk(c.emptyProject(), 1_000_000, 100, 200_000)
	_, body := c.file(exportCSV)
	rest := limit - len(body)
	if rest <= 0 {
		t.Fatalf("the file already has %d bytes", len(body))
	}
	resize := func(n int) {
		e.sql(`UPDATE findings SET data = jsonb_set(data, '{title}', to_jsonb(repeat('x', $1))) WHERE id = 1000000`, n)
	}
	resize(200_000 + rest)
	if _, body = c.file(exportCSV); len(body) != limit {
		t.Errorf("the file has %d bytes, want exactly %d", len(body), limit)
	}
	resize(200_000 + rest + 1)
	c.tooLarge(exportCSV)
	c.tooLarge(exportHTML) // the titles alone nearly fill it, and the markup does the rest
}

func TestX10ManyLongTitles(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	e.bulk(c.emptyProject(), 1_000_000, 9_000, 2_500)
	for _, path := range exportFormats {
		c.tooLarge(path)
	}
}

func TestX11OnlyVisibleProjects(t *testing.T) {
	t.Parallel()
	_, actors := setupActors(t)
	for _, a := range actors {
		if !a.person {
			continue
		}
		for _, env := range []string{"", "production", "staging", "-"} {
			want := []string{}
			for i, id := range projectIDs {
				if a.roles[i] != '-' && (env == "" || env == envOf[i]) {
					want = append(want, strconv.FormatInt(id+1000000, 10))
				}
			}
			slices.Reverse(want) // the scores are equal, so the newest is first
			if got := column(a.c.table("environment="+env), "ID"); !slices.Equal(got, want) {
				t.Errorf("%s: environment %q: %q, want %q", a.name, env, got, want)
			}
		}
	}
}

func TestX12SecretInTheTitleOfAnOldClient(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	const value = "wdr-example-value-2"
	c.newToken().push(testReport(
		secretFinding("1", "generic-api-key", "Secret "+value+" in config.py"),
		secretFinding("2", "aws-access-token", value)))
	rows := c.table("")
	_, page := c.file(exportHTML)
	for rule, want := range map[string]string{"generic-api-key": "Hard-coded secret: generic api key", "aws-access-token": "Hard-coded secret: aws access token"} {
		if got := rowOf(t, rows, rule)["Title"]; got != want {
			t.Errorf("title %q, want %q", got, want)
		}
		if !strings.Contains(htmlText(page), want) {
			t.Errorf("the HTML file does not show %q", want)
		}
	}
	_, csv := c.file(exportCSV)
	if strings.Contains(csv, value) || strings.Contains(page, value) {
		t.Error("a file has the value of the secret")
	}
}

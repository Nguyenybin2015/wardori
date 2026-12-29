package server

// Tests of docs/specs/package-usage.md.

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

type useJSON = map[string]any

// usesReport is a report, as JSON, with one finding. Its uses are left out when they are nil.
func usesReport(t *testing.T, fp string, uses []useJSON) string {
	t.Helper()
	f := finding(fp)
	f.Reachability = model.ReachImported
	b, err := json.Marshal(testReport(f))
	if err != nil {
		t.Fatal(err)
	}
	var r map[string]any
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if uses != nil {
		r["findings"].([]any)[0].(map[string]any)["uses"] = uses
	}
	if b, err = json.Marshal(r); err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func manyUses(n int) []useJSON {
	out := []useJSON{}
	for i := range n {
		out = append(out, useJSON{"name": fmt.Sprintf("fn%d", i), "file": "src/a.js", "line": i + 1})
	}
	return out
}

// asJSON is v as it looks after a trip over the network.
func asJSON(t *testing.T, v any) (out any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestU9UsesAreStoredAndReturned(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	tok := c.newToken()
	for fp, uses := range map[string][]useJSON{
		"names": {
			{"name": "verify", "file": "src/a.js", "line": 12, "inAdvisory": true},
			{"name": "sign", "file": "src/b.js", "line": 3},
		},
		"import":    {{"file": "src/a.js", "line": 1}},
		"ten":       manyUses(10),
		"long name": {{"name": strings.Repeat("n", 300), "file": "src/a.js", "line": 1}},
		"long file": {{"name": "verify", "file": strings.Repeat("f", 4096), "line": 1}},
		"line 0":    {{"name": "verify", "file": "src/a.js", "line": 0}},
	} {
		tok.do("POST", "/api/ingest", usesReport(t, fp, uses), 200, nil)
		var got map[string]any
		c.do("GET", c.findingPath(fp), nil, 200, &got)
		if want := asJSON(t, uses); !reflect.DeepEqual(got["uses"], want) {
			t.Errorf("%s: uses %.300v, want %.300v", fp, got["uses"], want)
		}
	}
}

func TestU9InvalidUsesAreRejected(t *testing.T) {
	t.Parallel()
	tok := newEnv(t, nil).login("acme", "a@example.com", "admin").newToken()
	for name, uses := range map[string][]useJSON{
		"eleven":                 manyUses(11),
		"name of 301 characters": {{"name": strings.Repeat("n", 301), "file": "src/a.js", "line": 1}},
		"file of 4097 bytes":     {{"name": "verify", "file": strings.Repeat("f", 4097), "line": 1}},
		"line -1":                {{"name": "verify", "file": "src/a.js", "line": -1}},
		"second one is wrong":    {{"name": "verify", "file": "src/a.js", "line": 1}, {"name": "sign", "file": "src/a.js", "line": -1}},
	} {
		if got := tok.status("POST", "/api/ingest", usesReport(t, "bad", uses)); got != 400 {
			t.Errorf("%s: status %d, want 400", name, got)
		}
	}
}

func TestU9ReportsWithoutUsesAreAccepted(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.newToken().do("POST", "/api/ingest", usesReport(t, "old", nil), 200, nil)
	var got map[string]any
	c.do("GET", c.findingPath("old"), nil, 200, &got)
	if got["uses"] != nil {
		t.Errorf("uses %v, want none", got["uses"])
	}
}

func usedFinding(t *testing.T, uses string) model.Finding {
	t.Helper()
	f := finding("1")
	f.Reachability = model.ReachImported
	if err := json.Unmarshal([]byte(`{"uses":`+uses+`}`), &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestU9LocalDashboard(t *testing.T) {
	const uses = `[{"name":"verify","file":"src/a.js","line":12,"inAdvisory":true}]`
	h := newLocalHandler(testReport(usedFinding(t, uses)), nil)
	get := func(path string, out any) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 {
			t.Fatalf("GET %s: status %d: %s", path, rec.Code, rec.Body)
		}
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
	var list page[issue]
	get("/api/findings", &list)
	if len(list.Items) != 1 {
		t.Fatalf("%d findings, want 1", len(list.Items))
	}
	var got map[string]any
	get(fmt.Sprintf("/api/findings/%d", list.Items[0].ID), &got)
	if want := asJSON(t, json.RawMessage(uses)); !reflect.DeepEqual(got["uses"], want) {
		t.Errorf("uses %v, want %v", got["uses"], want)
	}
}

// usedLines are the lines about uses in the text of Copy for AI.
func usedLines(t *testing.T, uses string) (out []string, text string) {
	t.Helper()
	text = formatAIMarkdown([]issue{{Finding: usedFinding(t, uses), ProjectName: "app"}}, 1)
	for l := range strings.Lines(text) {
		if _, rest, ok := strings.Cut(l, "Used in code: "); ok {
			out = append(out, strings.TrimSpace(rest))
		}
	}
	return out, text
}

func TestU11CopyForAISaysWhatIsUsed(t *testing.T) {
	for uses, want := range map[string]string{
		`[{"name":"verify","file":"src/a.js","line":12,"inAdvisory":true},{"name":"sign","file":"src/b.js","line":3}]`: "verify (src/a.js:12, named in the advisory), sign (src/b.js:3)",
		`[{"file":"src/a.js","line":1}]`: "imported (src/a.js:1)",
	} {
		if got, text := usedLines(t, uses); len(got) != 1 || got[0] != want {
			t.Errorf("used in code: %q, want %q in\n%s", got, want, text)
		}
	}
	for _, uses := range []string{"null", "[]"} {
		if got, _ := usedLines(t, uses); len(got) != 0 {
			t.Errorf("uses %s: used in code: %q, want no such line", uses, got)
		}
	}
}

func TestU11CopyForAIEscapesUses(t *testing.T) {
	got, text := usedLines(t, `[{"name":"a`+"`"+`b\n# heading @owner","file":"src/<b>/[x](y).js","line":12}]`)
	if len(got) != 1 || !strings.Contains(got[0], ":12)") {
		t.Errorf("used in code: %q, want one line with the whole entry", got)
	}
	for _, raw := range []string{"a`b", "\n# heading", "@owner", "<b>", "[x](y)"} {
		if strings.Contains(text, raw) {
			t.Errorf("%q is not escaped in\n%s", raw, text)
		}
	}
}

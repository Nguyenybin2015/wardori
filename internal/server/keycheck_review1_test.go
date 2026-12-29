package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/keycheck"
)

// A scan that did not get an answer must not hide that the key worked lately.
func TestActiveKeyIsKeptWithoutANewAnswer(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	token := c.newToken()
	push := func(status string, score int) issue {
		t.Helper()
		f := checkedKey("fp1", status)
		f.Score = score
		r := testReport(f)
		token.push(r)
		var p page[issue]
		c.do("GET", "/api/findings", nil, 200, &p)
		if len(p.Items) != 1 {
			t.Fatalf("%d issues", len(p.Items))
		}
		return p.Items[0]
	}
	check := func(when string, i issue, status string, score int) {
		t.Helper()
		got := ""
		if i.KeyCheck != nil {
			got = i.KeyCheck.Status
		}
		if got != status || i.Score != score {
			t.Errorf("%s: %q with score %d, want %q with %d", when, got, i.Score, status, score)
		}
	}
	check("worked", push(keycheck.Active, 840), keycheck.Active, 840)
	check("no answer", push("", 540), keycheck.Active, 840)
	check("still no answer", push("", 540), keycheck.Active, 840)
	check("refused", push(keycheck.Refused, 540), keycheck.Refused, 540)
	check("no answer after that", push("", 540), "", 540)

	push(keycheck.Active, 840)
	e.sql(`UPDATE findings SET data = jsonb_set(data, '{keyCheck,at}', '"2026-01-01T00:00:00Z"')`)
	check("long ago", push("", 540), "", 540)
}

func TestLocalDashboardShowsTheKeyFilter(t *testing.T) {
	for status, want := range map[string]bool{"active": true, "": false} {
		rec := httptest.NewRecorder()
		newLocalHandler(testReport(checkedKey("1", status)), nil).ServeHTTP(rec, httptest.NewRequest("GET", "/api/me", nil))
		var me struct{ Features map[string]bool }
		if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || me.Features[keyCheckFlag] != want {
			t.Errorf("key check %q: %v %v, want %t", status, me.Features, err, want)
		}
	}
}

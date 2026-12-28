package server

// Tests of docs/specs/risk-owner.md after its review.

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestH2IgnoringAgainWhileOffDropsTheOwner(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	_, id := c.addUser("o@example.com", "viewer")
	c.newToken().push(testReport(finding("1")))
	c.triage("1", ignoreAs(id), ownedBy(id, "o@example.com", true))
	c.turn(false, "riskOwner")
	c.triage("1", ignoreBlank, userNoOwner)
	c.turn(true, "riskOwner")
	c.wantOwner("turned on again", "1", userNoOwner)
}

func TestH6ReopenWithoutOwner(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.newToken().push(testReport(finding("1")))
	c.do("PATCH", c.findingPath("1"), ignoreBlank, 200, nil)
	c.triage("1", `{"status":"open","owner":null}`, openNoOwner)
}

func TestLocalDashboardNamesThePolicyFile(t *testing.T) {
	f := finding("1")
	f.Ignored, f.IgnoreReason = true, "policy says so"
	rec := httptest.NewRecorder()
	newLocalHandler(testReport(f), nil).ServeHTTP(rec, httptest.NewRequest("GET", "/api/findings/1", nil))
	var i ownedIssue
	if err := json.Unmarshal(rec.Body.Bytes(), &i); err != nil || i.String() != policyNoOwner {
		t.Errorf("%s (%v), want %s", i, err, policyNoOwner)
	}
}

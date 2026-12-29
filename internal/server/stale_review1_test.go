package server

import (
	"log/slog"
	"net/http/httptest"
	"testing"
)

// The local dashboard has the feature off.
func TestStaleFilterOfLocalDashboard(t *testing.T) {
	h := newLocalHandler(testReport(finding("1")), slog.New(slog.DiscardHandler))
	for query, want := range map[string]int{"": 200, "?stale=0": 200, "?stale=1": 409, "?stale=yes": 400} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/projects"+query, nil))
		if w.Code != want {
			t.Errorf("GET /api/projects%s: status %d, want %d", query, w.Code, want)
		}
	}
}

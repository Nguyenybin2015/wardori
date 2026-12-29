package server

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// Another administrator removes or replaces the key while the old one is being checked.
func TestReviewAIKeyChangedDuringCheck(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*aiTest){
		"removed":  func(x *aiTest) { x.sql("UPDATE ai_config SET key = NULL") },
		"replaced": func(x *aiTest) { x.sql("UPDATE ai_config SET key = 'another key'") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := aiReady(t, finding("1"))
			var want, got string
			const stored = "SELECT coalesce(encode(key, 'hex'), '') || model FROM ai_config"
			x.ai.onModel(func(*http.Request) (*http.Response, error) {
				change(x)
				x.s.db.db.QueryRow(context.Background(), stored).Scan(&want)
				return answerWith(200, `{"type":"model"}`), nil
			})
			x.admin.ask("PUT", "/api/ai", aiSettings("key", nil, "model", aiHaiku)).wantAI(t, "PUT without a key", 409)
			x.s.db.db.QueryRow(context.Background(), stored).Scan(&got)
			if got != want || want == "" {
				t.Errorf("stored %q, want what the other administrator left: %q", got, want)
			}
		})
	}
}

// The answer is paid for, so it is stored even while the organisation uses all its connections.
func TestReviewAIAnswerIsStoredWhenBusy(t *testing.T) {
	t.Parallel()
	x := aiReady(t, finding("1"), finding("2"))
	var org int64
	if err := x.s.db.db.QueryRow(context.Background(), "SELECT org_id FROM ai_config").Scan(&org); err != nil {
		t.Fatal(err)
	}
	for fp, reply := range map[string]func(string) *http.Response{
		"1": aiGood,
		"2": func(string) *http.Response { return aiFailure(500, "api_error") },
	} {
		var releases []func()
		x.ai.onMessage(func(_ *http.Request, body string) (*http.Response, error) {
			for range orgPoolSize {
				release, err := x.s.db.perOrg.acquire(context.Background(), org, 5*time.Second)
				if err != nil {
					t.Error(err)
					break
				}
				releases = append(releases, release)
			}
			return reply(body), nil
		})
		code := map[string]int{"1": 200, "2": 502}[fp]
		x.m.askAI(fp).wantAI(t, "asking about "+fp, code)
		for _, release := range releases {
			release()
		}
		var waiting bool
		if err := x.s.db.db.QueryRow(context.Background(), "SELECT s.asked_at IS NOT NULL FROM finding_suggestions s JOIN findings f ON f.id = s.finding_id WHERE f.fingerprint = $1", fp).Scan(&waiting); err != nil || waiting {
			t.Errorf("%s: still waiting for an answer: %t, %v", fp, waiting, err)
		}
	}
}

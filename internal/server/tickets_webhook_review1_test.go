package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Scans of an organisation can occupy all connections it may have. What the
// webhook answered in the meantime must be stored anyway.
func TestWebhookAnswerWhileTheOrganisationIsBusy(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1")
	var org int64
	x.value(&org, "SELECT org_id FROM projects LIMIT 1")
	gate := make(chan struct{})
	x.tr.on(func(*http.Request) (*http.Response, error) {
		<-gate
		return nil, nil // the usual answer, with a link
	})
	path := x.m.findingPath("1") + "/ticket"
	done := make(chan httpAnswer, 1)
	go func() { done <- x.m.ask("POST", path, webhookTestAsk) }()
	x.eventually("the request is with the webhook", 5*time.Second, func() bool {
		x.tr.mu.Lock()
		defer x.tr.mu.Unlock()
		return len(x.tr.calls) == 1
	})
	var releases []func()
	for range orgPoolSize {
		release, err := x.s.db.perOrg.acquire(context.Background(), org, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	close(gate)
	x.eventually("the link is stored", 3*time.Second, func() bool {
		var n int
		x.value(&n, "SELECT count(*) FROM tickets WHERE status = 'done' AND url <> ''")
		return n == 1
	})
	for _, release := range releases {
		release()
	}
	(<-done).want(t, "POST", 200)
}

// http.Client reads the Location of a redirect even if it is not followed, and quotes it when it is broken.
func TestWebhookBrokenRedirect(t *testing.T) {
	t.Setenv("WARDORI_ALLOW_PRIVATE_TICKETS", "1")
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://hooks.example.com:x/in/a?key=K1")
		w.WriteHeader(307)
	}))
	t.Cleanup(ts.Close)
	var log syncBuffer
	x := webhookTestBare(t, webhookTestLogTo(&log), "1")
	webhookTestSetUp(x, "site", ts.URL+"/in")
	x = x.dial()
	webhookTestWant(t, "a broken redirect", x.m.postTicket("1", webhookTestAsk), 502, "307")
	x.m.wantTicket("a broken redirect", "1", "null")
	if strings.Contains(log.String(), "K1") {
		t.Errorf("the log has the address: %s", log.String())
	}
}

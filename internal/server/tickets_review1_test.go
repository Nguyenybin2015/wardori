package server

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

// A scan that is being stored locks the findings. The histories that wait for
// it must not take the connections of other organisations.
func TestHistoryLeavesConnectionsToOthers(t *testing.T) {
	t.Parallel()
	var fps []string
	for i := range poolSize + 4 {
		fps = append(fps, fmt.Sprint(i))
	}
	x := newTickets(t, fps...)
	b := x.login("beta", "b@example.com", "admin")
	paths := make([]string, len(fps))
	for i, fp := range fps {
		paths[i] = x.m.findingPath(fp) + "/ticket"
	}
	gate := make(chan struct{})
	x.tr.on(func(*http.Request) (*http.Response, error) {
		<-gate
		return nil, nil
	})
	done := make(chan httpAnswer, len(fps))
	for _, path := range paths {
		go func() { done <- x.m.ask("POST", path, askJira) }()
	}
	x.eventually("all requests are with Jira", 10*time.Second, func() bool {
		x.tr.mu.Lock()
		defer x.tr.mu.Unlock()
		return len(x.tr.calls) == len(fps)
	})
	x.hold("SELECT 1 FROM findings FOR UPDATE", func() {
		close(gate)
		time.Sleep(time.Second) // now all of them want to write the history
		for range 5 {
			within(t, 500*time.Millisecond, "a request of another organisation", func() { b.wantCode("other", "GET", "/api/projects", "", 200) })
			within(t, 500*time.Millisecond, "a request of the same organisation", func() { x.m.wantCode("same", "GET", "/api/projects", "", 200) })
			time.Sleep(200 * time.Millisecond)
		}
	})
	for range fps {
		(<-done).want(t, "POST", 200)
	}
	var n int
	x.value(&n, "SELECT count(*) FROM finding_events WHERE action = 'ticket'")
	if n != len(fps) {
		t.Errorf("%d entries in the history, want %d", n, len(fps))
	}
}

func TestStoringALinkTwice(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	x.store("1", "jira", "creating", "", 0)
	var id int64
	x.value(&id, "SELECT id FROM tickets")
	for range 2 { // the answer to the first may have been lost on its way
		if n, err := x.s.settleTicket(id, jiraOne, false); n != 1 || err != nil {
			t.Errorf("%d rows, %v, want 1", n, err)
		}
	}
	if n, err := x.s.settleTicket(id, jiraTwo, false); n != 0 || err != nil {
		t.Errorf("another link: %d rows, %v, want 0", n, err)
	}
}

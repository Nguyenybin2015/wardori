package forge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// lostEdit applies pull request edits but answers them with 500, as when the
// response is lost. With unreadable, the pull request cannot be read afterwards.
func lostEdit(e *updateEnv, unreadable bool) func(Repo, string) (*Client, error) {
	edited := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch || r.Method == http.MethodPut {
			e.api.ServeHTTP(httptest.NewRecorder(), r)
			edited = true
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if unreadable && edited {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		e.api.ServeHTTP(w, r)
	}))
	e.Cleanup(proxy.Close)
	return func(repo Repo, tok string) (*Client, error) {
		c, err := New(repo, tok)
		if err == nil {
			c.BaseURL = proxy.URL
		}
		return c, err
	}
}

// A failed edit can still have been applied. Restoring the branch then would
// leave the new evidence on the previous commit.
func TestGate4Confirm_AppliedEditKeepsTheBranch(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		e.opened(django("3.2.13"))
		sha := e.sha(e.branch)
		pr, err := updateVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.14"), "Body", lostEdit(e, false), passingGateOpts())
		if err != nil || pr.Status != Updated || pr.URL != e.api.url(1) {
			e.Fatalf("got %+v, %v", pr, err)
		}
		if got := e.sha(e.branch); got == sha {
			e.Errorf("branch was restored to %s", got)
		}
		e.want(e.run(django("3.2.14")), Unchanged, e.api.url(1), 0)
	})
}

// Without reading the pull request back, nothing says which commit its evidence
// is about, so the branch stays.
func TestGate4Confirm_UnreadablePullRequestKeepsTheBranch(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		e.opened(django("3.2.13"))
		sha := e.sha(e.branch)
		_, err := updateVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.14"), "Body", lostEdit(e, true), passingGateOpts())
		if err == nil || !strings.Contains(err.Error(), "UNVERIFIED") || !strings.Contains(err.Error(), "delete the branch") {
			e.Fatalf("got %v", err)
		}
		if got := e.sha(e.branch); got == sha {
			e.Errorf("branch was restored to %s", got)
		}
	})
}

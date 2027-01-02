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
func lostEdit(e *updateEnv, unreadable bool, before ...func()) func(Repo, string) (*Client, error) {
	edited := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch || r.Method == http.MethodPut {
			for _, f := range before {
				f()
			}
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

// When the pull request cannot be read back, nothing confirms that the new
// evidence landed, so the branch goes back.
func TestGate4Confirm_UnreadablePullRequestRestoresTheBranch(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		e.opened(django("3.2.13"))
		sha := e.sha(e.branch)
		_, err := updateVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.14"), "Body", lostEdit(e, true), passingGateOpts())
		if err == nil {
			e.Fatal("no error")
		}
		for _, want := range []string{"UNVERIFIED", "500", "502", "was restored to"} {
			if !strings.Contains(err.Error(), want) {
				e.Errorf("error lacks %q: %v", want, err)
			}
		}
		if got := e.sha(e.branch); got != sha {
			e.Errorf("branch is at %s, want %s", got, sha)
		}
	})
}

// The lease keeps a branch that somebody else moved, and the error says so.
func TestGate4Confirm_UnreadableAndMovedBranchIsReported(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	e.opened(django("3.2.13"))
	theirs := e.commit(e.branch+"^{tree}", "theirs", e.sha(e.branch))
	// Somebody else pushes between our push and the restore.
	race := func() { writeFile(t, e.race, "refs/heads/"+e.branch+" "+theirs) }
	_, err := updateVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.14"), "Body", lostEdit(e, true, race), passingGateOpts())
	if err == nil || !strings.Contains(err.Error(), "502") || !strings.Contains(err.Error(), "could not restore") {
		t.Fatalf("got %v", err)
	}
	if got := e.sha(e.branch); got != theirs {
		t.Errorf("their commit was lost: %s", got)
	}
}

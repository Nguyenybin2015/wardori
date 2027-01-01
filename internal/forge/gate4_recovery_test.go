package forge

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func (e *updateEnv) newClient(r Repo, tok string) (*Client, error) {
	c, err := New(r, tok)
	if err == nil {
		c.BaseURL = e.api.URL
	}
	return c, err
}

// Gap 2: a branch left behind by an earlier run has no evidence from this one,
// so no pull request may be created or edited for it.
func TestGate4_OpenRecoveryRefusesWithoutFreshEvidence(t *testing.T) {
	for _, provider := range []string{GitHub, GitLab} {
		t.Run(provider, func(t *testing.T) {
			e := newUpdateEnv(t, provider)
			open := func() (string, error) {
				return openVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.13"), "Body", e.newClient, passingGateOpts())
			}
			e.api.fail = http.MethodPost
			if _, err := open(); err == nil {
				t.Fatal("no error")
			}
			e.api.fail = ""
			pushes, writes := e.countPushes(), len(e.api.writes)
			url, err := open()
			if url != "" || err == nil || !strings.Contains(err.Error(), "UNVERIFIED") {
				t.Fatalf("got url=%q err=%v, want UNVERIFIED", url, err)
			}
			if e.countPushes() != pushes || len(e.api.writes) != writes || len(e.api.prs) != 0 {
				t.Errorf("pushed or wrote: %v", e.api.writes[writes:])
			}
		})
	}
}

func TestGate4_UpdateRecoveryRefusesWithoutFreshEvidence(t *testing.T) {
	t.Run("create failed after push", func(t *testing.T) {
		eachProvider(t, func(e *updateEnv) {
			e.api.fail = http.MethodPost
			if r := e.run(django("3.2.13")); r.err == nil {
				e.Fatal("no error")
			}
			e.api.fail = ""
			e.refused(e.run(django("3.2.13")))
		})
	})
	t.Run("edit failed after push", func(t *testing.T) {
		eachProvider(t, func(e *updateEnv) {
			e.opened(django("3.2.13"))
			body, sha := e.api.prs[0].body, e.sha(e.branch)
			e.api.fail, _, _ = strings.Cut(e.api.update(1), " ")
			if r := e.run(django("3.2.14")); r.err == nil {
				e.Fatal("no error")
			}
			if e.api.prs[0].body != body || e.sha(e.branch) != sha {
				e.Errorf("pull request or branch left changed")
			}
			// Nothing stale is left, so the next run verifies and publishes again.
			e.api.fail = ""
			e.want(e.run(django("3.2.14")), Updated, e.api.url(1), 1, e.api.update(1))
		})
	})
}

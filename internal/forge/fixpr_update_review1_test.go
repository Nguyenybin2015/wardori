package forge

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/fix"
)

func (e *updateEnv) runAs(dir string, p fix.Plan) FixPR {
	e.Helper()
	pr, err := updateVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, p, "Body", func(r Repo, tok string) (*Client, error) {
		c, err := New(r, tok)
		if err == nil {
			c.BaseURL = e.api.URL
		}
		return c, err
	}, passingGateOpts(), dir)
	if err != nil {
		e.Fatal(err)
	}
	return pr
}

func TestUpdateFixPRPerDirectory(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	plan := fix.Plan{Upgrades: []fix.Upgrade{pin("django", "3.2", "3.2.13")}}
	a, b := e.runAs("a/", plan), e.runAs("b/", plan)
	if a.Status != Opened || b.Status != Opened || a.URL == b.URL {
		t.Fatalf("%+v %+v", a, b)
	}
	if again := e.runAs("a/", plan); again.Status != Unchanged || again.URL != a.URL {
		t.Errorf("%+v", again)
	}
	if !strings.Contains(e.api.prs[0].body, "a/") {
		t.Errorf("body %q does not name the directory", e.api.prs[0].body)
	}
}

// After a failed create, deleting the branch lets the next run verify again and
// open a pull request with evidence from that run.
func TestUpdateFixPRVerifiesAgainOnceBranchIsDeleted(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	e.api.fail = http.MethodPost
	if r := e.run(django("3.2.13")); r.err == nil {
		t.Fatal("no error")
	}
	e.api.fail = ""
	gitOut(t, e.bare, "update-ref", "-d", "refs/heads/"+e.branch)
	e.opened(django("3.2.13"))
	if body := e.api.prs[0].body; !strings.Contains(body, "Remediation Evidence Block") {
		t.Errorf("body %q", body)
	}
}

// A branch with a colleague's commit is free again once all of it was merged.
func TestUpdateFixPRAfterMergeOfChangedBranch(t *testing.T) {
	for name, tc := range map[string]struct {
		state, sha string
		status     string
	}{
		"merged":                    {"merged", "", Opened},
		"commit after the merge":    {"merged", "0000000000000000000000000000000000000000", LeftAlone},
		"closed without being used": {"closed", "", LeftAlone},
	} {
		for _, provider := range []string{GitHub, GitLab} {
			t.Run(name+" "+provider, func(t *testing.T) {
				e := newUpdateEnv(t, provider)
				e.opened(fix.Plan{Upgrades: []fix.Upgrade{pin("django", "3.2", "3.2.13")}})
				tip := e.commit(e.branch+"^{tree}", "colleague", e.sha(e.branch))
				gitOut(t, e.bare, "update-ref", "refs/heads/"+e.branch, tip)
				e.api.prs[0].state = tc.state
				sha := cmp.Or(tc.sha, tip)
				inner := e.api.Config.Handler
				e.api.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodGet {
						inner.ServeHTTP(w, r)
						return
					}
					rec := httptest.NewRecorder()
					inner.ServeHTTP(rec, r)
					var prs []map[string]any
					_ = json.Unmarshal(rec.Body.Bytes(), &prs)
					for _, pr := range prs {
						pr["sha"] = sha
						if head, ok := pr["head"].(map[string]any); ok {
							head["sha"] = sha
						}
					}
					_ = json.NewEncoder(w).Encode(prs)
				})
				r := e.run(fix.Plan{Upgrades: []fix.Upgrade{pin("django", "3.2", "3.2.14")}})
				if r.err != nil || r.Status != tc.status {
					t.Fatalf("%+v %v", r.FixPR, r.err)
				}
			})
		}
	}
}

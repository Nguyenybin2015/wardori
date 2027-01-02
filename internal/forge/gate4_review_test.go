package forge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/fix"
)

// The evidence block is never cut: prose goes first, and a block that cannot
// fit is not published.
func TestGate4Review_EvidenceBlockNeverTruncated(t *testing.T) {
	post := func(t *testing.T, body string) (sent string, err error) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			sent = in["body"]
			_, _ = io.WriteString(w, `{"html_url":"u"}`)
		}))
		t.Cleanup(server.Close)
		c, err := New(Repo{GitHub, "github.com", "own", "r"}, token)
		if err != nil {
			t.Fatal(err)
		}
		c.BaseURL = server.URL
		_, err = c.postPR(context.Background(), PR{Title: "t", Body: body, Head: "h", Base: "main"})
		return sent, err
	}
	marker := fmt.Sprintf(fixMarker, "abc")
	block := "## Remediation Evidence Block\n\n```json\n" + strings.Repeat("e", 30000) + "\n```\n"

	sent, err := post(t, withEvidence(marker+"\n"+strings.Repeat("p", maxGitHubBody), block))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sent, marker+"\n") || !strings.HasSuffix(sent, "\n\n"+block) || len(sent) > maxGitHubBody {
		t.Errorf("sent %d bytes, marker %t, whole block %t", len(sent), strings.HasPrefix(sent, marker), strings.HasSuffix(sent, block))
	}

	huge := "## Remediation Evidence Block\n\n" + strings.Repeat("e", maxGitHubBody)
	if sent, err := post(t, withEvidence(marker+"\nprose", huge)); err == nil || sent != "" {
		t.Errorf("oversized evidence was sent (%d bytes), err=%v", len(sent), err)
	}
}

func TestGate4Review_OversizedEvidenceIsNotPushed(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	p := django("3.2.13")
	for i := range 3000 {
		p.Upgrades[0].Fixes = append(p.Upgrades[0].Fixes, fmt.Sprintf("GHSA-%020d", i))
	}
	r := e.run(p)
	if r.err == nil || r.pushes != 0 || len(r.writes) != 0 {
		t.Fatalf("got %+v, error %v, %d pushes, writes %v", r.FixPR, r.err, r.pushes, r.writes)
	}
}

// editFails answers pull request edits with 500, after before ran.
func editFails(e *updateEnv, before func()) func(Repo, string) (*Client, error) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch || r.Method == http.MethodPut {
			before()
			w.WriteHeader(http.StatusInternalServerError)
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

func TestGate4Review_EditFailureRestoresBranch(t *testing.T) {
	update := func(e *updateEnv, newClient func(Repo, string) (*Client, error)) error {
		_, err := updateVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.14"), "Body", newClient, passingGateOpts())
		return err
	}
	t.Run("restored", func(t *testing.T) {
		eachProvider(t, func(e *updateEnv) {
			e.opened(django("3.2.13"))
			sha := e.sha(e.branch)
			err := update(e, editFails(e, func() {}))
			if err == nil || !strings.Contains(err.Error(), "restored") {
				e.Fatalf("got %v", err)
			}
			if got := e.sha(e.branch); got != sha {
				e.Errorf("branch at %s, want %s", got, sha)
			}
		})
	})
	t.Run("restore refused by the lease", func(t *testing.T) {
		e := newUpdateEnv(t, GitHub)
		e.opened(django("3.2.13"))
		sha := e.sha(e.branch)
		theirs := e.commit(e.branch+"^{tree}", "theirs", sha)
		// Somebody else pushes between our push and the restore.
		err := update(e, editFails(e, func() { writeFile(t, e.race, "refs/heads/"+e.branch+" "+theirs) }))
		if err == nil || !strings.Contains(err.Error(), "could not restore") {
			t.Fatalf("got %v", err)
		}
		if got := e.sha(e.branch); got != theirs {
			t.Errorf("their commit was lost: %s", got)
		}
	})
}

// A listing that cannot be read to the end proves nothing about the quota.
func TestGate4Review_RateLimitPagination(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	page := func(provider, branch string, n int) []map[string]any {
		out := []map[string]any{}
		for range n {
			out = append(out, map[string]any{"created_at": now, "source_branch": branch, "head": map[string]any{"ref": branch}})
		}
		return out
	}
	check := func(t *testing.T, provider string, h http.HandlerFunc) (RateDecision, error) {
		server := httptest.NewServer(h)
		t.Cleanup(server.Close)
		repo := Repo{provider, provider + ".com", "own", "r"}
		c, err := New(repo, token)
		if err != nil {
			t.Fatal(err)
		}
		c.BaseURL = server.URL
		return c.Check(context.Background(), repo, "")
	}
	for _, provider := range []string{GitHub, GitLab} {
		t.Run(provider+" endless", func(t *testing.T) {
			d, err := check(t, provider, func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(page(provider, "feat/x", pageSize))
			})
			if err == nil || d.Allowed {
				t.Fatalf("got %+v, %v", d, err)
			}
		})
		t.Run(provider+" short page with a next one", func(t *testing.T) {
			d, err := check(t, provider, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("page") == "1" {
					w.Header().Set("Link", `<https://x/?page=2>; rel="next"`)
					w.Header().Set("X-Next-Page", "2")
					_ = json.NewEncoder(w).Encode(page(provider, "feat/x", 3))
					return
				}
				_ = json.NewEncoder(w).Encode(page(provider, "wardori/fix-a", 5))
			})
			if err != nil || d.Allowed || d.CreatedLast7Days != 5 {
				t.Fatalf("got %+v, %v", d, err)
			}
		})
	}
}

// bothCheck holds the quota check until the other run is in it too, or a while.
type bothCheck struct {
	client  *Client
	arrived chan struct{}
	both    chan struct{}
}

func (b bothCheck) Check(ctx context.Context, repo Repo, prefix string) (RateDecision, error) {
	d, err := b.client.Check(ctx, repo, prefix)
	select {
	case b.arrived <- struct{}{}:
		select {
		case <-b.both:
		case <-time.After(2 * time.Second):
		}
	default:
		close(b.both)
	}
	return d, err
}

func TestGate4Review_ConcurrentRunsCannotPassTheWeeklyCap(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	for i := range 4 {
		e.api.add(statefulPR{state: "closed", head: fmt.Sprintf("wardori/fix-%d", i), base: "main"})
	}
	second := filepath.Join(t.TempDir(), "second")
	gitOut(t, e.bare, "clone", "-q", e.bare, second)
	e.connect(second)
	client, err := e.newClient(Repo{GitHub, "github.com", "own", "r"}, token)
	if err != nil {
		t.Fatal(err)
	}
	gate := passingGateOpts()
	gate.RateLimiter = bothCheck{client, make(chan struct{}, 1), make(chan struct{})}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, run := range []struct {
		clone string
		plan  fix.Plan
	}{{e.work, django("3.2.13")}, {second, django("3.2.14")}} {
		wg.Go(func() {
			_, errs[i] = openVerifiedFixPR(context.Background(), filepath.Join(run.clone, "app"), "main", token, run.plan, "Body", e.newClient, gate)
		})
	}
	wg.Wait()
	var limited *RateLimitError
	refused := 0
	for _, err := range errs {
		if errors.As(err, &limited) {
			refused++
		}
	}
	if len(e.api.prs) != 5 || refused != 1 {
		t.Fatalf("%d pull requests, errors %v", len(e.api.prs), errs)
	}
}

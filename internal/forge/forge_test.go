package forge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func clearForgeEnv(t *testing.T) {
	for _, k := range []string{"GITHUB_SERVER_URL", "CI_SERVER_URL", "WARDORI_FORGE"} {
		t.Setenv(k, "")
	}
}

func TestParseRemote(t *testing.T) {
	clearForgeEnv(t)
	for in, want := range map[string]Repo{
		"https://github.com/o/r.git":                       {GitHub, "github.com", "o", "r"},
		"https://GitHub.com/o/r/":                          {GitHub, "github.com", "o", "r"},
		"https://user:s3cret@github.com/o/my.repo":         {GitHub, "github.com", "o", "my.repo"},
		"git@github.com:o/r.git":                           {GitHub, "github.com", "o", "r"},
		"ssh://git@ssh.github.com:443/o/r.git":             {GitHub, "github.com", "o", "r"},
		"https://github.example.com/o/r":                   {"", "github.example.com", "o", "r"},
		"https://acme.ghe.com/o/r":                         {GitHub, "acme.ghe.com", "o", "r"},
		"git@gitlab.com:g/sub/deep/r.git":                  {GitLab, "gitlab.com", "g/sub/deep", "r"},
		"https://oauth2:t@gitlab.example.com:8443/g/sub/r": {"", "gitlab.example.com:8443", "g/sub", "r"},
		"ssh://git@gitlab.example.com:2222/g/r.git":        {"", "gitlab.example.com", "g", "r"},
		"https://git.example.com:443/o/r.git":              {"", "git.example.com", "o", "r"},
	} {
		if got, err := ParseRemote(in); err != nil || got != want {
			t.Errorf("%s: got %+v, %v", in, got, err)
		}
	}
	for _, bad := range []string{
		"", "/srv/git/r.git", "../r", "file:///srv/o/r", "https://github.com/r", "https://github.com/a/b/c", "https://github.com/o/..",
		"https://github.com/o/-r", "ext::sh -c x", "git@-evil:o/r", "https://s3cret@github.com/%zz/r", "git@github.com:o/a b",
	} {
		got, err := ParseRemote(bad)
		if err == nil {
			t.Errorf("%q: want an error, got %+v", bad, got)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: credentials in error %v", bad, err)
		}
	}
	for env, want := range map[[2]string]string{
		{"CI_SERVER_URL", "https://git.example.com"}:     GitLab,
		{"GITHUB_SERVER_URL", "https://git.example.com"}: GitHub,
		{"GITHUB_SERVER_URL", "https://github.com"}:      "",
		{"WARDORI_FORGE", "gitlab"}:                      GitLab,
	} {
		t.Run(strings.Join(env[:], "="), func(t *testing.T) {
			t.Setenv(env[0], env[1])
			if got, err := ParseRemote("git@git.example.com:o/r"); err != nil || got.Provider != want {
				t.Errorf("got %+v, %v", got, err)
			}
		})
	}
}

func TestAPIBase(t *testing.T) {
	for want, r := range map[string]Repo{
		"https://api.github.com":             {GitHub, "github.com", "o", "r"},
		"https://api.acme.ghe.com":           {GitHub, "acme.ghe.com", "o", "r"},
		"https://ghe.example.com/api/v3":     {GitHub, "ghe.example.com", "o", "r"},
		"https://gitlab.com/api/v4":          {GitLab, "gitlab.com", "o", "r"},
		"https://gl.example.com:8443/api/v4": {GitLab, "gl.example.com:8443", "o", "r"},
	} {
		if c, err := New(r, "t"); err != nil || c.BaseURL != want {
			t.Errorf("%+v: %v %v", r, c, err)
		}
	}
	if _, err := New(Repo{"", "git.example.com", "o", "r"}, "t"); err == nil {
		t.Error("unknown provider must be refused")
	}
	if _, err := New(Repo{GitHub, "github.com", "o", "r"}, " "); err == nil {
		t.Error("missing token must be refused")
	}
}

const token = "tok-s3cret"

// fakeAPI imitates the parts of both APIs that the client uses.
type fakeAPI struct {
	*httptest.Server
	provider string
	noUser   bool // installation token
	prs      []map[string]any
	comments []map[string]any
	writes   []string // "METHOD path"
	bodies   []map[string]any
}

func newFakeAPI(t *testing.T, provider string) *fakeAPI {
	f := &fakeAPI{provider: provider}
	f.Server = httptest.NewServer(f)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeAPI) client(t *testing.T) *Client {
	c, err := New(Repo{f.provider, f.provider + ".com", "own", "r"}, token)
	if err != nil {
		t.Fatal(err)
	}
	c.BaseURL = f.URL
	return c
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.Header.Get("Authorization") != "Bearer "+token {
		reply(401, map[string]any{"message": "bad credentials"})
		return
	}
	path := r.URL.EscapedPath()
	if r.Method != http.MethodGet {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.writes = append(f.writes, r.Method+" "+path)
		f.bodies = append(f.bodies, in)
		if strings.HasSuffix(path, "/pulls") || strings.HasSuffix(path, "/merge_requests") {
			reply(201, map[string]any{"html_url": "https://new", "web_url": "https://new"})
			return
		}
		reply(200, map[string]any{})
		return
	}
	switch {
	case path == "/user" && f.noUser:
		reply(403, map[string]any{"message": "Resource not accessible by integration"})
	case path == "/user":
		reply(200, map[string]any{"id": 7})
	case strings.HasSuffix(path, "/pulls"), strings.HasSuffix(path, "/merge_requests"):
		reply(200, slices.Concat([]map[string]any{}, f.prs))
	default:
		var page int
		_, _ = fmt.Sscan(r.URL.Query().Get("page"), &page)
		lo := min((page-1)*pageSize, len(f.comments))
		reply(200, slices.Concat([]map[string]any{}, f.comments[lo:min(lo+pageSize, len(f.comments))]))
	}
}

func TestCreatePR(t *testing.T) {
	for provider, tc := range map[string]struct {
		path     string
		existing map[string]any
		other    map[string]any
		wantBody map[string]any
	}{
		GitHub: {
			"POST /repos/own/r/pulls",
			map[string]any{"html_url": "https://old", "head": map[string]any{"ref": "h"}, "base": map[string]any{"ref": "main"}},
			map[string]any{"html_url": "https://other", "head": map[string]any{"ref": "x"}, "base": map[string]any{"ref": "main"}},
			map[string]any{"title": "T", "body": "B", "head": "h", "base": "main"},
		},
		GitLab: {
			"POST /projects/own%2Fr/merge_requests",
			map[string]any{"web_url": "https://old", "source_branch": "h", "target_branch": "main", "source_project_id": 1, "target_project_id": 1},
			map[string]any{"web_url": "https://fork", "source_branch": "h", "target_branch": "main", "source_project_id": 2, "target_project_id": 1},
			map[string]any{"title": "T", "description": "B", "source_branch": "h", "target_branch": "main", "remove_source_branch": true},
		},
	} {
		t.Run(provider, func(t *testing.T) {
			f := newFakeAPI(t, provider)
			f.prs = []map[string]any{tc.other}
			pr := PR{"T", "B", "h", "main"}
			if url, err := f.client(t).CreatePR(context.Background(), pr); err != nil || url != "https://new" {
				t.Fatal(url, err)
			}
			if f.writes[0] != tc.path || fmt.Sprint(f.bodies[0]) != fmt.Sprint(tc.wantBody) {
				t.Errorf("%v %v", f.writes, f.bodies)
			}
			f.prs = append(f.prs, tc.existing)
			if url, err := f.client(t).CreatePR(context.Background(), pr); err != nil || url != "https://old" || len(f.writes) != 1 {
				t.Errorf("existing: %v %v %v", url, err, f.writes)
			}
		})
	}
}

func TestUpsertComment(t *testing.T) {
	const marker = "<!-- wardori -->"
	comment := func(provider string, id, author int, body string) map[string]any {
		key := map[string]string{GitHub: "user", GitLab: "author"}[provider]
		typ := "User"
		if author == 7 {
			typ = "Bot"
		}
		return map[string]any{"id": id, "body": body, key: map[string]any{"id": author, "type": typ}}
	}
	for _, tc := range []struct {
		provider       string
		noUser         bool
		create, update string
	}{
		{GitHub, false, "POST /repos/own/r/issues/5/comments", "PATCH /repos/own/r/issues/comments/999"},
		{GitHub, true, "POST /repos/own/r/issues/5/comments", "PATCH /repos/own/r/issues/comments/999"},
		{GitLab, false, "POST /projects/own%2Fr/merge_requests/5/notes", "PUT /projects/own%2Fr/merge_requests/5/notes/999"},
	} {
		t.Run(fmt.Sprint(tc.provider, tc.noUser), func(t *testing.T) {
			f := newFakeAPI(t, tc.provider)
			f.noUser = tc.noUser
			for i := range pageSize + 20 {
				f.comments = append(f.comments, comment(tc.provider, i+1, 7, "hello"))
			}
			f.comments[3] = comment(tc.provider, 4, 8, marker+" planted by somebody else")
			if err := f.client(t).UpsertComment(context.Background(), 5, marker, "report"); err != nil {
				t.Fatal(err)
			}
			f.comments = append(f.comments, comment(tc.provider, 999, 7, marker+"\nold"))
			if err := f.client(t).UpsertComment(context.Background(), 5, marker, "report"); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(f.writes, []string{tc.create, tc.update}) {
				t.Errorf("writes %v", f.writes)
			}
			for _, b := range f.bodies {
				if b["body"] != marker+"\nreport" {
					t.Errorf("body %v", b)
				}
			}
		})
	}
}

func TestErrorsHideToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "pulls") {
			w.WriteHeader(422)
			_, _ = io.WriteString(w, `{"message":"bad `+r.Header.Get("Authorization")+`","errors":[{"code":"x"}]}`)
			return
		}
		http.Redirect(w, r, "http://127.0.0.1:1/", http.StatusFound)
	}))
	c, _ := New(Repo{GitHub, "github.com", "o", "r"}, token)
	c.BaseURL = srv.URL
	_, err := c.CreatePR(context.Background(), PR{Head: "h"})
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "HTTP 422: bad Bearer ***") {
		t.Error(err)
	}
	if err := c.UpsertComment(context.Background(), 1, "m", "b"); err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Error(err)
	}
	srv.Close()
	if _, err = c.CreatePR(context.Background(), PR{Head: "h"}); err == nil || strings.Contains(err.Error(), token) {
		t.Error(err)
	}
}

func TestResponseLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, maxResponse+10))
	}))
	defer srv.Close()
	c, _ := New(Repo{GitHub, "github.com", "o", "r"}, token)
	c.BaseURL = srv.URL
	if _, err := c.CreatePR(context.Background(), PR{}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Error(err)
	}
}

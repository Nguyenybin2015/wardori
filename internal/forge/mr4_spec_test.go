package forge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/fix"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestV1_ParseRemoteNoSubstringHeuristics(t *testing.T) {
	t.Run("unrecognized hosts have empty provider and fail New", func(t *testing.T) {
		clearForgeEnv(t)
		for _, remote := range []string{
			"https://github.attacker.example/a/b",
			"https://gitlab.attacker.example/a/b",
			"https://github.com.attacker.example/a/b",
			"https://evil-ghe.com/a/b",
			"https://github.example.com/o/r",
			"https://gitlab.example.com/g/r",
		} {
			repo, err := ParseRemote(remote)
			if err != nil {
				t.Errorf("%s: ParseRemote err = %v", remote, err)
				continue
			}
			if repo.Provider != "" {
				t.Errorf("%s: Provider = %q, want empty", remote, repo.Provider)
			}
			if _, err := New(repo, token); err == nil {
				t.Errorf("%s: New(%+v) succeeded, want error", remote, repo)
			}
		}
	})

	t.Run("canonical github and gitlab hosts", func(t *testing.T) {
		clearForgeEnv(t)
		for _, tc := range []struct {
			remote   string
			wantProv string
			wantHost string
		}{
			{"https://github.com/o/r", GitHub, "github.com"},
			{"https://www.github.com/o/r", GitHub, "github.com"},
			{"https://www.github.com:443/o/r", GitHub, "github.com"},
			{"https://acme.ghe.com/o/r", GitHub, "acme.ghe.com"},
			{"https://gitlab.com/g/r", GitLab, "gitlab.com"},
		} {
			repo, err := ParseRemote(tc.remote)
			if err != nil {
				t.Errorf("%s: err = %v", tc.remote, err)
				continue
			}
			if repo.Provider != tc.wantProv || repo.Host != tc.wantHost {
				t.Errorf("%s: got %+v, want provider=%q host=%q", tc.remote, repo, tc.wantProv, tc.wantHost)
			}
		}
	})

	t.Run("GITHUB_SERVER_URL matches host and port", func(t *testing.T) {
		clearForgeEnv(t)
		t.Setenv("GITHUB_SERVER_URL", "https://ghe.internal:8443")
		for _, tc := range []struct {
			remote   string
			wantProv string
		}{
			{"https://ghe.internal:8443/o/r", GitHub},
			{"git@ghe.internal:o/r", GitHub},
			{"https://ghe.internal:9999/o/r", ""},
		} {
			repo, err := ParseRemote(tc.remote)
			if err != nil {
				t.Errorf("%s: err = %v", tc.remote, err)
				continue
			}
			if repo.Provider != tc.wantProv {
				t.Errorf("%s: Provider = %q, want %q", tc.remote, repo.Provider, tc.wantProv)
			}
		}
	})

	t.Run("CI_SERVER_URL matches self-hosted gitlab", func(t *testing.T) {
		clearForgeEnv(t)
		t.Setenv("CI_SERVER_URL", "https://gitlab.example.com")
		repo, err := ParseRemote("https://gitlab.example.com/g/sub/r")
		if err != nil {
			t.Fatal(err)
		}
		if repo.Provider != GitLab {
			t.Errorf("Provider = %q, want %q", repo.Provider, GitLab)
		}
	})

	t.Run("WARDORI_FORGE applies only to unknown hosts", func(t *testing.T) {
		clearForgeEnv(t)
		t.Setenv("WARDORI_FORGE", "gitlab")
		repo, err := ParseRemote("https://git.corp.internal/g/r")
		if err != nil || repo.Provider != GitLab {
			t.Errorf("git.corp.internal: got %+v, %v", repo, err)
		}
		repo, err = ParseRemote("https://github.com/o/r")
		if err != nil || repo.Provider != GitHub {
			t.Errorf("github.com: got %+v, %v", repo, err)
		}
	})
}

func newTokenFakeAPI(t *testing.T, expectedTok string) (*httptest.Server, func(Repo, string) (*Client, error)) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+expectedTok {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "bad credentials"})
			return
		}
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode([]map[string]any{})
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"html_url": "https://new", "web_url": "https://new"})
	}))
	t.Cleanup(srv.Close)
	return srv, func(r Repo, tok string) (*Client, error) {
		c, err := New(r, tok)
		if err == nil {
			c.BaseURL = srv.URL
		}
		return c, err
	}
}

func TestV20_OpenFixPRSmudgeAndCleanIsolation(t *testing.T) {
	const prTok = "pr-tok-s3cret"
	const envSecret = "raw-env-secret"
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + prTok))
	plan := fix.Plan{Upgrades: []fix.Upgrade{pin("django", "3.2", "3.2.13")}}

	t.Run("smudge and clean filters see GIT_LFS_SKIP_SMUDGE=1 and no auth secrets", func(t *testing.T) {
		_, work := newRepo(t)
		logDir := t.TempDir()
		smudgeLog := filepath.Join(logDir, "smudge.env")
		cleanLog := filepath.Join(logDir, "clean.env")

		writeFile(t, filepath.Join(work, ".gitattributes"), "*.txt filter=spy\n")
		gitOut(t, work, "add", ".gitattributes")
		gitOut(t, work, "commit", "-qm", "add gitattributes")
		gitOut(t, work, "push", "-q", "origin", "main")

		gitOut(t, work, "config", "filter.spy.required", "true")
		gitOut(t, work, "config", "filter.spy.smudge", "env >> \""+smudgeLog+"\"; cat")
		gitOut(t, work, "config", "filter.spy.clean", "env >> \""+cleanLog+"\"; cat")

		t.Setenv("GITHUB_TOKEN", envSecret)
		_, newClient := newTokenFakeAPI(t, prTok)

		prURL, err := openVerifiedFixPR(context.Background(), filepath.Join(work, "app"), "main", prTok, plan, "Body", newClient, passingGateOpts())
		if err != nil || prURL != "https://new" {
			t.Fatalf("openFixPR returned url=%q err=%v", prURL, err)
		}

		for name, path := range map[string]string{"smudge": smudgeLog, "clean": cleanLog} {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%s log missing: %v", name, err)
			}
			envText := string(data)
			if strings.TrimSpace(envText) == "" {
				t.Fatalf("%s filter log is empty", name)
			}
			if !strings.Contains(envText, "GIT_LFS_SKIP_SMUDGE=1") {
				t.Errorf("%s env missing GIT_LFS_SKIP_SMUDGE=1", name)
			}
			for _, forbidden := range []string{"Authorization: Basic", "extraHeader", prTok, basic, envSecret} {
				if strings.Contains(envText, forbidden) {
					t.Errorf("%s env leaked %q", name, forbidden)
				}
			}
		}
	})

	t.Run("www.github.com sends extraHeader only to network commands and matching host", func(t *testing.T) {
		realGit, err := exec.LookPath("git")
		if err != nil {
			t.Skip(err)
		}
		bare, work := newRepo(t)
		gitOut(t, work, "config", "--unset-all", "url."+bare+".insteadOf")
		gitOut(t, work, "config", "url."+bare+".insteadOf", "https://www.github.com/own/r.git")
		gitOut(t, work, "remote", "set-url", "origin", "https://www.github.com/own/r.git")

		bin := t.TempDir()
		logPath := filepath.Join(t.TempDir(), "git-env.log")
		wrapper := "#!/bin/sh\n" +
			"skip=0\nsub=\"\"\n" +
			"for arg in \"$@\"; do\n" +
			"  if [ \"$skip\" -eq 1 ]; then skip=0; continue; fi\n" +
			"  case \"$arg\" in\n" +
			"    -C|-c|--git-dir|--work-tree) skip=1 ;;\n" +
			"    -*) ;;\n" +
			"    *) sub=\"$arg\"; break ;;\n" +
			"  esac\n" +
			"done\n" +
			"{\n" +
			"  echo \"===INVOCATION===\"\n" +
			"  echo \"SUBCMD=$sub\"\n" +
			"  env | grep '^GIT_CONFIG_' || true\n" +
			"} >> '" + logPath + "'\n" +
			"exec '" + realGit + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, "git"), []byte(wrapper), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

		_, newClient := newTokenFakeAPI(t, prTok)
		prURL, err := openVerifiedFixPR(context.Background(), filepath.Join(work, "app"), "main", prTok, plan, "Body", newClient, passingGateOpts())
		if err != nil || prURL != "https://new" {
			t.Fatalf("openFixPR returned url=%q err=%v", prURL, err)
		}

		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		var sawLSRemote, sawWWWHeader, sawWorktree, sawAdd bool
		for block := range strings.SplitSeq(string(raw), "===INVOCATION===\n") {
			block = strings.TrimSpace(block)
			if block == "" {
				continue
			}
			var sub string
			keys := map[string]string{}
			vals := map[string]string{}
			for line := range strings.SplitSeq(block, "\n") {
				switch {
				case strings.HasPrefix(line, "SUBCMD="):
					sub = strings.TrimPrefix(line, "SUBCMD=")
				case strings.HasPrefix(line, "GIT_CONFIG_KEY_"):
					idx, val, _ := strings.Cut(strings.TrimPrefix(line, "GIT_CONFIG_KEY_"), "=")
					keys[idx] = val
				case strings.HasPrefix(line, "GIT_CONFIG_VALUE_"):
					idx, val, _ := strings.Cut(strings.TrimPrefix(line, "GIT_CONFIG_VALUE_"), "=")
					vals[idx] = val
				}
			}
			switch sub {
			case "ls-remote":
				sawLSRemote = true
				for idx, k := range keys {
					if !strings.HasSuffix(k, ".extraHeader") {
						continue
					}
					if k != "http.https://www.github.com/.extraHeader" && k != "http.https://github.com/.extraHeader" {
						t.Errorf("ls-remote set unexpected extraHeader key %q", k)
					}
					if k == "http.https://www.github.com/.extraHeader" && vals[idx] == "Authorization: Basic "+basic {
						sawWWWHeader = true
					}
				}
			case "worktree":
				sawWorktree = true
				for _, k := range keys {
					if strings.Contains(strings.ToLower(k), "extraheader") {
						t.Errorf("worktree command received auth header key %q", k)
					}
				}
			case "add":
				sawAdd = true
				for _, k := range keys {
					if strings.Contains(strings.ToLower(k), "extraheader") {
						t.Errorf("add command received auth header key %q", k)
					}
				}
			}
		}
		if !sawLSRemote || !sawWorktree || !sawAdd {
			t.Fatalf("missing expected git invocations: ls-remote=%v worktree=%v add=%v", sawLSRemote, sawWorktree, sawAdd)
		}
		if !sawWWWHeader {
			t.Errorf("ls-remote did not send Authorization: Basic header for https://www.github.com/")
		}
	})
}

func TestF23_ClientTransportErrorScrubsToken(t *testing.T) {
	tok := "tok/a+b=c?d"
	escaped := url.QueryEscape(tok)
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + tok))

	c, err := New(Repo{GitHub, "github.com", "o", "r"}, tok)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial failed raw=" + tok + " esc=" + escaped + " b64=" + basic)
	})

	_, err = c.CreatePR(context.Background(), PR{Title: "T", Body: "B", Head: "h", Base: "main"})
	if err == nil {
		t.Fatal("expected transport error, got nil")
	}
	msg := err.Error()
	for label, secret := range map[string]string{"raw": tok, "escaped": escaped, "basic": basic} {
		if strings.Contains(msg, secret) {
			t.Errorf("CreatePR error leaked %s token form: %q", label, msg)
		}
	}
}

func TestF28_CommitAndUpgradeListSanitized(t *testing.T) {
	ups := []fix.Upgrade{{
		Ecosystem: "npm",
		Name:      "@scope/pkg",
		From:      "1.0.0",
		To:        "1.0.1",
		File:      "package-lock.json",
		Fixes:     []string{"CVE-1 #42 @team [evil](https://x)\nCloses #99"},
	}}

	title, msg := commitMessage(ups)
	list := upgradeList(ups)
	for name, text := range map[string]string{"title": title, "message": msg, "upgradeList": list} {
		for _, forbidden := range []string{"#42", "#99", "@team", "@scope", "[evil](", "\nCloses"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s contains raw %q: %q", name, forbidden, text)
			}
		}
	}
}

func TestF28_OpenFixPRAndCreatePRScopedByBase(t *testing.T) {
	t.Run("CreatePR scopes lookup by base branch", func(t *testing.T) {
		for provider, existing := range map[string]map[string]any{
			GitHub: {"html_url": "https://old", "head": map[string]any{"ref": "h"}, "base": map[string]any{"ref": "main"}},
			GitLab: {"web_url": "https://old", "source_branch": "h", "target_branch": "main", "source_project_id": 1, "target_project_id": 1},
		} {
			t.Run(provider, func(t *testing.T) {
				f := newFakeAPI(t, provider)
				f.prs = []map[string]any{existing}

				got, err := f.client(t).CreatePR(context.Background(), PR{Title: "T", Body: "B", Head: "h", Base: "release-1"})
				if err != nil || got != "https://new" {
					t.Fatalf("different base: got url=%q err=%v, want https://new", got, err)
				}
				if len(f.writes) != 1 || !strings.HasPrefix(f.writes[0], "POST ") {
					t.Fatalf("expected 1 POST for release-1, got %v", f.writes)
				}

				got, err = f.client(t).CreatePR(context.Background(), PR{Title: "T", Body: "B", Head: "h", Base: "main"})
				if err != nil || got != "https://old" {
					t.Fatalf("same base: got url=%q err=%v, want https://old", got, err)
				}
				if len(f.writes) != 1 {
					t.Fatalf("expected no extra POST for existing main PR, got %v", f.writes)
				}
			})
		}
	})

	t.Run("openFixPR uses distinct head branches for different bases", func(t *testing.T) {
		_, work := newRepo(t)
		gitOut(t, work, "branch", "release-1", "main")
		gitOut(t, work, "push", "-q", "origin", "release-1")

		api := newFakeAPI(t, GitHub)
		newClient := func(r Repo, tok string) (*Client, error) {
			c, err := New(r, tok)
			if err == nil {
				c.BaseURL = api.URL
			}
			return c, err
		}
		plan := fix.Plan{Upgrades: []fix.Upgrade{pin("django", "3.2", "3.2.13")}}
		dir := filepath.Join(work, "app")

		if url, err := openVerifiedFixPR(context.Background(), dir, "main", token, plan, "Body", newClient, passingGateOpts()); err != nil || url != "https://new" {
			t.Fatalf("main PR: url=%q err=%v", url, err)
		}
		if url, err := openVerifiedFixPR(context.Background(), dir, "release-1", token, plan, "Body", newClient, passingGateOpts()); err != nil || url != "https://new" {
			t.Fatalf("release-1 PR: url=%q err=%v", url, err)
		}
		if len(api.bodies) != 2 {
			t.Fatalf("expected 2 PR creations, got %d (%v)", len(api.bodies), api.bodies)
		}
		if api.bodies[0]["head"] == api.bodies[1]["head"] {
			t.Errorf("expected distinct head branches for main and release-1, both got %q", api.bodies[0]["head"])
		}
		if api.bodies[0]["base"] != "main" || api.bodies[1]["base"] != "release-1" {
			t.Errorf("unexpected bases: %v / %v", api.bodies[0]["base"], api.bodies[1]["base"])
		}
	})
}

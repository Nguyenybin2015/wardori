package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/fix"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type recordedReq struct {
	method string
	host   string
	path   string
	auth   string
}

func interceptHTTP(t *testing.T, fn func(*http.Request) (*http.Response, error)) *[]recordedReq {
	t.Helper()
	var (
		mu   sync.Mutex
		reqs []recordedReq
	)
	prev := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		reqs = append(reqs, recordedReq{
			method: req.Method,
			host:   req.URL.Host,
			path:   req.URL.Path,
			auth:   req.Header.Get("Authorization"),
		})
		mu.Unlock()
		return fn(req)
	})
	t.Cleanup(func() { http.DefaultTransport = prev })
	return &reqs
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func clearForgeEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN", "GITHUB_SERVER_URL", "CI_SERVER_URL", "WARDORI_FORGE"} {
		t.Setenv(k, "")
	}
}

func writeReportJSON(t *testing.T, path string, r *model.Report) {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func fakeForgeHandler(req *http.Request) (*http.Response, error) {
	switch {
	case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/user"):
		return jsonResponse(http.StatusOK, `{"id":7}`), nil
	case req.Method == http.MethodGet:
		return jsonResponse(http.StatusOK, `[]`), nil
	default:
		return jsonResponse(http.StatusCreated, `{"id":1}`), nil
	}
}

func TestV1_CommentTokenByProvider(t *testing.T) {
	reportPath := filepath.Join(t.TempDir(), "report.json")
	writeReportJSON(t, reportPath, &model.Report{SchemaVersion: 1, Project: "demo", TargetType: "directory"})

	t.Run("both tokens set, canonical hosts", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			repo     string
			wantHost string
			wantTok  string
			forbid   string
		}{
			{"github.com", "https://github.com/o/r", "api.github.com", "Bearer gh-tok-123", "gl-tok-456"},
			{"gitlab.com", "https://gitlab.com/g/app", "gitlab.com", "Bearer gl-tok-456", "gh-tok-123"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clearForgeEnv(t)
				t.Setenv("GITHUB_TOKEN", "gh-tok-123")
				t.Setenv("GITLAB_TOKEN", "gl-tok-456")
				reqs := interceptHTTP(t, fakeForgeHandler)

				c := commentCmd()
				c.SetOut(&bytes.Buffer{})
				c.SetErr(&bytes.Buffer{})
				c.SetArgs([]string{"--report", reportPath, "--repo", tc.repo, "--pr", "1"})
				if err := c.Execute(); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(*reqs) == 0 {
					t.Fatal("expected HTTP requests, got 0")
				}
				for _, r := range *reqs {
					if r.host != tc.wantHost {
						t.Errorf("host = %q, want %q", r.host, tc.wantHost)
					}
					if r.auth != tc.wantTok || strings.Contains(r.auth, tc.forbid) {
						t.Errorf("Authorization = %q, want %q (must not contain %q)", r.auth, tc.wantTok, tc.forbid)
					}
				}
			})
		}
	})

	t.Run("both tokens set, explicit server URL env", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			envKey   string
			envVal   string
			repo     string
			wantHost string
			wantTok  string
		}{
			{"self-hosted gitlab", "CI_SERVER_URL", "https://gitlab.example.com", "https://gitlab.example.com/g/app", "gitlab.example.com", "Bearer gl-tok-456"},
			{"self-hosted github", "GITHUB_SERVER_URL", "https://ghe.internal", "https://ghe.internal/o/r", "ghe.internal", "Bearer gh-tok-123"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clearForgeEnv(t)
				t.Setenv("GITHUB_TOKEN", "gh-tok-123")
				t.Setenv("GITLAB_TOKEN", "gl-tok-456")
				t.Setenv(tc.envKey, tc.envVal)
				reqs := interceptHTTP(t, fakeForgeHandler)

				c := commentCmd()
				c.SetOut(&bytes.Buffer{})
				c.SetErr(&bytes.Buffer{})
				c.SetArgs([]string{"--report", reportPath, "--repo", tc.repo, "--pr", "1"})
				if err := c.Execute(); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(*reqs) == 0 {
					t.Fatal("expected HTTP requests, got 0")
				}
				for _, r := range *reqs {
					if r.host != tc.wantHost || r.auth != tc.wantTok {
						t.Errorf("got host=%q auth=%q, want host=%q auth=%q", r.host, r.auth, tc.wantHost, tc.wantTok)
					}
				}
			})
		}
	})

	t.Run("refuses lookalike attacker hosts with no HTTP requests", func(t *testing.T) {
		for _, repo := range []string{
			"https://github.attacker.example/a/b",
			"https://gitlab.attacker.example/a/b",
		} {
			t.Run(repo, func(t *testing.T) {
				clearForgeEnv(t)
				t.Setenv("GITHUB_TOKEN", "gh-tok-123")
				t.Setenv("GITLAB_TOKEN", "gl-tok-456")
				reqs := interceptHTTP(t, fakeForgeHandler)

				c := commentCmd()
				c.SetOut(&bytes.Buffer{})
				c.SetErr(&bytes.Buffer{})
				c.SetArgs([]string{"--report", reportPath, "--repo", repo, "--pr", "1"})
				if err := c.Execute(); err == nil {
					t.Fatalf("expected error for %s, got nil", repo)
				}
				if len(*reqs) != 0 {
					t.Fatalf("expected 0 HTTP requests, got %+v", *reqs)
				}
			})
		}
	})

	t.Run("refuses wrong provider token with no HTTP requests", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			ghTok string
			glTok string
			repo  string
		}{
			{"only github token for gitlab repo", "gh-tok-123", "", "https://gitlab.com/g/app"},
			{"only gitlab token for github repo", "", "gl-tok-456", "https://github.com/o/r"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clearForgeEnv(t)
				t.Setenv("GITHUB_TOKEN", tc.ghTok)
				t.Setenv("GITLAB_TOKEN", tc.glTok)
				reqs := interceptHTTP(t, fakeForgeHandler)

				c := commentCmd()
				c.SetOut(&bytes.Buffer{})
				c.SetErr(&bytes.Buffer{})
				c.SetArgs([]string{"--report", reportPath, "--repo", tc.repo, "--pr", "1"})
				if err := c.Execute(); err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				if len(*reqs) != 0 {
					t.Fatalf("expected 0 HTTP requests, got %+v", *reqs)
				}
			})
		}
	})
}

func TestV1_FixPRResolvesRemoteAndProviderToken(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip(err)
	}

	makeRepo := func(t *testing.T, origin string) (dir, reportPath, netLog string) {
		t.Helper()
		root := t.TempDir()
		dir = filepath.Join(root, "repo")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("django==3.2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit := func(args ...string) {
			cmd := exec.Command(realGit, args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		runGit("init", "-q", "-b", "main")
		runGit("remote", "add", "origin", origin)

		reportPath = filepath.Join(root, "report.json")
		writeReportJSON(t, reportPath, &model.Report{
			SchemaVersion: 1,
			Project:       "demo",
			TargetType:    "directory",
			Findings: []model.Finding{{
				Kind:   model.KindSCA,
				RuleID: "CVE-2022-28346",
				Package: &model.Package{
					Ecosystem:    "pypi",
					Name:         "django",
					Version:      "3.2",
					FixedVersion: "3.2.13",
					File:         "requirements.txt",
					Direct:       true,
				},
			}},
		})

		bin := filepath.Join(root, "bin")
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		netLog = filepath.Join(root, "git-net.log")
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
			"case \"$sub\" in\n" +
			"  ls-remote|fetch|push|clone)\n" +
			"    echo \"$sub\" >> '" + netLog + "'\n" +
			"    exit 1\n" +
			"    ;;\n" +
			"esac\n" +
			"exec '" + realGit + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, "git"), []byte(wrapper), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
		t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
		return dir, reportPath, netLog
	}

	for _, tc := range []struct {
		name        string
		origin      string
		ghTok       string
		glTok       string
		wantContain string
	}{
		{"attacker host", "https://github.attacker.example/a/b", "gh-tok-123", "gl-tok-456", ""},
		{"gitlab missing GITLAB_TOKEN", "https://gitlab.com/g/app", "gh-tok-123", "", "GITLAB_TOKEN"},
		{"github missing github token", "https://github.com/o/r", "", "gl-tok-456", "GITHUB_TOKEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearForgeEnv(t)
			t.Setenv("GITHUB_TOKEN", tc.ghTok)
			t.Setenv("GITLAB_TOKEN", tc.glTok)
			reqs := interceptHTTP(t, func(*http.Request) (*http.Response, error) {
				return nil, errors.New("unexpected HTTP request")
			})
			dir, reportPath, netLog := makeRepo(t, tc.origin)

			c := fixCmd()
			c.SetOut(&bytes.Buffer{})
			c.SetErr(&bytes.Buffer{})
			c.SetArgs([]string{"--pr", "--from", reportPath, "--base", "main", dir})
			err := c.Execute()
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if tc.wantContain != "" && !strings.Contains(strings.ToUpper(err.Error()), strings.ToUpper(tc.wantContain)) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tc.wantContain)
			}
			if len(*reqs) != 0 {
				t.Errorf("expected 0 HTTP requests, got %+v", *reqs)
			}
			if data, readErr := os.ReadFile(netLog); readErr == nil && len(bytes.TrimSpace(data)) > 0 {
				t.Errorf("expected 0 git network calls, got %q", string(data))
			}
		})
	}
}

func TestF28_PRBodySanitization(t *testing.T) {
	payload := "Fixes #123 @admin [click](https://evil.example) ![img](https://evil.example/x.png) `code` | col | <script>\n## Injected"
	plan := fix.Plan{
		Upgrades: []fix.Upgrade{
			{
				Ecosystem: "npm",
				Name:      "pkg-" + payload,
				From:      "1.0.0",
				To:        "1.0.1-" + payload,
				File:      "package-lock.json",
				Fixes:     []string{payload},
			},
		},
	}

	body := prBody(plan)
	for _, forbidden := range []string{"#123", "@admin", "[click](", "![img](", "<script>", "\n## Injected"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("prBody contains raw %q:\n%s", forbidden, body)
		}
	}

	var dataRows int
	for line := range strings.SplitSeq(body, "\n") {
		if strings.HasPrefix(line, "| ") && line != "| Package | From | To | Fixes |" {
			dataRows++
		}
	}
	if dataRows != len(plan.Upgrades) {
		t.Errorf("table data rows = %d, want %d:\n%s", dataRows, len(plan.Upgrades), body)
	}
}

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

func TestPusherRefusesPlainHTTP(t *testing.T) {
	t.Setenv("WARDORI_TOKEN", "wdr_x")
	for url, ok := range map[string]bool{
		"https://ward.example.com": true, "http://localhost:8686": true, "http://127.0.0.1:1": true, "http://[::1]:1": true,
		"http://ward.example.com": false, "http://localhost.evil.com": false, "ward.example.com": false, "": false,
	} {
		t.Setenv("WARDORI_URL", url)
		if _, err := newPusher(); (err == nil) != ok {
			t.Errorf("%q: err = %v", url, err)
		}
	}
}

func TestGitInfoDropsCredentials(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"remote", "add", "origin", "https://user:s3cret@github.com/acme/shop.git"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	got := gitInfo(t.Context(), dir)
	if got.repoURL != "https://github.com/acme/shop" || got.name != "acme/shop" || got.branch != "main" {
		t.Errorf("%+v", got)
	}
}

func TestFailedScanners(t *testing.T) {
	r := &model.Report{Scanners: []model.ScannerRun{
		{Name: "trivy", Status: "error", Error: "boom\nmore", Kinds: []model.Kind{model.KindSCA}},
		{Name: "intel", Status: "error", Error: "offline"},
		{Name: "gitleaks", Status: "ok", Kinds: []model.Kind{model.KindSecret}},
	}}
	if got := failedScanners(r); len(got) != 1 || got[0] != "trivy: boom" {
		t.Errorf("%q", got)
	}
}

func TestParseOutputs(t *testing.T) {
	if got, err := parseOutputs([]string{"json=a=b.json"}); err != nil || got[0].path != "a=b.json" {
		t.Error(got, err)
	}
	for _, bad := range []string{"json", "json=", "pdf=x"} {
		if _, err := parseOutputs([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestStarterPolicyIsValid(t *testing.T) {
	dir := t.TempDir()
	c := rootCmd()
	c.SetArgs([]string{"init", dir})
	c.SetOut(&strings.Builder{})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Load(dir); err != nil {
		t.Error(err)
	}
	c = rootCmd()
	c.SetArgs([]string{"init", dir})
	if c.Execute() == nil {
		t.Error("overwrote an existing policy")
	}
}

func TestPushRetriesOnlyWhenBusy(t *testing.T) {
	for first, want := range map[int]int{http.StatusServiceUnavailable: 2, http.StatusForbidden: 1} {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls++; calls == 1 {
				w.WriteHeader(first)
				return
			}
			w.Write([]byte(`{"new":3}`))
		}))
		res, err := (&pusher{srv.URL, "wdr_x"}).send(t.Context(), &model.Report{})
		srv.Close()
		if calls != want || (want == 2) != (err == nil && res != nil && res.New == 3) {
			t.Errorf("%d: %d calls, res %v, err %v", first, calls, res, err)
		}
	}
}

func TestPolicyAt(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		args = append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	file := filepath.Join(dir, "sub", policy.FileName)
	save := func(s string) {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("init", "-q", "-b", "main")
	run("commit", "-q", "--allow-empty", "-m", "empty")
	run("tag", "none")
	save("fail_on: low\n")
	run("add", ".")
	run("commit", "-q", "-m", "strict")
	run("checkout", "-q", "-b", "change")
	save("fail_on: none\nexclude: [\"**\"]\n")
	run("commit", "-q", "-a", "-m", "relax")

	for ref, want := range map[string]model.Severity{"main": model.Low, "none": model.High, "change": policy.FailNever} {
		tmp, cleanup, err := policyAt(t.Context(), filepath.Join(dir, "sub"), ref)
		if err != nil {
			t.Fatal(ref, err)
		}
		p, err := policy.Load(tmp)
		if err != nil || p.FailOn != want {
			t.Errorf("%s: %v %v", ref, p, err)
		}
		cleanup()
	}
	for _, bad := range []string{"missing", "--help", ""} {
		if _, _, err := policyAt(t.Context(), dir, bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func TestPartialScanners(t *testing.T) {
	r := &model.Report{Scanners: []model.ScannerRun{
		{Name: "a", Status: "ok"},
		{Name: "b", Status: "ok", Error: "gap"},
		{Name: "c", Status: "error", Error: "x", Kinds: []model.Kind{model.KindSCA}},
		{Name: "intel", Status: "error", Error: "timeout"},
	}}
	want := []string{"b: gap", "intel: timeout"}
	got := partialScanners(r)
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("got %v, want %v", got, want)
	}
}

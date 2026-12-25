package reach

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV4DeepEnvIsolationAndRedaction(t *testing.T) {
	const (
		wardoriToken = "wdr_secret_token_value"
		githubToken  = "ghp_R7kQ2mXz9LpVb4NcT8wYh3JdFs6GaE1uKo5i"
		dbURL        = "postgres://u:secretpass@db/wardori"
		compilePass  = "hunter2hunter2"
	)
	envDump := filepath.Join(t.TempDir(), "env.txt")
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		"env > " + envDump + "\n" +
		"echo 'build failed: password=" + compilePass + " token=" + githubToken + "' >&2\n" +
		"exit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "govulncheck"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	t.Setenv("WARDORI_TOKEN", wardoriToken)
	t.Setenv("GITHUB_TOKEN", githubToken)
	t.Setenv("WARDORI_DATABASE_URL", dbURL)
	t.Setenv("CGO_ENABLED", "1")
	t.Setenv("GOTOOLCHAIN", "auto")
	t.Setenv("GOWORK", "on")

	dir := writeTree(t, map[string]string{
		"go.mod":  "module example.com/app\nrequire example.com/lib v1.0.0\n",
		"main.go": "package main\nimport _ \"example.com/lib\"\n",
	})
	fs := []model.Finding{finding("go", "example.com/lib", "go.mod", true)}
	err := Analyze(context.Background(), dir, nil, fs, true)
	if err == nil {
		t.Fatal("expected govulncheck failure error, got nil")
	}

	rawEnv, readErr := os.ReadFile(envDump)
	if readErr != nil {
		t.Fatalf("read dumped env: %v", readErr)
	}
	env := map[string]string{}
	for line := range strings.Lines(string(rawEnv)) {
		k, v, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		if ok {
			env[k] = v
		}
	}

	for _, secretKey := range []string{"WARDORI_TOKEN", "GITHUB_TOKEN", "WARDORI_DATABASE_URL"} {
		if _, leaked := env[secretKey]; leaked {
			t.Errorf("govulncheck inherited secret env %s", secretKey)
		}
	}
	for key, want := range map[string]string{
		"CGO_ENABLED": "0",
		"GOTOOLCHAIN": "local",
		"GOWORK":      "off",
	} {
		if got := env[key]; got != want {
			t.Errorf("govulncheck env %s = %q, want %q", key, got, want)
		}
	}
	for _, secret := range []string{compilePass, githubToken} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("govulncheck error leaked secret %q: %s", secret, err.Error())
		}
	}
}

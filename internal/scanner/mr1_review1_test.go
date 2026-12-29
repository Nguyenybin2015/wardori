package scanner

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV7ReviewDockerfileEnvRedact(t *testing.T) {
	for _, tc := range []struct {
		name   string
		in     string
		secret string
	}{
		{
			name:   "base64 value with equals padding",
			in:     "ENV API_TOKEN dG9rZW4xMjM0NTY=",
			secret: "dG9rZW4xMjM0NTY=",
		},
		{
			name:   "double quoted value shorter than 20 chars",
			in:     `ENV DB_PASSWORD "mytopsecret123"`,
			secret: "mytopsecret123",
		},
		{
			name:   "single quoted value shorter than 20 chars",
			in:     "ENV DB_PASSWORD 'mytopsecret123'",
			secret: "mytopsecret123",
		},
	} {
		t.Run("secret/"+tc.name, func(t *testing.T) {
			out := redact(tc.in)
			if strings.Contains(out, tc.secret) || !strings.Contains(out, mask) {
				t.Errorf("redact(%q) = %q, want secret %q masked with %q", tc.in, out, tc.secret, mask)
			}
		})
	}

	for _, in := range []string{
		"ENV PATH /usr/local/bin",
		"ENV APP_ENV production",
		`ENV GREETING "hello world"`,
		"ENV GREETING 'hello world'",
		"ENV FLAGS foo=bar",
	} {
		t.Run("non-secret/"+in, func(t *testing.T) {
			if out := redact(in); out != in {
				t.Errorf("redact(%q) = %q, want unchanged", in, out)
			}
		})
	}
}

func TestV8ReviewCoverPartialExcludeUnreadableDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX chmod read denial not supported on Windows")
	}
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	dir := write(t, t.TempDir(), map[string]string{"pgdata/secret": "x", "other/x": "y"})
	pgdata := filepath.Join(dir, "pgdata")
	if err := os.Chmod(pgdata, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(pgdata, 0o700) })

	for _, pat := range []string{"pgdata/*", "pgdata/x"} {
		t.Run("partial exclude "+pat, func(t *testing.T) {
			c, err := Cover(context.Background(), Options{Target: dir, Exclude: []string{pat}})
			if err != nil {
				t.Fatalf("Cover error: %v", err)
			}
			if !slices.Contains(c.Unreadable, "pgdata") {
				t.Errorf("expected pgdata in Unreadable for exclude %q, got Unreadable=%v", pat, c.Unreadable)
			}
			if run := c.Run([]model.Kind{model.KindSCA}); run.Status != statusError {
				t.Errorf("expected coverage run status %q for exclude %q, got %+v", statusError, pat, run)
			}
		})
	}

	for _, pat := range []string{"pgdata/", "pgdata/**"} {
		t.Run("full exclude "+pat, func(t *testing.T) {
			c, err := Cover(context.Background(), Options{Target: dir, Exclude: []string{pat}})
			if err != nil {
				t.Fatalf("Cover error: %v", err)
			}
			if len(c.Unreadable) != 0 {
				t.Errorf("expected excluded unreadable dir to be ignored for exclude %q, got Unreadable=%v", pat, c.Unreadable)
			}
			if run := c.Run([]model.Kind{model.KindSCA}); run.Status != statusOK {
				t.Errorf("expected coverage run status %q for exclude %q, got %+v", statusOK, pat, run)
			}
		})
	}
}

func TestV26ReviewOpengrepUnparsableWithGlobalWarn(t *testing.T) {
	j := testJob(TargetDirectory)
	r := &opengrepReport{
		Errors: []opengrepError{{
			Path:    "",
			Level:   "warn",
			Message: "rule warning",
		}},
	}
	if err := j.opengrepErrors(r, output{code: 3, stderr: "parse failure"}); err == nil {
		t.Fatalf("expected opengrepErrors to return error when exit code is 3 with no file errors and only global warn, got nil (note=%q)", j.note)
	}
}

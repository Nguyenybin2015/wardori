package scanner

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV7Review3DockerfileEnvContinuationsAndTruncatedBackslash(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      string
		secrets []string
	}{
		{
			name:    "dockerfile env line continuation with value",
			in:      "ENV DB_PASSWORD mysecret \\\n  continuedsecret",
			secrets: []string{"mysecret", "continuedsecret"},
		},
		{
			name:    "dockerfile env line continuation only",
			in:      "ENV DB_PASSWORD \\\n  continuedsecret",
			secrets: []string{"continuedsecret"},
		},
		{
			name:    "dockerfile env multiline quoted value",
			in:      "ENV DB_PASSWORD \"line1\nline2\"",
			secrets: []string{"line1", "line2"},
		},
		{
			name:    "dockerfile env space then equals multi word",
			in:      "ENV DB_PASSWORD =abc123 xyz",
			secrets: []string{"abc123", "xyz"},
		},
		{
			name:    "dockerfile env space then equals single word",
			in:      "ENV DB_PASSWORD =abc",
			secrets: []string{"abc"},
		},
		{
			name:    "truncated double triple quote trailing backslash",
			in:      "SECRET_KEY = \"\"\"mytopsecret123\\",
			secrets: []string{"mytopsecret123"},
		},
		{
			name:    "truncated single triple quote trailing backslash",
			in:      "SECRET_KEY = '''mytopsecret123\\",
			secrets: []string{"mytopsecret123"},
		},
	} {
		t.Run("redact/"+tc.name, func(t *testing.T) {
			out := redact(tc.in)
			if !strings.Contains(out, mask) {
				t.Errorf("redact(%q) = %q, want %q", tc.in, out, mask)
			}
			for _, secret := range tc.secrets {
				if strings.Contains(out, secret) {
					t.Errorf("redact(%q) = %q, leaked %q", tc.in, out, secret)
				}
			}
		})
	}

	t.Run("redactLiterals/truncated triple quote trailing backslash", func(t *testing.T) {
		const secret = "mytopsecret123"
		in := "f(\"\"\"mytopsecret123\\"
		out := redactLiterals(in)
		if strings.Contains(out, secret) || !strings.Contains(out, mask) {
			t.Errorf("redactLiterals(%q) = %q, want %q masked with %q", in, out, secret, mask)
		}
	})

	t.Run("control/non-secret env line continuation", func(t *testing.T) {
		in := "ENV APP_NAME my \\\n  cool app"
		if out := redact(in); out != in {
			t.Errorf("redact(%q) = %q, want unchanged", in, out)
		}
	})

	t.Run("control/empty env keeps next instruction", func(t *testing.T) {
		in := "ENV DB_PASSWORD   \nRUN echo ok"
		if out := redact(in); !strings.Contains(out, "RUN echo ok") {
			t.Errorf("redact(%q) = %q, want %q intact", in, out, "RUN echo ok")
		}
	})
}

func TestV8Review3CoverNestedUnreadableAndDoubleStarStar(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}

	kinds := []model.Kind{model.KindSCA}

	setupNested := func(t *testing.T) string {
		t.Helper()
		dir := write(t, t.TempDir(), map[string]string{"data/pgdata/secret": "x", "other/x": "y"})
		dataDir := filepath.Join(dir, "data")
		pgdata := filepath.Join(dataDir, "pgdata")
		if err := os.Chmod(dataDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(pgdata, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(pgdata, 0o700) })
		return dir
	}

	for _, exclude := range []string{"data/", "data/**"} {
		t.Run("nested excluded/"+exclude, func(t *testing.T) {
			dir := setupNested(t)
			c, err := Cover(context.Background(), Options{Target: dir, Exclude: []string{exclude}})
			if err != nil {
				t.Fatalf("Cover error: %v", err)
			}
			if len(c.Unreadable) != 0 {
				t.Errorf("expected no Unreadable for exclude %q, got Unreadable=%v", exclude, c.Unreadable)
			}
			if run := c.Run(kinds); run.Status != statusOK {
				t.Errorf("expected coverage run status %q for exclude %q, got %+v", statusOK, exclude, run)
			}
		})
	}

	t.Run("double star star/pgdata/**/**", func(t *testing.T) {
		dir := write(t, t.TempDir(), map[string]string{"pgdata/secret": "x", "other/x": "y"})
		pgdata := filepath.Join(dir, "pgdata")
		if err := os.Chmod(pgdata, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(pgdata, 0o700) })

		c, err := Cover(context.Background(), Options{Target: dir, Exclude: []string{"pgdata/**/**"}})
		if err != nil {
			t.Fatalf("Cover error: %v", err)
		}
		if len(c.Unreadable) != 0 {
			t.Errorf("expected no Unreadable for exclude %q, got Unreadable=%v", "pgdata/**/**", c.Unreadable)
		}
		if run := c.Run(kinds); run.Status != statusOK {
			t.Errorf("expected coverage run status %q for exclude %q, got %+v", statusOK, "pgdata/**/**", run)
		}
	})

	t.Run("control/nested single star still unreadable", func(t *testing.T) {
		dir := setupNested(t)
		c, err := Cover(context.Background(), Options{Target: dir, Exclude: []string{"data/*"}})
		if err != nil {
			t.Fatalf("Cover error: %v", err)
		}
		if !slices.Contains(c.Unreadable, "data/pgdata") {
			t.Errorf("expected data/pgdata in Unreadable for exclude %q, got Unreadable=%v", "data/*", c.Unreadable)
		}
		if run := c.Run(kinds); run.Status != statusError {
			t.Errorf("expected coverage run status %q for exclude %q, got %+v", statusError, "data/*", run)
		}
	})
}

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

func TestRedactRawStringTripleInLiteralAndEnvContinuationSpace(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      string
		secrets []string
	}{
		{
			name:    "csharp raw string four quotes",
			in:      `var password = """"prefix """ mytopsecret123"""";`,
			secrets: []string{"mytopsecret123"},
		},
		{
			name:    "csharp raw string five quotes",
			in:      `var password = """""prefix """" mytopsecret123""""";`,
			secrets: []string{"mytopsecret123"},
		},
		{
			name:    "csharp raw string truncated",
			in:      `var password = """"prefix """ mytopsecret123`,
			secrets: []string{"mytopsecret123"},
		},
		{
			name:    "triple quote inside single quoted string",
			in:      "note = '\"\"\"'\npassword = \"\"\"mytopsecret123\"\"\"",
			secrets: []string{"mytopsecret123"},
		},
		{
			name:    "dockerfile env continuation blank after backslash",
			in:      "ENV DB_PASSWORD firstsecret \\ \ncontinuedsecret",
			secrets: []string{"firstsecret", "continuedsecret"},
		},
		{
			name:    "dockerfile env continuation tab after backslash",
			in:      "ENV DB_PASSWORD firstsecret \\\t\ncontinuedsecret",
			secrets: []string{"firstsecret", "continuedsecret"},
		},
		{
			name:    "dockerfile env second continuation blank after backslash",
			in:      "ENV DB_PASSWORD firstsecret \\\n  secondsecret \\  \n  continuedsecret",
			secrets: []string{"firstsecret", "secondsecret", "continuedsecret"},
		},
	} {
		for _, fn := range []struct {
			name string
			f    func(string) string
		}{{"redact", redact}, {"redactLiterals", redactLiterals}} {
			t.Run(fn.name+"/"+tc.name, func(t *testing.T) {
				out := fn.f(tc.in)
				if !strings.Contains(out, mask) {
					t.Errorf("%s(%q) = %q, want %q", fn.name, tc.in, out, mask)
				}
				for _, secret := range tc.secrets {
					if strings.Contains(out, secret) {
						t.Errorf("%s(%q) = %q, leaked %q", fn.name, tc.in, out, secret)
					}
				}
			})
		}
	}

	for _, in := range []string{
		`var note = """"hello """ world"""";`,
		"ENV APP_NAME my \\ \n  cool app",
	} {
		t.Run("control/"+in, func(t *testing.T) {
			if out := redact(in); out != in {
				t.Errorf("redact(%q) = %q, want unchanged", in, out)
			}
		})
	}
}

func TestV8Review3CoverNestedUnreadableAndDoubleStarStar(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX chmod read denial not supported on Windows")
	}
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

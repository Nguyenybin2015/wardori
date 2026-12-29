package scanner

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV7Review2DockerfileEnvAndTruncatedTriple(t *testing.T) {
	t.Run("redact/dockerfile env multi-word", func(t *testing.T) {
		const prefix = "ENV DB_PASSWORD"
		in := prefix + " my secret passphrase"
		out := redact(in)
		if !strings.HasPrefix(out, prefix) {
			t.Fatalf("redact(%q) = %q, want prefix %q preserved", in, out, prefix)
		}
		val := strings.TrimPrefix(out, prefix)
		if !strings.Contains(val, mask) {
			t.Errorf("redact(%q) = %q, want value part %q to contain %q", in, out, val, mask)
		}
		for _, tok := range []string{"my", "secret", "passphrase"} {
			if strings.Contains(val, tok) {
				t.Errorf("redact(%q) = %q, leaked %q in value part %q", in, out, tok, val)
			}
		}
	})

	for _, tc := range []struct {
		name    string
		in      string
		secrets []string
	}{
		{
			name:    "dockerfile env two tokens",
			in:      "ENV DB_PASSWORD hunter2 secretpass",
			secrets: []string{"hunter2", "secretpass"},
		},
		{
			name:    "dockerfile env triple quote",
			in:      "ENV DB_PASSWORD \"\"\"\nmytopsecret123\n\"\"\"",
			secrets: []string{"mytopsecret123"},
		},
		{
			name:    "dockerfile env verbatim quote",
			in:      "ENV DB_PASSWORD @\"\nmytopsecret123\n\"",
			secrets: []string{"mytopsecret123"},
		},
		{
			name:    "csharp raw interpolated triple quote",
			in:      "var password = $\"\"\"\nmytopsecret123\n\"\"\";",
			secrets: []string{"mytopsecret123"},
		},
		{
			name:    "truncated triple quote assignment",
			in:      "SECRET_KEY = \"\"\"\nmytopsecret123",
			secrets: []string{"mytopsecret123"},
		},
		{
			name:    "truncated verbatim quote assignment",
			in:      "var password = @\"\nmytopsecret123",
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

	t.Run("redactLiterals/truncated triple quote", func(t *testing.T) {
		const secret = "mytopsecret123"
		in := "f(\"\"\"\n" + secret
		out := redactLiterals(in)
		if strings.Contains(out, secret) || !strings.Contains(out, mask) {
			t.Errorf("redactLiterals(%q) = %q, want %q masked with %q", in, out, secret, mask)
		}
	})

	for _, in := range []string{
		"ENV APP_NAME my cool app",
		`ENV NOTE "hello world"`,
	} {
		t.Run("control/"+in, func(t *testing.T) {
			if out := redact(in); out != in {
				t.Errorf("redact(%q) = %q, want unchanged", in, out)
			}
		})
	}
}

func TestV8Review2BareDirExcludeStillUnreadable(t *testing.T) {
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

	c, err := Cover(context.Background(), Options{Target: dir, Exclude: []string{"pgdata"}})
	if err != nil {
		t.Fatalf("Cover error: %v", err)
	}
	if !slices.Contains(c.Unreadable, "pgdata") {
		t.Errorf("expected pgdata in Unreadable for bare exclude %q, got Unreadable=%v", "pgdata", c.Unreadable)
	}
	if run := c.Run([]model.Kind{model.KindSCA}); run.Status != statusError {
		t.Errorf("expected coverage run status %q for bare exclude %q, got %+v", statusError, "pgdata", run)
	}
}

func TestV10Review2OnlyLicenseChecksUnlockedManifests(t *testing.T) {
	dir := write(t, t.TempDir(), map[string]string{
		"package.json": `{"name":"app","dependencies":{"lodash":"^4.17.21"}}`,
	})
	c, err := Cover(context.Background(), Options{
		Target: dir,
		Kinds:  map[model.Kind]bool{model.KindLicense: true},
	})
	if err != nil {
		t.Fatalf("Cover error: %v", err)
	}
	if !slices.Contains(c.Unlocked, "package.json") {
		t.Fatalf("expected package.json in Unlocked with only KindLicense, got Unlocked=%v", c.Unlocked)
	}
}

func TestV3Review2GitleaksIgnoreFIFOAndOversized(t *testing.T) {
	t.Run("fifo is rejected without hanging", func(t *testing.T) {
		dir := t.TempDir()
		createFIFO(t, filepath.Join(dir, ".gitleaksignore"))
		done := make(chan error, 1)
		go func() {
			done <- checkGitleaksIgnore(dir)
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected FIFO .gitleaksignore to be rejected, got nil")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("checkGitleaksIgnore hung on FIFO .gitleaksignore")
		}
	})

	t.Run("oversized regular file is rejected", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, ".gitleaksignore")
		if err := os.WriteFile(p, bytes.Repeat([]byte("a"), maxGitleaksIgnore+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkGitleaksIgnore(dir); err == nil {
			t.Fatalf("expected .gitleaksignore of size %d to be rejected, got nil", maxGitleaksIgnore+1)
		}
	})

	t.Run("directory is rejected", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, ".gitleaksignore"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := checkGitleaksIgnore(dir); err == nil {
			t.Fatal("expected directory .gitleaksignore to be rejected, got nil")
		}
	})
}

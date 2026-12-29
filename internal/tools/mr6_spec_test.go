package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
)

func TestV22_InstallVerifiesCachedBinaryChecksum(t *testing.T) {
	files := map[string][]byte{
		"/plain":       []byte("program"),
		"/tool.tar.gz": archive(t, map[string]string{"README": "x", "bin/demo": "program"}),
	}
	var failHTTP atomic.Bool
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if failHTTP.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		data, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	demo := func(path string) Tool {
		h := sha256.Sum256(files[path])
		return Tool{
			Name:    "demo",
			Version: "1",
			Assets: map[string]Asset{
				runtime.GOOS + "/" + runtime.GOARCH: {
					URL:    srv.URL + path,
					SHA256: hex.EncodeToString(h[:]),
				},
			},
		}
	}

	assertProgram := func(t *testing.T, path string) {
		t.Helper()
		st, err := os.Lstat(path)
		if err != nil {
			t.Errorf("Lstat(%s): %v", path, err)
			return
		}
		if !st.Mode().IsRegular() {
			t.Errorf("%s is not a regular file: mode=%v", path, st.Mode())
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o755 {
			t.Errorf("%s perm = %o, want 755", path, st.Mode().Perm())
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != "program" {
			t.Errorf("%s content = %q, err = %v; want %q", path, got, err, "program")
		}
	}

	t.Run("raw_binary", func(t *testing.T) {
		failHTTP.Store(false)
		t.Setenv("WARDORI_HOME", t.TempDir())
		tool := demo("/plain")
		ctx := context.Background()

		// 1. First install downloads and writes demo (0755); second hits cache with 0 HTTP requests.
		if err := Install(ctx, tool); err != nil {
			t.Fatalf("first Install: %v", err)
		}
		assertProgram(t, tool.path())
		before := hits.Load()
		if err := Install(ctx, tool); err != nil {
			t.Errorf("second Install: %v", err)
		}
		if got := hits.Load(); got != before {
			t.Errorf("second Install made %d HTTP requests, want 0", got-before)
		}

		// 2. Tamper with demo; Install must detect mismatch, re-download, verify SHA-256, and restore.
		if err := os.WriteFile(tool.path(), []byte("evil"), 0o755); err != nil {
			t.Fatal(err)
		}
		before = hits.Load()
		if err := Install(ctx, tool); err != nil {
			t.Errorf("Install after tamper: %v", err)
		}
		if got := hits.Load(); got <= before {
			t.Errorf("Install after tamper made %d HTTP requests, want > 0", got-before)
		}
		assertProgram(t, tool.path())

		// 3. Tamper with demo while HTTP returns 500; Install must fail and remove demo.
		if err := os.WriteFile(tool.path(), []byte("evil"), 0o755); err != nil {
			t.Fatal(err)
		}
		failHTTP.Store(true)
		if err := Install(ctx, tool); err == nil {
			t.Errorf("Install with tampered binary and HTTP 500 succeeded, want error")
		}
		if _, err := os.Lstat(tool.path()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("tampered binary still present after failed Install: Lstat err = %v, want fs.ErrNotExist", err)
		}

		// 4. Replace demo with a symlink to outside; Install must replace symlink with regular file and leave outside untouched.
		t.Run("symlink_replaced", func(t *testing.T) {
			failHTTP.Store(false)
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(tool.path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(tool.path()), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, tool.path()); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("symlink creation unavailable on Windows: %v", err)
				}
				t.Fatal(err)
			}
			if err := Install(ctx, tool); err != nil {
				t.Errorf("Install over symlink: %v", err)
			}
			assertProgram(t, tool.path())
			if got, err := os.ReadFile(outside); err != nil || string(got) != "keep" {
				t.Errorf("outside file = %q, err = %v; want %q", got, err, "keep")
			}
		})
	})

	t.Run("tar_gz_archive", func(t *testing.T) {
		failHTTP.Store(false)
		t.Setenv("WARDORI_HOME", t.TempDir())
		tool := demo("/tool.tar.gz")
		archiveCache := filepath.Join(filepath.Dir(tool.path()), tool.Name+".tar.gz")
		ctx := context.Background()

		// 1. First install downloads and writes demo (0755); second hits cache with 0 HTTP requests.
		if err := Install(ctx, tool); err != nil {
			t.Fatalf("first Install: %v", err)
		}
		assertProgram(t, tool.path())
		before := hits.Load()
		if err := Install(ctx, tool); err != nil {
			t.Errorf("second Install: %v", err)
		}
		if got := hits.Load(); got != before {
			t.Errorf("second Install made %d HTTP requests, want 0", got-before)
		}

		// 2. Tamper with demo while cached archive remains valid; Install must restore "program".
		if err := os.WriteFile(tool.path(), []byte("evil"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := Install(ctx, tool); err != nil {
			t.Errorf("Install after binary tamper: %v", err)
		}
		assertProgram(t, tool.path())

		// 3. Tamper with both cached archive and demo; Install must detect mismatch, re-download, verify SHA-256, and restore.
		if err := os.WriteFile(archiveCache, []byte("evil"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tool.path(), []byte("evil"), 0o755); err != nil {
			t.Fatal(err)
		}
		before = hits.Load()
		if err := Install(ctx, tool); err != nil {
			t.Errorf("Install after archive+binary tamper: %v", err)
		}
		if got := hits.Load(); got <= before {
			t.Errorf("Install after archive+binary tamper made %d HTTP requests, want > 0", got-before)
		}
		assertProgram(t, tool.path())

		// 4. Remove cached archive (if any) and tamper with demo while HTTP returns 500; Install must fail and remove demo.
		if err := os.Remove(archiveCache); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.WriteFile(tool.path(), []byte("evil"), 0o755); err != nil {
			t.Fatal(err)
		}
		failHTTP.Store(true)
		if err := Install(ctx, tool); err == nil {
			t.Errorf("Install with tampered binary, missing archive cache, and HTTP 500 succeeded, want error")
		}
		if _, err := os.Lstat(tool.path()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("tampered binary still present after failed Install: Lstat err = %v, want fs.ErrNotExist", err)
		}
	})
}

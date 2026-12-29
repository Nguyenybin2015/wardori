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
	"time"
)

func TestV22_InstallFixesBinaryPermissions(t *testing.T) {
	files := map[string][]byte{
		"/plain":       []byte("program"),
		"/tool.tar.gz": archive(t, map[string]string{"README": "x", "bin/demo": "program"}),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "raw_binary", path: "/plain"},
		{name: "tar_gz_archive", path: "/tool.tar.gz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("WARDORI_HOME", t.TempDir())
			tool := demo(tc.path)
			ctx := context.Background()

			if err := Install(ctx, tool); err != nil {
				t.Fatalf("initial Install: %v", err)
			}
			assertProgram(t, tool.path())

			if runtime.GOOS != "windows" {
				for _, mode := range []os.FileMode{0o644, 0o777} {
					if err := os.Chmod(tool.path(), mode); err != nil {
						t.Fatalf("Chmod(%o): %v", mode, err)
					}
					if err := Install(ctx, tool); err != nil {
						t.Errorf("Install after Chmod(%o): %v", mode, err)
					}
					assertProgram(t, tool.path())
				}
			}
		})
	}
}

func TestV22_InstallRejectsArchiveSymlinkAndFIFO(t *testing.T) {
	files := map[string][]byte{
		"/tool.tar.gz": archive(t, map[string]string{"README": "x", "bin/demo": "program"}),
	}
	var failHTTP atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	h := sha256.Sum256(files["/tool.tar.gz"])
	tool := Tool{
		Name:    "demo",
		Version: "1",
		Assets: map[string]Asset{
			runtime.GOOS + "/" + runtime.GOARCH: {
				URL:    srv.URL + "/tool.tar.gz",
				SHA256: hex.EncodeToString(h[:]),
			},
		},
	}

	installWithTimeout := func(t *testing.T, timeout time.Duration) (error, bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- Install(ctx, tool)
		}()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case err := <-done:
			return err, false
		case <-timer.C:
			return nil, true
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

	t.Setenv("WARDORI_HOME", t.TempDir())
	if err := Install(context.Background(), tool); err != nil {
		t.Fatalf("initial Install: %v", err)
	}
	assertProgram(t, tool.path())

	// 1. Replace cached archive with symlink to another valid archive containing "evil".
	evilArchive := filepath.Join(t.TempDir(), "evil.tar.gz")
	if err := os.WriteFile(evilArchive, archive(t, map[string]string{"bin/demo": "evil"}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(tool.archivePath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Symlink(evilArchive, tool.archivePath()); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on Windows: %v", err)
		}
		t.Fatal(err)
	}
	if err := os.Remove(tool.path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	failHTTP.Store(true)
	err, timedOut := installWithTimeout(t, 3*time.Second)
	if timedOut {
		t.Fatalf("Install with archive symlink timed out after 3s")
	}
	if err == nil {
		t.Errorf("Install with archive symlink and HTTP 500 succeeded, want error")
	}
	if _, err := os.Lstat(tool.path()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("tool binary exists after symlink archive failure: Lstat err = %v, want fs.ErrNotExist", err)
	}

	// 2. Replace cached archive with a FIFO and remove tool binary while HTTP returns 500.
	t.Run("fifo", func(t *testing.T) {
		if err := os.Remove(tool.archivePath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		createFIFO(t, tool.archivePath())
		if err := os.Remove(tool.path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		err, timedOut := installWithTimeout(t, 3*time.Second)
		if timedOut {
			t.Fatalf("Install with archive FIFO timed out after 3s")
		}
		if err == nil {
			t.Errorf("Install with archive FIFO and HTTP 500 succeeded, want error")
		}
		if _, err := os.Lstat(tool.path()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("tool binary exists after FIFO archive failure: Lstat err = %v, want fs.ErrNotExist", err)
		}

		// 3. With HTTP healthy and cached archive replaced by a FIFO, Install must replace/remove FIFO and reinstall "program" (0755).
		if err := os.Remove(tool.archivePath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		createFIFO(t, tool.archivePath())
		failHTTP.Store(false)
		err, timedOut = installWithTimeout(t, 3*time.Second)
		if timedOut {
			t.Fatalf("Install recovering from archive FIFO timed out after 3s")
		}
		if err != nil {
			t.Errorf("Install recovering from archive FIFO: %v", err)
		}
		if st, err := os.Lstat(tool.archivePath()); err == nil && !st.Mode().IsRegular() {
			t.Errorf("archive path after FIFO recovery is not a regular file: mode=%v", st.Mode())
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Lstat(%s): %v", tool.archivePath(), err)
		}
		assertProgram(t, tool.path())
	})
}

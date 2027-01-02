package tools

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestManifest(t *testing.T) {
	sum := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, tool := range All() {
		if tool.Version == "" || tool.License == "" || !strings.HasPrefix(tool.Source, "https://github.com/") {
			t.Errorf("%s: incomplete entry", tool.Name)
		}
		for _, platform := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"} {
			a, ok := tool.Assets[platform]
			if !ok {
				t.Errorf("%s: no build for %s", tool.Name, platform)
				continue
			}
			if !strings.HasPrefix(a.URL, tool.Source+"/releases/download/v"+tool.Version+"/") || !sum.MatchString(a.SHA256) {
				t.Errorf("%s %s: bad asset %+v", tool.Name, platform, a)
			}
		}
	}
}

func archive(t *testing.T, files map[string]string) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	for name, content := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(w.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestInstall(t *testing.T) {
	files := map[string][]byte{
		"/plain":        []byte("program"),
		"/tool.tar.gz":  archive(t, map[string]string{"README": "x", "bin/demo": "program"}),
		"/other.tar.gz": archive(t, map[string]string{"../../escape": "x"}),
	}
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if files[r.URL.Path] == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(files[r.URL.Path])
	}))
	defer srv.Close()
	demo := func(path, sum string) Tool {
		if sum == "" {
			h := sha256.Sum256(files[path])
			sum = hex.EncodeToString(h[:])
		}
		return Tool{Name: "demo", Version: "1", Assets: map[string]Asset{runtime.GOOS + "/" + runtime.GOARCH: {srv.URL + path, sum}}}
	}

	for _, path := range []string{"/plain", "/tool.tar.gz"} {
		t.Setenv("WARDORI_HOME", t.TempDir())
		tool := demo(path, "")
		if err := Install(context.Background(), tool); err != nil {
			t.Fatal(path, err)
		}
		got, err := os.ReadFile(tool.path())
		if err != nil || string(got) != "program" {
			t.Errorf("%s: %q %v", path, got, err)
		}
		if st, err := os.Stat(tool.path()); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o755) {
			t.Errorf("%s: %v %v", path, st, err)
		}
		before := hits
		if err := Install(context.Background(), tool); err != nil || hits != before {
			t.Errorf("%s: installed tool was downloaded again (%v)", path, err)
		}
	}

	for name, tool := range map[string]Tool{
		"checksum mismatch": demo("/plain", strings.Repeat("0", 64)),
		"404":               demo("/missing", ""),
		"not found in":      demo("/other.tar.gz", ""),
		"no build for":      {Name: "demo", Version: "1"},
	} {
		home := t.TempDir()
		t.Setenv("WARDORI_HOME", home)
		if err := Install(context.Background(), tool); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
		// Nothing may stay behind that Find or a later run could pick up.
		if left, _ := filepath.Glob(filepath.Join(home, "tools", "*", "*")); len(left) > 0 {
			t.Errorf("%s left %v", name, left)
		}
	}
}

func TestFind(t *testing.T) {
	t.Setenv("WARDORI_HOME", t.TempDir())
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	if _, _, err := Find("trivy"); !errors.Is(err, ErrNotInstalled) {
		t.Error(err)
	}
	onPath := filepath.Join(bin, binaryName("trivy", runtime.GOOS))
	if err := os.WriteFile(onPath, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if p, pinned, err := Find("trivy"); p != onPath || pinned || err != nil {
		t.Error(p, pinned, err)
	}
	for _, tool := range All() {
		if tool.Name != "trivy" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(tool.path()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tool.path(), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		// A file that is not the pinned one is neither run nor replaced from PATH.
		if p, _, err := Find("trivy"); p != "" || !errors.Is(err, ErrIntegrity) {
			t.Error(p, err)
		}
	}
}

func zipArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestBinaryNameAndArchiveKind(t *testing.T) {
	if got := binaryName("trivy", "windows"); got != "trivy.exe" {
		t.Errorf("binaryName(trivy, windows) = %q, want trivy.exe", got)
	}
	if got := binaryName("trivy.exe", "windows"); got != "trivy.exe" {
		t.Errorf("binaryName(trivy.exe, windows) = %q, want trivy.exe", got)
	}
	if got := binaryName("trivy", "linux"); got != "trivy" {
		t.Errorf("binaryName(trivy, linux) = %q, want trivy", got)
	}
	for raw, want := range map[string]string{
		"https://example.com/tool.tar.gz":      "tar.gz",
		"https://example.com/tool.tgz?v=1":     "tar.gz",
		"https://example.com/tool.zip":         "zip",
		"https://example.com/tool.ZIP#frag":    "zip",
		"https://example.com/tool_windows.exe": "",
	} {
		if got := archiveKind(raw); got != want {
			t.Errorf("archiveKind(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestInstallZipAndCompanionDLLs(t *testing.T) {
	zipData := zipArchive(t, map[string]string{
		"README.md":           "docs",
		"bin/opengrep":        "bin-unix",
		"libzstd-1.dll":       "dll-zstd",
		"libwinpthread-1.dll": "dll-pthread",
		"../../evil.dll":      "evil",
	})
	badZip := zipArchive(t, map[string]string{
		"../../escape": "evil",
	})
	var failHTTP bool
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if failHTTP {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/opengrep.zip":
			_, _ = w.Write(zipData)
		case "/bad.zip":
			_, _ = w.Write(badZip)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	makeTool := func(urlPath string, data []byte) Tool {
		h := sha256.Sum256(data)
		return Tool{
			Name:    "opengrep",
			Version: "1",
			Assets: map[string]Asset{
				runtime.GOOS + "/" + runtime.GOARCH: {
					URL:    srv.URL + urlPath,
					SHA256: hex.EncodeToString(h[:]),
				},
			},
		}
	}

	// Verify zip-slip entry without matching binary fails cleanly and leaves nothing behind.
	t.Run("zip_slip_rejected", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("WARDORI_HOME", home)
		tool := makeTool("/bad.zip", badZip)
		if err := Install(context.Background(), tool); err == nil || !strings.Contains(err.Error(), "not found in archive") {
			t.Fatalf("expected not found error, got: %v", err)
		}
		if left, _ := filepath.Glob(filepath.Join(home, "tools", "*", "*")); len(left) > 0 {
			t.Fatalf("left unexpected files: %v", left)
		}
	})

	// Test zip entry matching for Windows .exe + companion DLLs directly.
	t.Run("windows_zip_entries_case_insensitive_exe_and_dlls", func(t *testing.T) {
		winZip := zipArchive(t, map[string]string{
			"Opengrep.exe":          "win-exe",
			"sub/libzstd-1.dll":     "dll-zstd",
			"../outside.dll":        "escape",
			"nested\\libgmp-10.dll": "dll-gmp",
		})
		zr, err := zip.NewReader(bytes.NewReader(winZip), int64(len(winZip)))
		if err != nil {
			t.Fatal(err)
		}
		exe, dlls, err := zipToolEntries(zr, "opengrep.exe")
		if err != nil {
			t.Fatalf("zipToolEntries failed: %v", err)
		}
		if exe.Name != "Opengrep.exe" {
			t.Errorf("exe.Name = %q, want Opengrep.exe", exe.Name)
		}
		if len(dlls) != 2 {
			t.Errorf("got %d DLLs, want 2 (evil path skipped)", len(dlls))
		}
	})

	// Adapt binary content inside zip for the current OS so Install extracts it.
	if runtime.GOOS == "windows" {
		zipData = zipArchive(t, map[string]string{
			"README.md":           "docs",
			"opengrep.exe":        "bin-win",
			"libzstd-1.dll":       "dll-zstd",
			"libwinpthread-1.dll": "dll-pthread",
			"../../evil.dll":      "evil",
		})
	}
	wantBin := "bin-unix"
	if runtime.GOOS == "windows" {
		wantBin = "bin-win"
	}

	home := t.TempDir()
	t.Setenv("WARDORI_HOME", home)
	tool := makeTool("/opengrep.zip", zipData)
	dir := filepath.Dir(tool.path())

	// 1. Initial install extracts binary + companion DLLs and caches .zip.
	if err := Install(context.Background(), tool); err != nil {
		t.Fatalf("initial zip Install failed: %v", err)
	}
	if !strings.HasSuffix(tool.archivePath(), ".zip") {
		t.Fatalf("archivePath() = %q, want .zip suffix", tool.archivePath())
	}
	assertContents := func() {
		t.Helper()
		if got, err := os.ReadFile(tool.path()); err != nil || string(got) != wantBin {
			t.Errorf("binary = %q, err = %v; want %q", got, err, wantBin)
		}
		for name, want := range map[string]string{"libzstd-1.dll": "dll-zstd", "libwinpthread-1.dll": "dll-pthread"} {
			if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != want {
				t.Errorf("%s = %q, err = %v; want %q", name, got, err, want)
			}
		}
		if _, err := os.Stat(filepath.Join(dir, "evil.dll")); err == nil {
			t.Errorf("zip-slip evil.dll must not be extracted")
		}
	}
	assertContents()

	// 2. Cache hit makes zero HTTP requests.
	before := hits
	if err := Install(context.Background(), tool); err != nil {
		t.Fatalf("cached zip Install failed: %v", err)
	}
	if hits != before {
		t.Errorf("cached zip Install made %d HTTP requests, want 0", hits-before)
	}

	// 3. Tampered binary is repaired from cached .zip without downloading.
	if err := os.WriteFile(tool.path(), []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	before = hits
	if err := Install(context.Background(), tool); err != nil {
		t.Fatalf("repair binary from zip failed: %v", err)
	}
	if hits != before {
		t.Errorf("binary repair made %d HTTP requests, want 0", hits-before)
	}
	assertContents()

	// 4. Tampered companion DLL is repaired from cached .zip without downloading.
	if err := os.WriteFile(filepath.Join(dir, "libzstd-1.dll"), []byte("evil-dll"), 0o644); err != nil {
		t.Fatal(err)
	}
	before = hits
	if err := Install(context.Background(), tool); err != nil {
		t.Fatalf("repair DLL from zip failed: %v", err)
	}
	if hits != before {
		t.Errorf("DLL repair made %d HTTP requests, want 0", hits-before)
	}
	assertContents()

	// 5. Tampered .zip with HTTP 500 fails closed and removes binary and DLLs.
	if err := os.WriteFile(tool.archivePath(), []byte("corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	failHTTP = true
	if err := Install(context.Background(), tool); err == nil {
		t.Fatalf("expected error for tampered zip when HTTP fails")
	}
	for _, p := range []string{tool.path(), tool.archivePath(), filepath.Join(dir, "libzstd-1.dll"), filepath.Join(dir, "libwinpthread-1.dll")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s should be removed on fail-closed error, got err=%v", p, err)
		}
	}
}

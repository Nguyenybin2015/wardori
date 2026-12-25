package tools

import (
	"archive/tar"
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
		for _, platform := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"} {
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
		if st, err := os.Stat(tool.path()); err != nil || st.Mode().Perm() != 0o755 {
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
	onPath := filepath.Join(bin, "trivy")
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
		if p, pinned, err := Find("trivy"); p != tool.path() || !pinned || err != nil {
			t.Error(p, pinned, err)
		}
	}
}

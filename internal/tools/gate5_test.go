package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func sumOf(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func served(t *testing.T, body []byte) (url string, hits *int) {
	t.Helper()
	hits = new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*hits++
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, hits
}

func demoTool(url, sum string) Tool {
	return Tool{Name: "demo", Version: "1", Assets: map[string]Asset{runtime.GOOS + "/" + runtime.GOARCH: {url, sum}}}
}

func TestInstallRefusesWithoutAPinnedChecksum(t *testing.T) {
	url, hits := served(t, []byte("program"))
	good := sumOf([]byte("program"))
	for name, sum := range map[string]string{
		"empty": "", "short": good[:63], "not hex": strings.Repeat("z", 64), "upper case": strings.ToUpper(good),
	} {
		t.Setenv("WARDORI_HOME", t.TempDir())
		err := Install(context.Background(), demoTool(url+"/demo", sum))
		if !errors.Is(err, ErrNoChecksum) {
			t.Errorf("%s: err = %v, want ErrNoChecksum", name, err)
		}
	}
	if *hits != 0 {
		t.Errorf("downloaded %d times without a checksum to compare with", *hits)
	}
}

func TestInstallArchiveChecksumMismatchLeavesNothing(t *testing.T) {
	url, _ := served(t, archive(t, map[string]string{"demo": "program"}))
	home := t.TempDir()
	t.Setenv("WARDORI_HOME", home)
	err := Install(context.Background(), demoTool(url+"/demo.tar.gz", strings.Repeat("0", 64)))
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("err = %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(home, "tools", "*", "*")); len(left) > 0 {
		t.Errorf("left %v", left)
	}
}

func TestVerifyReportsIntegrityAndChangesNothing(t *testing.T) {
	bin := binaryName("demo", runtime.GOOS)
	pack := archive(t, map[string]string{bin: "program"})
	for name, body := range map[string][]byte{"/demo": []byte("program"), "/demo.tar.gz": pack} {
		t.Setenv("WARDORI_HOME", t.TempDir())
		url, _ := served(t, body)
		tool := demoTool(url+name, sumOf(body))
		if err := Verify(tool); !errors.Is(err, ErrNotInstalled) {
			t.Errorf("%s before install: %v", name, err)
		}
		if err := Install(context.Background(), tool); err != nil {
			t.Fatal(name, err)
		}
		if err := Verify(tool); err != nil {
			t.Errorf("%s after install: %v", name, err)
		}
		if err := os.WriteFile(tool.path(), []byte("tampered"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := Verify(tool); !errors.Is(err, ErrIntegrity) {
			t.Errorf("%s tampered: %v", name, err)
		}
		if got, _ := os.ReadFile(tool.path()); string(got) != "tampered" {
			t.Errorf("%s: Verify changed the file to %q", name, got)
		}
		if err := Verify(demoTool(url+name, "")); !errors.Is(err, ErrNoChecksum) {
			t.Errorf("%s without checksum: %v", name, err)
		}
	}
}

func TestVerifyDetectsAChangedArchive(t *testing.T) {
	pack := archive(t, map[string]string{binaryName("demo", runtime.GOOS): "program"})
	url, _ := served(t, pack)
	t.Setenv("WARDORI_HOME", t.TempDir())
	tool := demoTool(url+"/demo.tar.gz", sumOf(pack))
	if err := Install(context.Background(), tool); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tool.archivePath(), []byte("swapped"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Verify(tool); !errors.Is(err, ErrIntegrity) {
		t.Errorf("err = %v", err)
	}
}

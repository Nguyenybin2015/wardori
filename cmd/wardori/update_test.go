package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeTestTarGz(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name:     name,
		Mode:     0o755,
		Size:     int64(len(payload)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUpdateHelpers(t *testing.T) {
	if !validReleaseTag("v0.2.0") || !validReleaseTag("v1.0.0-rc.1") {
		t.Fatal("expected valid release tags")
	}
	if validReleaseTag("0.2.0") || validReleaseTag("v0.2.0/../evil") {
		t.Fatal("expected invalid release tags to be rejected")
	}
	if !isHomebrewPath("/opt/homebrew/Cellar/wardori/0.2.0/bin/wardori") {
		t.Fatal("expected Homebrew path to be detected")
	}
	if isHomebrewPath("/Users/dev/.local/bin/wardori") {
		t.Fatal("did not expect ~/.local/bin to be detected as Homebrew")
	}
}

func TestInstallReleaseVerifiedAndTampered(t *testing.T) {
	goodPayload := []byte("#!/bin/sh\necho wardori-new\n")
	archive := makeTestTarGz(t, "wardori", goodPayload)
	sum := sha256.Sum256(archive)
	checksumTxt := fmt.Sprintf("%s  wardori_darwin_arm64.tar.gz\n", hex.EncodeToString(sum[:]))

	tampered := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/download/v0.3.0/checksums.txt":
			_, _ = w.Write([]byte(checksumTxt))
		case "/releases/download/v0.3.0/wardori_darwin_arm64.tar.gz":
			if tampered {
				_, _ = w.Write([]byte("corrupted"))
				return
			}
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	uc := &updateClient{
		httpClient: srv.Client(),
		apiBase:    srv.URL,
		webBase:    srv.URL,
		goos:       "darwin",
		goarch:     "arm64",
	}

	dest := filepath.Join(t.TempDir(), "wardori")
	if err := os.WriteFile(dest, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Verified install succeeds and replaces binary atomically.
	if err := uc.installRelease(context.Background(), "v0.3.0", dest); err != nil {
		t.Fatalf("installRelease failed: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, goodPayload) {
		t.Fatalf("unexpected binary contents: %q", got)
	}

	// Tampered archive is rejected before touching dest.
	tampered = true
	err = uc.installRelease(context.Background(), "v0.3.0", dest)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got: %v", err)
	}
}

// Package tools locates and installs the pinned third-party scanners.
package tools

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

//go:embed manifest.json
var manifestJSON []byte

type Asset struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type Tool struct {
	Name     string           `json:"name"`
	Version  string           `json:"version"`
	License  string           `json:"license"`
	Source   string           `json:"source"`
	Optional bool             `json:"optional"`
	Assets   map[string]Asset `json:"assets"`
}

var ErrNotInstalled = errors.New("not installed")

func All() []Tool {
	var ts []Tool
	if err := json.Unmarshal(manifestJSON, &ts); err != nil {
		panic("corrupt embedded tool manifest: " + err.Error())
	}
	return ts
}

// Dir is where pinned tools live. WARDORI_HOME overrides the default.
func Dir() string {
	if h := os.Getenv("WARDORI_HOME"); h != "" {
		return filepath.Join(h, "tools")
	}
	base, err := os.UserHomeDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, ".local", "share", "wardori", "tools")
}

func (t Tool) path() string {
	return filepath.Join(Dir(), t.Name+"-"+t.Version, t.Name)
}

// Find returns the pinned binary, falling back to PATH.
func Find(name string) (path string, pinned bool, err error) {
	for _, t := range All() {
		if t.Name == name {
			if st, e := os.Stat(t.path()); e == nil && st.Mode().IsRegular() {
				return t.path(), true, nil
			}
		}
	}
	if p, e := exec.LookPath(name); e == nil {
		return p, false, nil
	}
	return "", false, fmt.Errorf("%s: %w (run `wardori tools install`)", name, ErrNotInstalled)
}

// Install downloads one tool and verifies its checksum before it is made executable.
func Install(ctx context.Context, t Tool) error {
	if _, err := os.Stat(t.path()); err == nil {
		return nil
	}
	a, ok := t.Assets[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return fmt.Errorf("%s has no build for %s/%s", t.Name, runtime.GOOS, runtime.GOARCH)
	}
	dir := filepath.Dir(t.path())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", t.Name, resp.Status)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), resp.Body); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.SHA256 {
		return fmt.Errorf("%s: checksum mismatch (want %s, got %s)", t.Name, a.SHA256, got)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var src io.Reader = tmp
	if filepath.Ext(a.URL) == ".gz" {
		if src, err = binaryFromTar(tmp, t.Name); err != nil {
			return err
		}
	}
	out, err := os.CreateTemp(dir, ".bin-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	if _, err := io.Copy(out, src); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Chmod(out.Name(), 0o755); err != nil {
		return err
	}
	return os.Rename(out.Name(), t.path())
}

func binaryFromTar(r io.Reader, name string) (io.Reader, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("%s not found in archive: %w", name, err)
		}
		if h.Typeflag == tar.TypeReg && filepath.Base(h.Name) == name {
			return tr, nil
		}
	}
}

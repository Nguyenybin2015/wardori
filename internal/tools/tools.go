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
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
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

func (t Tool) archivePath() string {
	return filepath.Join(filepath.Dir(t.path()), t.Name+".tar.gz")
}

func openRegularRead(p string) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", p)
	}
	return f, info, nil
}

func sha256Reader(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func verifyAndRepair(t Tool, a Asset, dir string) bool {
	if filepath.Ext(a.URL) != ".gz" {
		bf, info, err := openRegularRead(t.path())
		if err != nil {
			return false
		}
		defer bf.Close()
		sum, err := sha256Reader(bf)
		if err != nil || sum != a.SHA256 {
			return false
		}
		if info.Mode().Perm() != 0o755 {
			if err := bf.Chmod(0o755); err != nil {
				return false
			}
		}
		return true
	}

	// Open the cached archive once (no symlink following, non-blocking) so
	// verification, comparison and extraction all read the same file descriptor.
	af, _, err := openRegularRead(t.archivePath())
	if err != nil {
		return false
	}
	defer af.Close()
	archSum, err := sha256Reader(af)
	if err != nil || archSum != a.SHA256 {
		return false
	}
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		return false
	}
	src, err := binaryFromTar(af, t.Name)
	if err != nil {
		return false
	}
	wantBinSum, err := sha256Reader(src)
	if err == nil {
		bf, info, berr := openRegularRead(t.path())
		if berr == nil {
			gotBinSum, serr := sha256Reader(bf)
			if serr == nil && gotBinSum == wantBinSum {
				if info.Mode().Perm() != 0o755 {
					err = bf.Chmod(0o755)
					bf.Close()
					if err == nil {
						return true
					}
				} else {
					bf.Close()
					return true
				}
			} else {
				bf.Close()
			}
		}
	}
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		return false
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}
	return extractTo(dir, t.path(), t.Name, af) == nil
}

func extractTo(dir, dst, name string, r io.Reader) error {
	src, err := binaryFromTar(r, name)
	if err != nil {
		return err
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
	return os.Rename(out.Name(), dst)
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
// Cached binaries (and cached archives for .gz tools) are verified against the
// pinned SHA-256 before reuse; tampered entries are removed before re-downloading.
func Install(ctx context.Context, t Tool) error {
	a, ok := t.Assets[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return fmt.Errorf("%s has no build for %s/%s", t.Name, runtime.GOOS, runtime.GOARCH)
	}
	dir := filepath.Dir(t.path())
	if verifyAndRepair(t, a, dir) {
		return nil
	}
	// Fail closed: remove untrusted cached artifacts before trying to re-download.
	if err := os.Remove(t.path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	isArchive := filepath.Ext(a.URL) == ".gz"
	if isArchive {
		if err := os.Remove(t.archivePath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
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
	if isArchive {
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
	if isArchive {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		archTmp, err := os.CreateTemp(dir, ".archive-*")
		if err != nil {
			return err
		}
		defer os.Remove(archTmp.Name())
		if _, err := io.Copy(archTmp, tmp); err != nil {
			archTmp.Close()
			return err
		}
		if err := archTmp.Close(); err != nil {
			return err
		}
		if err := os.Chmod(archTmp.Name(), 0o644); err != nil {
			return err
		}
		if err := os.Rename(archTmp.Name(), t.archivePath()); err != nil {
			return err
		}
	}
	if err := os.Rename(out.Name(), t.path()); err != nil {
		if isArchive {
			_ = os.Remove(t.archivePath())
		}
		return err
	}
	return nil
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

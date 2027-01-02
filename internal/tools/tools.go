// Package tools locates and installs the pinned third-party scanners.
package tools

import (
	"archive/tar"
	"archive/zip"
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
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

//go:embed manifest.json
var manifestJSON []byte

const maxExtractedFile = 512 << 20 // 512 MiB cap per extracted binary or DLL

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

var (
	ErrNotInstalled = errors.New("not installed")
	// ErrNoChecksum means that there is nothing to compare a download with.
	ErrNoChecksum = errors.New("no pinned SHA-256 checksum")
	// ErrIntegrity means that an installed file is not the pinned one.
	ErrIntegrity = errors.New("integrity check failed")
	ErrNoBuild   = errors.New("no build for this platform")
	// ErrUnpinned means that only an unchecked copy on PATH is there.
	ErrUnpinned = errors.New("no pinned install")
)

var validSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// asset returns the download for this platform, which has to have a checksum.
func (t Tool) asset() (Asset, error) {
	a, ok := t.Assets[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return a, fmt.Errorf("%s has %w (%s/%s)", t.Name, ErrNoBuild, runtime.GOOS, runtime.GOARCH)
	}
	if !validSHA256.MatchString(a.SHA256) {
		return a, fmt.Errorf("%s: %w", t.Name, ErrNoChecksum)
	}
	return a, nil
}

// Verify reports whether the installed copy of t still matches its pinned
// SHA-256. It changes nothing.
func Verify(t Tool) error {
	a, err := t.asset()
	if err != nil {
		return err
	}
	if _, err := os.Lstat(t.path()); errors.Is(err, fs.ErrNotExist) {
		managed, err := t.managed()
		switch {
		case err != nil:
			return fmt.Errorf("%s: %w", t.Name, err)
		case managed:
			return fmt.Errorf("%s: %w: %s is missing", t.Name, ErrIntegrity, t.path())
		}
		return fmt.Errorf("%s: %w", t.Name, ErrNotInstalled)
	}
	if !verifyInstalled(t, a, filepath.Dir(t.path()), false) {
		return fmt.Errorf("%s: %w: %s is not the pinned %s", t.Name, ErrIntegrity, t.path(), t.Version)
	}
	return nil
}

func All() []Tool {
	var ts []Tool
	if err := json.Unmarshal(manifestJSON, &ts); err != nil {
		panic("corrupt embedded tool manifest: " + err.Error())
	}
	return ts
}

// ManifestDigests returns a map of "name@version" to pinned lowercase hex
// SHA-256 from the embedded tool manifest for the current platform (or a
// deterministic digest over all platform assets when none matches).
func ManifestDigests() map[string]string {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	out := make(map[string]string)
	for _, t := range All() {
		key := t.Name + "@" + t.Version
		if a, ok := t.Assets[platform]; ok && a.SHA256 != "" {
			out[key] = strings.ToLower(a.SHA256)
			continue
		}
		platforms := make([]string, 0, len(t.Assets))
		for p := range t.Assets {
			platforms = append(platforms, p)
		}
		slices.Sort(platforms)
		h := sha256.New()
		for _, p := range platforms {
			h.Write([]byte(p))
			h.Write([]byte{0})
			h.Write([]byte(strings.ToLower(t.Assets[p].SHA256)))
			h.Write([]byte{'\n'})
		}
		out[key] = hex.EncodeToString(h.Sum(nil))
	}
	return out
}

// Dir is where pinned tools live. WARDORI_HOME overrides the default.
func Dir() string {
	if h := os.Getenv("WARDORI_HOME"); h != "" {
		return filepath.Join(h, "tools")
	}
	if runtime.GOOS == "windows" {
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			return filepath.Join(local, "wardori", "tools")
		}
	}
	base, err := os.UserHomeDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, ".local", "share", "wardori", "tools")
}

func binaryName(name, goos string) string {
	if goos == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		return name + ".exe"
	}
	return name
}

func archiveKind(rawURL string) string {
	clean, _, _ := strings.Cut(strings.ToLower(rawURL), "?")
	clean, _, _ = strings.Cut(clean, "#")
	switch {
	case strings.HasSuffix(clean, ".tar.gz"), strings.HasSuffix(clean, ".tgz"):
		return "tar.gz"
	case strings.HasSuffix(clean, ".zip"):
		return "zip"
	default:
		return ""
	}
}

func (t Tool) binName() string {
	return binaryName(t.Name, runtime.GOOS)
}

func (t Tool) path() string {
	return filepath.Join(Dir(), t.Name+"-"+t.Version, t.binName())
}

// recordPath marks that t was installed here. It is outside the version
// directory, so it outlives a deleted one, and it names no version, so that a
// new pinned version does not open the way to PATH.
func (t Tool) recordPath() string {
	return filepath.Join(Dir(), t.Name+".installed")
}

func (t Tool) record() error {
	return os.WriteFile(t.recordPath(), []byte(t.Version+"\n"), 0o644)
}

// managed reports whether t has ever been installed here. A version directory
// counts without a record: an earlier release or a broken install left it.
func (t Tool) managed() (bool, error) {
	for _, p := range []string{t.recordPath(), filepath.Dir(t.path())} {
		switch _, err := os.Lstat(p); {
		case err == nil:
			return true, nil
		case !errors.Is(err, fs.ErrNotExist):
			return false, err
		}
	}
	return false, nil
}

func (t Tool) archivePath() string {
	dir := filepath.Dir(t.path())
	if a, ok := t.Assets[runtime.GOOS+"/"+runtime.GOARCH]; ok && archiveKind(a.URL) == "zip" {
		return filepath.Join(dir, t.Name+".zip")
	}
	return filepath.Join(dir, t.Name+".tar.gz")
}

func ensureExecutable(f *os.File, info fs.FileInfo) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if info.Mode().Perm() != 0o755 {
		return f.Chmod(0o755)
	}
	return nil
}

func chmodExecutable(p string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return os.Chmod(p, 0o755)
}

func chmodFile(p string, mode fs.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return os.Chmod(p, mode)
}

func sha256Reader(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// executable checks the mode of an open binary and, with repair, corrects it.
func executable(f *os.File, info fs.FileInfo, repair bool) bool {
	if repair {
		return ensureExecutable(f, info) == nil
	}
	return runtime.GOOS == "windows" || info.Mode().Perm() == 0o755
}

// verifyInstalled reports whether the installed files match the pinned
// checksum. With repair, files that can be restored from a verified archive are.
func verifyInstalled(t Tool, a Asset, dir string, repair bool) bool {
	kind := archiveKind(a.URL)
	if kind == "" {
		bf, info, err := openRegularRead(t.path())
		if err != nil {
			return false
		}
		defer bf.Close()
		sum, err := sha256Reader(bf)
		if err != nil || sum != a.SHA256 {
			return false
		}
		return executable(bf, info, repair)
	}

	// Open the cached archive once (no symlink following, non-blocking) so
	// verification, comparison and extraction all read the same file descriptor.
	af, archInfo, err := openRegularRead(t.archivePath())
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

	if kind == "zip" {
		zr, err := zip.NewReader(af, archInfo.Size())
		if err != nil {
			return false
		}
		exe, dlls, err := zipToolEntries(zr, t.binName())
		if err != nil {
			return false
		}
		allOK := verifyZipEntry(t.path(), exe, true, repair)
		for _, dll := range dlls {
			if !allOK {
				break
			}
			dllName, ok := safeZipBaseName(dll.Name)
			if !ok || !verifyZipEntry(filepath.Join(dir, dllName), dll, false, repair) {
				allOK = false
				break
			}
		}
		if allOK || !repair {
			return allOK
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return false
		}
		return extractZipFiles(dir, t.path(), exe, dlls) == nil
	}

	src, err := binaryFromTar(af, t.binName())
	if err != nil {
		return false
	}
	wantBinSum, err := sha256Reader(src)
	if err == nil {
		bf, info, berr := openRegularRead(t.path())
		if berr == nil {
			gotBinSum, serr := sha256Reader(bf)
			if serr == nil && gotBinSum == wantBinSum {
				ok := executable(bf, info, repair)
				bf.Close()
				if ok {
					return true
				}
			} else {
				bf.Close()
			}
		}
	}
	if !repair {
		return false
	}
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		return false
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}
	return extractTo(dir, t.path(), t.binName(), af) == nil
}

func verifyZipEntry(dst string, zf *zip.File, exec, repair bool) bool {
	rc, err := zf.Open()
	if err != nil {
		return false
	}
	defer rc.Close()
	wantSum, err := sha256Limited(rc, maxExtractedFile)
	if err != nil {
		return false
	}
	bf, info, err := openRegularRead(dst)
	if err != nil {
		return false
	}
	defer bf.Close()
	gotSum, err := sha256Reader(bf)
	if err != nil || gotSum != wantSum {
		return false
	}
	if exec {
		return executable(bf, info, repair)
	}
	return true
}

func sha256Limited(r io.Reader, limit int64) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, limit+1))
	if err != nil {
		return "", err
	}
	if n > limit {
		return "", fmt.Errorf("archive entry exceeds %d bytes", limit)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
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
	if err := copyLimited(out, src, maxExtractedFile); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := chmodExecutable(out.Name()); err != nil {
		return err
	}
	return os.Rename(out.Name(), dst)
}

func safeZipBaseName(entryName string) (string, bool) {
	slash := strings.ReplaceAll(entryName, "\\", "/")
	clean := path.Clean(slash)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") {
		return "", false
	}
	base := filepath.Base(clean)
	if base == "." || base == ".." || !filepath.IsLocal(base) {
		return "", false
	}
	return base, true
}

func zipToolEntries(zr *zip.Reader, binName string) (exe *zip.File, dlls []*zip.File, err error) {
	caseInsensitive := strings.HasSuffix(strings.ToLower(binName), ".exe")
	seenDLL := map[string]bool{}
	for _, zf := range zr.File {
		if !zf.Mode().IsRegular() {
			continue
		}
		base, ok := safeZipBaseName(zf.Name)
		if !ok {
			continue
		}
		if exe == nil && (base == binName || (caseInsensitive && strings.EqualFold(base, binName))) {
			exe = zf
			continue
		}
		if strings.ToLower(filepath.Ext(base)) == ".dll" {
			key := strings.ToLower(base)
			if seenDLL[key] {
				return nil, nil, fmt.Errorf("duplicate DLL %s in archive", base)
			}
			seenDLL[key] = true
			dlls = append(dlls, zf)
		}
	}
	if exe == nil {
		return nil, nil, fmt.Errorf("%s not found in archive", binName)
	}
	return exe, dlls, nil
}

func copyLimited(dst io.Writer, src io.Reader, limit int64) error {
	n, err := io.Copy(dst, io.LimitReader(src, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("archive entry exceeds %d bytes", limit)
	}
	return nil
}

func writeZipEntryTemp(dir, pattern string, zf *zip.File, mode fs.FileMode, exec bool) (string, error) {
	rc, err := zf.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	out, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	tmpName := out.Name()
	cleanup := func() {
		_ = out.Close()
		_ = os.Remove(tmpName)
	}
	if err := copyLimited(out, rc, maxExtractedFile); err != nil {
		cleanup()
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if exec {
		err = chmodExecutable(tmpName)
	} else {
		err = chmodFile(tmpName, mode)
	}
	if err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return tmpName, nil
}

func extractZipFiles(dir, binDst string, exe *zip.File, dlls []*zip.File) error {
	type stagedFile struct {
		tmp string
		dst string
	}
	var staged []stagedFile
	defer func() {
		for _, sf := range staged {
			_ = os.Remove(sf.tmp)
		}
	}()

	binTmp, err := writeZipEntryTemp(dir, ".bin-*", exe, 0o755, true)
	if err != nil {
		return err
	}
	staged = append(staged, stagedFile{tmp: binTmp, dst: binDst})

	for _, dll := range dlls {
		base, ok := safeZipBaseName(dll.Name)
		if !ok {
			return fmt.Errorf("unsafe DLL path %q in archive", dll.Name)
		}
		tmpName, err := writeZipEntryTemp(dir, ".dll-*", dll, 0o644, false)
		if err != nil {
			return err
		}
		staged = append(staged, stagedFile{tmp: tmpName, dst: filepath.Join(dir, base)})
	}

	// Move companion DLLs into place first, then the executable last.
	for _, sf := range staged[1:] {
		if err := os.Rename(sf.tmp, sf.dst); err != nil {
			return err
		}
	}
	return os.Rename(staged[0].tmp, staged[0].dst)
}

func removeDLLs(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if strings.ToLower(filepath.Ext(e.Name())) == ".dll" {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// Find returns the pinned binary, checked against its SHA-256, or else the one
// on PATH. PATH is used only for a scanner that was never installed here: a
// damaged or changed install is an error. With WARDORI_STRICT_TOOLS=1 the
// scanners in the manifest never come from PATH.
func Find(name string) (path string, pinned bool, err error) {
	return find(All(), name)
}

func find(ts []Tool, name string) (string, bool, error) {
	var strict bool
	for _, t := range ts {
		if t.Name != name {
			continue
		}
		managed, err := t.managed()
		if err != nil {
			return "", false, fmt.Errorf("%s: %w", name, err)
		}
		if managed {
			if err := Verify(t); err != nil {
				fix := "wardori tools install"
				if t.Optional {
					fix += " --all"
				}
				return "", false, fmt.Errorf("%w (run `%s`)", err, fix)
			}
			return t.path(), true, nil
		}
		switch v := os.Getenv("WARDORI_STRICT_TOOLS"); v {
		case "", "0", "false":
		default:
			strict = true
		}
	}
	p, err := exec.LookPath(name)
	switch {
	case err != nil:
		return "", false, fmt.Errorf("%s: %w (run `wardori tools install`)", name, ErrNotInstalled)
	case strict:
		return "", false, fmt.Errorf("%s: %w: WARDORI_STRICT_TOOLS is set, so %s is not used (run `wardori tools install`)", name, ErrUnpinned, p)
	}
	return p, false, nil
}

// Install downloads one tool and verifies its checksum before it is made executable.
// Cached binaries (and cached archives for .tar.gz/.zip tools) are verified against the
// pinned SHA-256 before reuse; tampered entries are removed before re-downloading.
func Install(ctx context.Context, t Tool) error {
	if err := install(ctx, t); err != nil {
		return err
	}
	return t.record()
}

func install(ctx context.Context, t Tool) error {
	a, err := t.asset()
	if err != nil {
		return err
	}
	dir := filepath.Dir(t.path())
	if verifyInstalled(t, a, dir, true) {
		return nil
	}
	kind := archiveKind(a.URL)
	isArchive := kind != ""
	// Fail closed: remove untrusted cached artifacts before trying to re-download.
	if err := os.Remove(t.path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if isArchive {
		if err := os.Remove(t.archivePath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if kind == "zip" {
		if err := removeDLLs(dir); err != nil {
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
	tmpName := tmp.Name()
	tmpClosed := false
	defer func() {
		if !tmpClosed {
			_ = tmp.Close()
		}
		_ = os.Remove(tmpName)
	}()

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

	if kind == "zip" {
		st, err := tmp.Stat()
		if err != nil {
			return err
		}
		zr, err := zip.NewReader(tmp, st.Size())
		if err != nil {
			return err
		}
		exe, dlls, err := zipToolEntries(zr, t.binName())
		if err != nil {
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
		if err := chmodFile(archTmp.Name(), 0o644); err != nil {
			return err
		}
		if err := os.Rename(archTmp.Name(), t.archivePath()); err != nil {
			return err
		}
		if err := extractZipFiles(dir, t.path(), exe, dlls); err != nil {
			_ = os.Remove(t.archivePath())
			_ = removeDLLs(dir)
			return err
		}
		tmpClosed = true
		return tmp.Close()
	}

	var src io.Reader = tmp
	if kind == "tar.gz" {
		if src, err = binaryFromTar(tmp, t.binName()); err != nil {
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
	if err := chmodExecutable(out.Name()); err != nil {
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
		if err := chmodFile(archTmp.Name(), 0o644); err != nil {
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
	tmpClosed = true
	return tmp.Close()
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
		if h.Typeflag == tar.TypeReg && path.Base(strings.ReplaceAll(h.Name, "\\", "/")) == name {
			return tr, nil
		}
	}
}

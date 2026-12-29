package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

const (
	updateOwnerRepo  = "Nguyenybin2015/wardori"
	updateMaxArchive = 128 << 20 // 128 MiB
	updateMaxMeta    = 1 << 20   // 1 MiB
)

var releaseTagRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$`)

type releaseMeta struct {
	TagName string `json:"tag_name"`
}

type updateClient struct {
	httpClient *http.Client
	apiBase    string
	webBase    string
	goos       string
	goarch     string
}

func defaultUpdateClient() *updateClient {
	return &updateClient{
		httpClient: &http.Client{Timeout: 60 * time.Second},
		apiBase:    "https://api.github.com/repos/" + updateOwnerRepo,
		webBase:    "https://github.com/Nguyenybin2015/wardori",
		goos:       runtime.GOOS,
		goarch:     runtime.GOARCH,
	}
}

func updateCmd() *cobra.Command {
	var check, force, skipTools bool
	var targetVersion string
	c := &cobra.Command{
		Use:   "update",
		Short: "Check for or install a newer Wardori release from GitHub",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return runUpdate(c, defaultUpdateClient(), targetVersion, check, force, skipTools)
		},
	}
	c.Flags().BoolVar(&check, "check", false, "check whether a newer version is available without modifying files")
	c.Flags().StringVar(&targetVersion, "version", "", "install a specific release tag (e.g. v0.2.0)")
	c.Flags().BoolVar(&force, "force", false, "reinstall even if already on the target version")
	c.Flags().BoolVar(&skipTools, "skip-tools", false, "do not refresh pinned scanners after updating")
	return c
}

func runUpdate(c *cobra.Command, uc *updateClient, targetVersion string, check, force, skipTools bool) error {
	ctx := c.Context()
	out := c.OutOrStdout()

	if uc.goos != "linux" && uc.goos != "darwin" && uc.goos != "windows" {
		return fmt.Errorf("self-update is only supported on linux, darwin and windows (current: %s)", uc.goos)
	}
	if uc.goarch != "amd64" && uc.goarch != "arm64" {
		return fmt.Errorf("self-update is only supported on amd64 and arm64 (current: %s)", uc.goarch)
	}

	tag := strings.TrimSpace(targetVersion)
	if tag == "" {
		var err error
		tag, err = uc.latestTag(ctx)
		if err != nil {
			return err
		}
	} else if !validReleaseTag(tag) {
		return fmt.Errorf("invalid release tag %q (expected vX.Y.Z)", tag)
	}

	cur := normalizeVersion(versionString())
	want := normalizeVersion(tag)
	if check {
		if cur == want {
			fmt.Fprintf(out, "wardori %s is up to date\n", tag)
		} else {
			fmt.Fprintf(out, "update available: %s -> %s (run `wardori update`)\n", versionString(), tag)
		}
		return nil
	}

	if !force && cur == want {
		fmt.Fprintf(out, "wardori %s is already up to date\n", tag)
		return nil
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate current binary: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	if isHomebrewPath(exePath) {
		return errors.New("wardori is managed by Homebrew; update with `brew upgrade wardori`")
	}
	if uc.goos == "windows" {
		_ = os.Remove(exePath + ".old")
	}

	fmt.Fprintf(c.ErrOrStderr(), "Updating wardori (%s -> %s)...\n", versionString(), tag)
	if err := uc.installRelease(ctx, tag, exePath); err != nil {
		return err
	}
	fmt.Fprintf(out, "Updated wardori to %s at %s\n", tag, exePath)

	if !skipTools {
		fmt.Fprintln(c.ErrOrStderr(), "Refreshing pinned scanners...")
		cmd := exec.CommandContext(ctx, exePath, "tools", "install")
		cmd.Stdout = out
		cmd.Stderr = c.ErrOrStderr()
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("wardori updated to %s, but refreshing scanners failed: %w", tag, err)
		}
	}
	return nil
}

func validReleaseTag(tag string) bool {
	return releaseTagRe.MatchString(tag)
}

func normalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

func isHomebrewPath(p string) bool {
	s := filepath.ToSlash(p)
	return strings.Contains(s, "/Cellar/") || strings.Contains(s, "/homebrew/")
}

func (uc *updateClient) latestTag(ctx context.Context) (string, error) {
	body, err := uc.fetch(ctx, uc.apiBase+"/releases/latest", updateMaxMeta)
	if err != nil {
		return "", fmt.Errorf("check latest release: %w", err)
	}
	var meta releaseMeta
	if err := json.Unmarshal(body, &meta); err != nil {
		return "", fmt.Errorf("parse release metadata: %w", err)
	}
	if !validReleaseTag(meta.TagName) {
		return "", fmt.Errorf("unexpected release tag %q", meta.TagName)
	}
	return meta.TagName, nil
}

func (uc *updateClient) installRelease(ctx context.Context, tag, destPath string) error {
	ext := ".tar.gz"
	binName := "wardori"
	if uc.goos == "windows" {
		ext = ".zip"
		binName = "wardori.exe"
	}
	archiveName := fmt.Sprintf("wardori_%s_%s%s", uc.goos, uc.goarch, ext)
	base := uc.webBase + "/releases/download/" + url.PathEscape(tag)

	checksumBytes, err := uc.fetch(ctx, base+"/checksums.txt", updateMaxMeta)
	if err != nil {
		return fmt.Errorf("download checksums.txt: %w", err)
	}
	expectedHex, err := parseChecksum(checksumBytes, archiveName)
	if err != nil {
		return err
	}

	archiveBytes, err := uc.fetch(ctx, base+"/"+archiveName, updateMaxArchive)
	if err != nil {
		return fmt.Errorf("download %s: %w", archiveName, err)
	}
	sum := sha256.Sum256(archiveBytes)
	actualHex := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
		return fmt.Errorf("checksum mismatch for %s: expected %s, got %s", archiveName, expectedHex, actualHex)
	}

	var binBytes []byte
	if uc.goos == "windows" {
		binBytes, err = extractBinaryFromZip(archiveBytes, binName)
	} else {
		binBytes, err = extractBinaryFromTarGz(archiveBytes)
	}
	if err != nil {
		return err
	}
	return atomicWriteExecutableForOS(destPath, binBytes, uc.goos)
}

func (uc *updateClient) fetch(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("invalid download URL %q", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "wardori/"+versionString())
	req.Header.Set("Accept", "application/vnd.github+json, application/octet-stream, */*")
	resp, err := uc.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, rawURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("download %s exceeds size limit (%d bytes)", rawURL, limit)
	}
	return data, nil
}

func parseChecksum(content []byte, filename string) (string, error) {
	for _, line := range strings.Split(string(content), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(name) == filename {
			h := strings.ToLower(fields[0])
			if len(h) != 64 {
				return "", fmt.Errorf("invalid sha256 digest for %s", filename)
			}
			if _, err := hex.DecodeString(h); err != nil {
				return "", fmt.Errorf("invalid sha256 hex for %s", filename)
			}
			return h, nil
		}
	}
	return "", fmt.Errorf("checksum for %s not found in checksums.txt", filename)
}

func extractBinaryFromTarGz(archive []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("open gzip archive: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		if strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
			continue
		}
		if filepath.Base(clean) == "wardori" {
			bin, err := io.ReadAll(io.LimitReader(tr, updateMaxArchive+1))
			if err != nil {
				return nil, fmt.Errorf("extract wardori binary: %w", err)
			}
			if int64(len(bin)) > updateMaxArchive {
				return nil, errors.New("extracted binary exceeds size limit")
			}
			return bin, nil
		}
	}
	return nil, errors.New("wardori binary not found in release archive")
}

func extractBinaryFromZip(archive []byte, binName string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("open zip archive: %w", err)
	}
	for _, f := range zr.File {
		if !f.Mode().IsRegular() {
			continue
		}
		clean := path.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		if strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") || clean == ".." {
			continue
		}
		if strings.EqualFold(path.Base(clean), binName) {
			rc, err := f.Open()
			if err != nil {
				return nil, fmt.Errorf("open %s in archive: %w", binName, err)
			}
			bin, readErr := io.ReadAll(io.LimitReader(rc, updateMaxArchive+1))
			closeErr := rc.Close()
			if readErr != nil {
				return nil, fmt.Errorf("extract %s binary: %w", binName, readErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("close %s entry: %w", binName, closeErr)
			}
			if int64(len(bin)) > updateMaxArchive {
				return nil, errors.New("extracted binary exceeds size limit")
			}
			return bin, nil
		}
	}
	return nil, fmt.Errorf("%s binary not found in release archive", binName)
}

func atomicWriteExecutable(destPath string, data []byte) error {
	return atomicWriteExecutableForOS(destPath, data, runtime.GOOS)
}

func atomicWriteExecutableForOS(destPath string, data []byte, goos string) error {
	dir := filepath.Dir(destPath)
	tmp, err := os.CreateTemp(dir, ".wardori-update-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if goos != "windows" {
		if err := tmp.Chmod(0o755); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		if goos == "windows" {
			if _, statErr := os.Stat(destPath); statErr == nil {
				oldPath := destPath + ".old"
				_ = os.Remove(oldPath)
				if rerr := os.Rename(destPath, oldPath); rerr == nil {
					if ierr := os.Rename(tmpPath, destPath); ierr != nil {
						_ = os.Rename(oldPath, destPath)
						return fmt.Errorf("replace binary %s: %w", destPath, ierr)
					}
					_ = os.Remove(oldPath)
					cleanup = false
					return nil
				}
			}
		}
		return fmt.Errorf("replace binary %s: %w", destPath, err)
	}
	cleanup = false
	return nil
}

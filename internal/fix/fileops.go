package fix

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

var renameFile = os.Rename

// moveFile moves src onto dst, preserving mode. On Windows it clears read-only
// attributes and retries briefly for transient locks. When src and dst live on
// different volumes (EXDEV / ERROR_NOT_SAME_DEVICE) it falls back to a
// copy-and-remove sequence that closes both handles before unlinking src.
func moveFile(src, dst string, mode fs.FileMode) error {
	err := renameFile(src, dst)
	if err == nil {
		return nil
	}
	if runtime.GOOS == "windows" && !isCrossDeviceErr(err) {
		for i := range 5 {
			clearReadOnlyIfWindows(dst)
			time.Sleep(time.Duration(i+1) * 25 * time.Millisecond)
			if err = renameFile(src, dst); err == nil || isCrossDeviceErr(err) {
				break
			}
		}
		if err == nil {
			return nil
		}
	}
	if !isCrossDeviceErr(err) {
		return err
	}
	if err := copyAndRemove(src, dst, mode); err != nil {
		return err
	}
	return nil
}

func copyAndRemove(src, dst string, mode fs.FileMode) error {
	sameDir := filepath.Clean(filepath.Dir(src)) == filepath.Clean(filepath.Dir(dst))
	if info, err := os.Lstat(dst); err == nil {
		if info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%q is not a regular file", dst)
		}
		clearReadOnlyIfWindows(dst)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	in, err := os.Open(src)
	if err != nil {
		return err
	}

	if sameDir {
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode.Perm())
		if err != nil {
			_ = in.Close()
			return err
		}
		_, copyErr := io.Copy(out, in)
		chmodErr := out.Chmod(mode.Perm())
		syncErr := out.Sync()
		closeOutErr := out.Close()
		closeInErr := in.Close()
		if err := errors.Join(copyErr, chmodErr, syncErr, closeOutErr, closeInErr); err != nil {
			return err
		}
		return os.Remove(src)
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".wardori-tmp-*")
	if err != nil {
		_ = in.Close()
		return err
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	_, copyErr := io.Copy(tmp, in)
	chmodErr := tmp.Chmod(mode.Perm())
	syncErr := tmp.Sync()
	closeTmpErr := tmp.Close()
	closeInErr := in.Close()
	if err := errors.Join(copyErr, chmodErr, syncErr, closeTmpErr, closeInErr); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		if runtime.GOOS == "windows" {
			clearReadOnlyIfWindows(dst)
			if rerr := os.Rename(tmpName, dst); rerr == nil {
				err = nil
			} else {
				err = rerr
			}
		}
		if err != nil {
			return err
		}
	}
	cleanupTmp = false
	return os.Remove(src)
}

//go:build windows

package fix

import (
	"errors"
	"os"
	"syscall"
)

// ERROR_NOT_SAME_DEVICE is Win32 error 17, returned when renaming across drives.
const errorNotSameDevice = syscall.Errno(17)

func isCrossDeviceErr(err error) bool {
	return errors.Is(err, errorNotSameDevice) || errors.Is(err, syscall.EXDEV)
}

func clearReadOnlyIfWindows(p string) {
	info, err := os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	_ = os.Chmod(p, 0o600)
}

//go:build unix

package fix

import (
	"errors"
	"syscall"
)

func isCrossDeviceErr(err error) bool {
	return errors.Is(err, syscall.EXDEV)
}

func clearReadOnlyIfWindows(string) {}

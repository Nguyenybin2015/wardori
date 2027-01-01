package forge

import (
	"errors"
	"syscall"
)

// ERROR_SHARING_VIOLATION is Win32 error 32: somebody else has the file open.
const errSharingViolation = syscall.Errno(32)

// tryLock locks the file name until unlock is called or the process ends, by
// opening it without sharing.
func tryLock(name string) (unlock func(), err error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if errors.Is(err, errSharingViolation) {
		return nil, errLocked
	}
	if err != nil {
		return nil, err
	}
	return func() { _ = syscall.CloseHandle(h) }, nil
}

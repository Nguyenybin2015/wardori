//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly || windows)

package forge

import "errors"

func tryLock(string) (func(), error) {
	return nil, errors.New("file locks are not supported on this platform")
}

//go:build !unix

package scanner

import (
	"errors"
	"io/fs"
	"os"
)

func openRootRegularNoFollow(root *os.Root, name string) (*os.File, error) {
	linfo, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&fs.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, errors.New(name + " is not a regular file")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(linfo, info) {
		f.Close()
		return nil, errors.New(name + " is not a regular file")
	}
	return f, nil
}

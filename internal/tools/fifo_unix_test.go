//go:build unix

package tools

import (
	"syscall"
	"testing"
)

func createFIFO(t *testing.T, p string) {
	t.Helper()
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
}

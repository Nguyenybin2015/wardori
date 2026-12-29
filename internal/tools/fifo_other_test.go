//go:build !unix

package tools

import "testing"

func createFIFO(t *testing.T, _ string) {
	t.Helper()
	t.Skip("FIFOs are Unix-only")
}

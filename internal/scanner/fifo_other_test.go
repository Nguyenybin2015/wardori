//go:build !unix

package scanner

import "testing"

func createFIFO(t *testing.T, _ string) {
	t.Helper()
	t.Skip("FIFOs are Unix-only")
}

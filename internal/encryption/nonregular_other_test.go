//go:build !unix

package encryption

import "testing"

// makeNonRegularFile skips on non-unix platforms (test helper); the
// non-regular-file detection case needs FIFO creation, which is unix-only.
func makeNonRegularFile(t *testing.T, _ string) {
	t.Helper()
	t.Skip("FIFO creation is unix-only")
}

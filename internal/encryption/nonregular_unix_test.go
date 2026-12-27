//go:build unix

package encryption

import (
	"syscall"
	"testing"
)

// makeNonRegularFile creates a FIFO at path (test helper; unix only).
func makeNonRegularFile(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o666); err != nil {
		t.Fatalf("mkfifo %s: %v", path, err)
	}
}

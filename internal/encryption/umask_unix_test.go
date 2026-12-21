//go:build unix

package encryption

import "syscall"

// syscallUmask sets the process umask to mask and returns the previous
// value (test helper; unix only).
func syscallUmask(mask int) int { return syscall.Umask(mask) }

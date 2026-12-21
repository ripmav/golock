//go:build !unix

package encryption

// syscallUmask is a no-op on non-unix platforms (test helper); the
// permission-bit tests skip there anyway.
func syscallUmask(mask int) int { return 0 }

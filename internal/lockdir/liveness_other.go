//go:build !unix

package lockdir

// pidAlive reports whether pid exists. Platforms without a portable
// stdlib existence check answer "unknown" (known=false), so the
// heartbeat staleness is the only liveness signal there.
func pidAlive(_ int) (alive, known bool) {
	return false, false
}

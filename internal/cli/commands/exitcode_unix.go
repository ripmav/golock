//go:build unix

package commands

import (
	"os"
	"syscall"
)

// childExitCode derives the exit code to propagate for a finished child
// process (WP E3S3 scope item 3): the child's own exit code, or — when
// the child was killed by a signal — the 128+N convention. Falls back
// to 1 when no code is derivable.
func childExitCode(ps *os.ProcessState) int {
	if code := ps.ExitCode(); code >= 0 {
		return code
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return 1
}

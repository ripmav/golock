//go:build !unix

package commands

import (
	"os"
)

// childExitCode derives the exit code to propagate for a finished child
// process (WP E3S3 scope item 3). Non-unix platforms have no WaitStatus
// signal derivation here: the child's own exit code is propagated, with
// 1 as fallback when the child was killed abnormally (the 128+N
// convention lives in exitcode_unix.go).
func childExitCode(ps *os.ProcessState) int {
	if code := ps.ExitCode(); code >= 0 {
		return code
	}
	return 1
}

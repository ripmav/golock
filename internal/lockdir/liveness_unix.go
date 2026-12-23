//go:build unix

package lockdir

import (
	"errors"
	"os"
	"syscall"
)

// pidAlive reports whether pid exists (and whether the answer is
// reliable) on a unix system: signal 0 performs the existence check
// without delivering a signal. EPERM means the process exists but
// belongs to another user — alive; ESRCH means it is gone.
func pidAlive(pid int) (alive, known bool) {
	if pid <= 0 {
		return false, true
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false, true
	}
	err = p.Signal(syscall.Signal(0))
	switch {
	case err == nil:
		return true, true
	case errors.Is(err, syscall.EPERM):
		return true, true // exists, not ours to signal.
	case errors.Is(err, syscall.ESRCH), errors.Is(err, os.ErrProcessDone):
		return false, true
	default:
		return false, false // unknown; the heartbeat decides.
	}
}

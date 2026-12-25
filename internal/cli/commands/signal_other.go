//go:build !unix

package commands

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
)

// sendSIGHUP is unavailable on non-unix platforms (no SIGHUP); the
// reload surface reports the limitation instead of failing silently.
func sendSIGHUP(pid int) error {
	return fmt.Errorf("SIGHUP-based reload is unavailable on this platform (restart the daemon instead)")
}

// terminatePID force-terminates the daemon (os.Kill): the graceful
// session cleanup cannot run, but the stale state record is
// invalidated by the next liveness probe (documented decision).
func terminatePID(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(os.Kill)
}

// waitForSIGHUP returns nil: SIGHUP does not exist on this platform.
func waitForSIGHUP() chan os.Signal { return nil }

// waitForTerminate returns the channel carrying the stop signal
// (os.Interrupt; os.Kill cannot be caught).
func waitForTerminate() chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	return ch
}

// setDetached is a no-op on non-unix platforms.
func setDetached(cmd *exec.Cmd) {}

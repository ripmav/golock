//go:build unix

package commands

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

// sendSIGHUP signals the daemon process to hot reload (SIGHUP). The
// daemon re-validates the reload mode and the schema fingerprint; the
// human-terminal gate was enforced by the caller (proxy reload).
func sendSIGHUP(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(syscall.SIGHUP)
}

// terminatePID signals the daemon to stop gracefully (SIGTERM); the
// daemon ends its session and removes its coordinates.
func terminatePID(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(syscall.SIGTERM)
}

// waitForSIGHUP returns the channel carrying SIGHUP (nil only on
// platforms without SIGHUP — see signal_other.go).
func waitForSIGHUP() chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	return ch
}

// waitForTerminate returns the channel carrying the stop signals
// (SIGINT/SIGTERM).
func waitForTerminate() chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	return ch
}

// setDetached detaches the daemon from the caller's controlling
// terminal session (it survives the starting shell).
func setDetached(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

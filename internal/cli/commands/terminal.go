package commands

// The human-terminal gate of `proxy reload` (WP E11S2): a reload may
// only be signalled from a real human terminal. The coarse
// char-device approximation (defaultIsTTY, shared with the redaction
// decision) is deliberately NOT used here: it admits /dev/null — the
// stdin agents get under systemd, nohup and CI — and other char
// devices. humanTerminal excludes /dev/null explicitly and requires a
// real terminal where the platform provides one (the termios ioctl on
// linux and darwin; see terminal_linux.go / terminal_darwin.go /
// terminal_other.go).
//
// Documented limitation: a harness PTY (tmux, script, expect) IS a
// terminal and passes the gate on every platform — a PTY is
// indistinguishable from a human tty by design.

import (
	"io"
	"os"
)

// humanTerminal reports whether w is a real human terminal fit for the
// reload gate: an *os.File that is not /dev/null and passes the
// platform terminal check.
func humanTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	if isDevNull(f) {
		return false
	}
	return isRealTerminal(f)
}

// isDevNull reports whether f refers to the system null device.
func isDevNull(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return false
	}
	dn, err := os.Stat(os.DevNull)
	if err != nil {
		return false
	}
	return os.SameFile(st, dn)
}

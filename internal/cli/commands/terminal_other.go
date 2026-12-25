//go:build !linux && !darwin

package commands

import (
	"os"
)

// isRealTerminal falls back to the conservative char-device check on
// platforms without the termios ioctl (linux and darwin carry the real
// terminal check in terminal_linux.go / terminal_darwin.go): any
// character device counts. The reload gate (humanTerminal) additionally
// excludes /dev/null, so the agent-stdin cases that matter (/dev/null,
// pipes, regular files) stay refused on every platform.
func isRealTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

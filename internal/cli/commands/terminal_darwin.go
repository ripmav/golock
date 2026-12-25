//go:build darwin

package commands

import (
	"os"
	"syscall"
	"unsafe"
)

// isRealTerminal reports whether f is a real terminal: the TIOCGETA
// ioctl (the darwin name of the TCGETS termios query; 0x40487413 is
// the darwin-specific TIOCGETA encoding — linux TCGETS is 0x5401)
// succeeds only on terminals (a tty or a
// PTY) and fails with ENOTTY on /dev/null, /dev/zero and every other
// non-terminal character device. The reload gate (humanTerminal) uses
// it instead of the coarse char-device approximation (defaultIsTTY):
// an agent whose stdin is /dev/null (systemd, nohup, CI) must not pass.
//
// The unsafe.Pointer is the documented syscall contract: the ioctl
// writes the kernel termios struct into the pointed-to memory; no
// other standard-library surface exposes terminal detection.
func isRealTerminal(f *os.File) bool {
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGETA, uintptr(unsafe.Pointer(&termios)))
	return errno == 0
}

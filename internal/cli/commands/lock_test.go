package commands

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
)

// TestLockNoop covers the lock command on the one-shot file backend
// (WP E5S4): there is no session and no key cache to invalidate, so
// lock succeeds (exit 0) with an explanatory status on stderr and
// nothing on stdout.
func TestLockNoop(t *testing.T) {
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLockCommand(&outBuf, &errBuf))

	code := cli.New(reg).Run([]string{"lock"}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("lock exit = %d, want 0 (stderr: %s)", code, errBuf.String())
	}
	if outBuf.String() != "" {
		t.Errorf("stdout = %q, want no output (status goes to stderr)", outBuf.String())
	}
	for _, want := range []string{"file backend", "nothing to invalidate"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Errorf("stderr = %q, want it to mention %q", errBuf.String(), want)
		}
	}
}

// TestLockIdempotent runs lock twice — the no-op is stable and keeps
// exit code 0.
func TestLockIdempotent(t *testing.T) {
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLockCommand(&outBuf, &errBuf))
	for i := range 2 {
		if code := cli.New(reg).Run([]string{"lock"}, &outBuf, &errBuf); code != 0 {
			t.Fatalf("lock run %d exit = %d, want 0", i+1, code)
		}
	}
}

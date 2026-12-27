package migrate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// writeFakeVarlock writes an executable shell script standing in for
// the varlock CLI: it records its argv and either prints a fixed
// plaintext, fails with a stderr message, or reads stdin (to prove the
// decryptor feeds /dev/null).
func writeFakeVarlock(t *testing.T, dir, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake varlock CLI is a POSIX shell script")
	}
	path := filepath.Join(dir, "varlock")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatalf("write fake varlock: %v", err)
	}
	return path
}

// The retry budget must stay far below the 10 s elapsed bounds the
// fake-CLI timing tests pin, since retries add to wall time.
const (
	etxtbsyRetryBudget  = 5 * time.Second
	etxtbsyRetryBackoff = 50 * time.Millisecond
)

// decryptWithRetry calls dec.Decrypt, retrying only a transient ETXTBSY —
// exec of a freshly written fake CLI hits "text file busy" under parallel
// load (house precedent: PR #58). Every other error — ErrCLINotFound, CLI
// failures, timeouts — passes through untouched.
func decryptWithRetry(t *testing.T, dec Decryptor, ctx context.Context, key string) (string, error) {
	t.Helper()
	deadline := time.Now().Add(etxtbsyRetryBudget)
	for attempt := 1; ; attempt++ {
		got, err := dec.Decrypt(ctx, key)
		if err == nil || !errors.Is(err, syscall.ETXTBSY) {
			return got, err
		}
		if time.Now().After(deadline) {
			t.Fatalf("Decrypt(%q) after %d attempts: %v", key, attempt, err)
		}
		t.Logf("Decrypt(%q) attempt %d: %v; retrying", key, attempt, err)
		time.Sleep(etxtbsyRetryBackoff)
	}
}

// etxtbsyDecryptor wraps a Decryptor injected via Options.Decryptor so
// Run's mediation path gets the same ETXTBSY retry.
type etxtbsyDecryptor struct {
	t     *testing.T
	inner Decryptor
}

func (d *etxtbsyDecryptor) Decrypt(ctx context.Context, key string) (string, error) {
	return decryptWithRetry(d.t, d.inner, ctx, key)
}

// TestCLIDecryptorInvocation pins the exact documented invocation
// (functional analysis §3.1/§3.4: `varlock printenv <KEY> --path <DIR>`)
// and the plaintext handling.
func TestCLIDecryptorInvocation(t *testing.T) {
	t.Parallel()
	binDir := t.TempDir()
	argvFile := filepath.Join(binDir, "argv.txt")
	bin := writeFakeVarlock(t, binDir, `printf '%s\n' "$@" > `+argvFile+`
printf 's3cret\n'
`)
	dec := &CLIDecryptor{Dir: "/some/project", Binary: bin}

	got, err := decryptWithRetry(t, dec, t.Context(), "SECRET")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if got != "s3cret" {
		t.Errorf("Decrypt = %q, want s3cret (one trailing newline trimmed)", got)
	}
	argv, rerr := os.ReadFile(argvFile)
	if rerr != nil {
		t.Fatalf("read argv record: %v", rerr)
	}
	want := "printenv\nSECRET\n--path\n/some/project\n"
	if string(argv) != want {
		t.Errorf("varlock argv = %q, want %q", string(argv), want)
	}
}

// TestCLIDecryptorCROutput: a CRLF-terminated plaintext loses exactly
// the trailing \r\n.
func TestCLIDecryptorCROutput(t *testing.T) {
	t.Parallel()
	binDir := t.TempDir()
	bin := writeFakeVarlock(t, binDir, "printf 's3cret\\r\\n'\n")
	dec := &CLIDecryptor{Binary: bin}
	got, err := decryptWithRetry(t, dec, t.Context(), "K")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if got != "s3cret" {
		t.Errorf("Decrypt = %q, want s3cret", got)
	}
}

// TestCLIDecryptorFailure: a non-zero exit reports the CLI error plus a
// stderr clip.
func TestCLIDecryptorFailure(t *testing.T) {
	t.Parallel()
	binDir := t.TempDir()
	bin := writeFakeVarlock(t, binDir, "echo 'key not found in schema' >&2\nexit 1\n")
	dec := &CLIDecryptor{Binary: bin}
	_, err := decryptWithRetry(t, dec, t.Context(), "SECRET")
	if err == nil {
		t.Fatal("Decrypt = nil error, want the CLI failure")
	}
	if !strings.Contains(err.Error(), "key not found in schema") {
		t.Errorf("error = %q, want the clipped stderr", err.Error())
	}
	if !strings.Contains(err.Error(), "varlock printenv SECRET") {
		t.Errorf("error = %q, want the invocation in the message", err.Error())
	}
}

// TestCLIDecryptorNotFound: a missing binary is ErrCLINotFound (the
// clean fallback — the value is marked for re-entry).
func TestCLIDecryptorNotFound(t *testing.T) {
	t.Parallel()
	dec := &CLIDecryptor{Binary: filepath.Join(t.TempDir(), "definitely-not-varlock")}
	_, err := dec.Decrypt(t.Context(), "K")
	if !errors.Is(err, ErrCLINotFound) {
		t.Errorf("error = %v, want ErrCLINotFound", err)
	}
}

// TestCLIDecryptorBoundedWhenChildHoldsPipes: a grandchild inheriting
// stdout/stderr keeps cmd.Run blocked in Wait after the context kill or
// the CLI exit; WaitDelay must bound that pipe wait (E13S1 bug review 2).
func TestCLIDecryptorBoundedWhenChildHoldsPipes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		script string
	}{
		{"cli exits, child holds the pipes", "sleep 20 &\nprintf 's3cret\\n'\n"},
		{"cli hangs, killed, child holds the pipes", "sleep 20\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bin := writeFakeVarlock(t, t.TempDir(), tt.script)
			dec := &CLIDecryptor{Binary: bin, Timeout: 500 * time.Millisecond}
			start := time.Now()
			_, err := decryptWithRetry(t, dec, t.Context(), "SECRET")
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("Decrypt = nil error, want the bounded failure")
			}
			// Worst-case bound: timeout (context kill) + WaitDelay (pipe
			// wait); without WaitDelay the call hangs until the child exits.
			if elapsed > 10*time.Second {
				t.Fatalf("Decrypt elapsed %v — the pipe wait is unbounded", elapsed)
			}
			if !strings.Contains(err.Error(), "varlock printenv SECRET") {
				t.Errorf("error = %q, want the invocation in the message", err.Error())
			}
		})
	}
}

// TestCLIDecryptorStdinIsDevNull: the decryptor must never hand the CLI
// an interactive stdin — a varlock prompt has to fail fast (EOF), never
// hang the migration. The fake reads stdin and fails if it blocks or
// receives input.
func TestCLIDecryptorStdinIsDevNull(t *testing.T) {
	t.Parallel()
	binDir := t.TempDir()
	bin := writeFakeVarlock(t, binDir, `
if read -t 2 line; then
  echo "unexpected stdin input: $line" >&2
  exit 2
fi
printf 'ok\n'
`)
	dec := &CLIDecryptor{Binary: bin, Timeout: 10 * time.Second}
	got, err := decryptWithRetry(t, dec, t.Context(), "K")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if got != "ok" {
		t.Errorf("Decrypt = %q, want ok (stdin was /dev/null)", got)
	}
}

package migrate

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

	got, err := dec.Decrypt(t.Context(), "SECRET")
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
	got, err := dec.Decrypt(t.Context(), "K")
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
	_, err := dec.Decrypt(t.Context(), "SECRET")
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
	got, err := dec.Decrypt(t.Context(), "K")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if got != "ok" {
		t.Errorf("Decrypt = %q, want ok (stdin was /dev/null)", got)
	}
}

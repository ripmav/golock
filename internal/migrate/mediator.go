package migrate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"
)

// Decryptor decrypts the value of one varlock("local:…") item during
// migration. key is the item key; implementations mediate however they
// can reach the plaintext (the varlock CLI in production, a hand-written
// fake in tests — the real varlock CLI is not a test dependency).
type Decryptor interface {
	// Decrypt returns the plaintext of the item's encrypted value.
	Decrypt(ctx context.Context, key string) (string, error)
}

// ErrCLINotFound reports the varlock CLI being absent from PATH; the
// migration falls back cleanly (the value is marked for re-entry).
var ErrCLINotFound = errors.New("varlock CLI not found on PATH")

// defaultCLITimeout bounds one mediated decryption.
const defaultCLITimeout = 30 * time.Second

// CLIDecryptor mediates through the varlock CLI. varlock has no decrypt
// command — decryption happens automatically at load time and the
// documented non-interactive single-value resolution is
// `varlock printenv <KEY> --path <DIR>` (functional analysis §3.1/§3.4;
// the exact invocation is built in Decrypt below). The CLI is a runtime
// dependency only, never a build dependency (T1: no new module
// dependency; the varlock binary is never required to build golock).
type CLIDecryptor struct {
	// Dir is the varlock project directory (the original, pre-migration
	// files) passed to --path.
	Dir string
	// Binary overrides the varlock executable (tests); empty selects
	// "varlock" from PATH.
	Binary string
	// Timeout bounds one decryption; non-positive selects
	// defaultCLITimeout.
	Timeout time.Duration
}

// Decrypt resolves one item's plaintext via
// `varlock printenv <key> --path <Dir>`; a non-zero exit, a timeout or
// a missing CLI is an error (the caller marks the value for re-entry).
// stdin is /dev/null: a varlock prompt must fail fast, never hang the
// migration. Exactly one trailing newline (LF or CRLF) is trimmed from
// the output — a value whose plaintext itself ends in a newline is
// indistinguishable on stdout (documented limitation).
func (d *CLIDecryptor) Decrypt(ctx context.Context, key string) (string, error) {
	bin := d.Binary
	if bin == "" {
		bin = "varlock"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return "", ErrCLINotFound
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = defaultCLITimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "printenv", key, "--path", d.Dir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	// A grandchild inheriting stdout/stderr (daemon helper, backgrounded
	// process, wrapper script) keeps cmd.Run blocked in Wait past the
	// context kill; WaitDelay bounds that pipe wait — worst case the
	// call returns at timeout + WaitDelay (E13S1 bug review 2).
	cmd.WaitDelay = timeout
	// cmd.Stdin stays nil → /dev/null (see the method doc).
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("varlock printenv %s: %w: %s", key, err, clipOutput(stderr.String()))
	}
	out := strings.TrimSuffix(stdout.String(), "\n")
	return strings.TrimSuffix(out, "\r"), nil
}

// clipOutput shortens command output for error messages (at most ~200
// bytes, cut at a UTF-8 rune boundary).
func clipOutput(s string) string {
	const maxLen = 200
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

package encryption

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

// base64Std is the standard base64 alphabet — the helper's documented
// data encoding on stdin and in its JSON fields.
var base64Std = base64.StdEncoding

// HelperDefaultKeyID is the key id of the helper's default key pair —
// the varlock convention documented in the helper CLIs ("--key-id <id>
// Key identifier (default: varlock-default)"; research record:
// docs/tasks/E14S1.log.md). golock speaks the helper's namespace here
// (like E13S1's `varlock printenv` invocation), not its own D9 naming:
// the key lives in the helper's TPM/Secure Enclave, and E14S1 pins the
// helper default — golock's --key flag stays a file-backend selector.
const HelperDefaultKeyID = "varlock-default"

// HelperClient is the crypto transport to a varlock native helper binary
// (varlock-local-encrypt on Linux/Windows, VarlockEnclave on macOS;
// E14S1). Encrypt and Decrypt exchange opaque payload bytes (ADR 0005):
// golock never parses the helper's wire format beyond the JSON CLI
// envelope of [ExecHelper]. The helper requires UTF-8 plaintext (its
// decrypt rejects non-UTF-8 data), so [ExecHelper.Encrypt] validates
// that up front instead of writing an undecryptable value.
//
// The real helper is a runtime dependency only, never a test dependency:
// tests inject hand-written fakes or drive [ExecHelper] against a fake
// helper script (WP E14S1 acceptance 2).
type HelperClient interface {
	// Encrypt returns the opaque hardware payload for plaintext.
	Encrypt(ctx context.Context, plaintext []byte) (payload []byte, err error)
	// Decrypt returns the plaintext of an opaque hardware payload.
	Decrypt(ctx context.Context, payload []byte) (plaintext []byte, err error)
}

const (
	// helperEncryptTimeout bounds one one-shot encrypt invocation; the
	// helper needs only the public key, so no biometric wait applies
	// (varlock's own wrapper uses 30 s — research record: task log).
	helperEncryptTimeout = 30 * time.Second
	// helperDecryptTimeout bounds one one-shot decrypt invocation. It
	// must exceed the helper's own biometric timeout (60 s on the Swift
	// side — research record), or golock would kill the helper while
	// Touch ID/Hello still waits for the user.
	helperDecryptTimeout = 90 * time.Second
)

// ExecHelper drives a varlock native helper binary as a black box over
// its documented JSON CLI (E14S1; the invocations are recorded in
// helperInvocations below and pinned by TestExecHelperInvocation):
//
//	encrypt: <binary> encrypt --data-stdin --key-id varlock-default
//	         stdin: base64(plaintext) line → {"ok":true,"ciphertext":"<base64>"}
//	decrypt: <binary> decrypt --data-stdin --key-id varlock-default [--via-daemon]
//	         stdin: base64(payload) line → {"ok":true,"plaintext":"<utf-8>"}
//
// All helper output is JSON on stdout; errors are {"error":"..."} with
// exit 1 (documented helper behavior). The helper's stderr is passed
// through live (biometric prompts and setup hints must surface, WP
// acceptance 4) and clipped into error messages. The binary is a
// runtime dependency only — golock never bundles or downloads it (D10
// option b) and never parses anything beyond the JSON fields above.
type ExecHelper struct {
	binary string
	keyID  string

	encryptTimeout time.Duration
	decryptTimeout time.Duration
}

// NewExecHelper returns a HelperClient driving the helper binary at
// path with the helper's default key ([HelperDefaultKeyID]).
func NewExecHelper(path string) *ExecHelper {
	return &ExecHelper{
		binary:         path,
		keyID:          HelperDefaultKeyID,
		encryptTimeout: helperEncryptTimeout,
		decryptTimeout: helperDecryptTimeout,
	}
}

// Binary returns the helper binary path ExecHelper drives.
func (h *ExecHelper) Binary() string { return h.binary }

// helperResult is the JSON envelope of every helper command: success is
// {"ok":true, ...fields}, failure {"error":"..."} (exit 1). Ciphertext
// and Plaintext are pointers so a missing field stays distinguishable
// from an empty string.
type helperResult struct {
	OK         bool    `json:"ok"`
	Error      string  `json:"error"`
	Ciphertext *string `json:"ciphertext"`
	Plaintext  *string `json:"plaintext"`
}

// Encrypt implements [HelperClient]: base64 plaintext goes in on stdin
// (never argv — process listings), the base64 ciphertext comes back as
// the opaque payload.
func (h *ExecHelper) Encrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	if !utf8.Valid(plaintext) {
		return nil, errors.New("encryption: hardware helper requires UTF-8 plaintext (the helper's decrypt rejects non-UTF-8 data)")
	}
	res, err := h.run(ctx, h.encryptTimeout, "encrypt", plaintext)
	if err != nil {
		return nil, err
	}
	if res.Ciphertext == nil {
		return nil, errors.New("encryption: helper encrypt returned no ciphertext")
	}
	payload, derr := base64Std.DecodeString(*res.Ciphertext)
	if derr != nil {
		return nil, fmt.Errorf("encryption: helper encrypt ciphertext is not valid base64: %w", derr)
	}
	return payload, nil
}

// Decrypt implements [HelperClient]. On Windows the invocation carries
// --via-daemon: the helper then routes through its named-pipe daemon
// (Windows Hello gating + session caching) and manages the daemon
// lifecycle itself — golock needs no named-pipe client for crypto
// (research record: the helper's documented WSL2/daemon path; exact
// native-Windows daemon autostart is a flagged integration point, the
// host has no Windows to test on).
func (h *ExecHelper) Decrypt(ctx context.Context, payload []byte) ([]byte, error) {
	args := []string{"decrypt", "--data-stdin", "--key-id", h.keyID}
	if runtime.GOOS == "windows" {
		args = append(args, "--via-daemon")
	}
	res, err := h.runArgs(ctx, h.decryptTimeout, args, payload)
	if err != nil {
		return nil, err
	}
	if res.Plaintext == nil {
		return nil, errors.New("encryption: helper decrypt returned no plaintext")
	}
	return []byte(*res.Plaintext), nil
}

// run invokes the helper JSON CLI with one command word plus the
// documented data/stdin flags.
func (h *ExecHelper) run(ctx context.Context, timeout time.Duration, command string, data []byte) (*helperResult, error) {
	return h.runArgs(ctx, timeout, []string{command, "--data-stdin", "--key-id", h.keyID}, data)
}

func (h *ExecHelper) runArgs(ctx context.Context, timeout time.Duration, args []string, data []byte) (*helperResult, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.binary, args...)
	// The helper reads one line from stdin (base64 data or the JSON
	// wrapper); a plain base64 line is the documented input for both
	// encrypt and decrypt.
	cmd.Stdin = strings.NewReader(base64Std.EncodeToString(data) + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	// Stderr passes through live (prompts, hints) AND is kept for the
	// error clip — surfacing, never swallowing (WP acceptance 4).
	cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	// A grandchild holding the pipes (daemon helper, wrapper script)
	// keeps Wait blocked past the context kill; WaitDelay bounds that
	// (E13S1 precedent).
	cmd.WaitDelay = timeout
	runErr := cmd.Run()

	var res helperResult
	parseErr := json.Unmarshal(stdout.Bytes(), &res)
	if runErr != nil {
		// The helper prints {"error":...} before exiting 1, so the JSON
		// on stdout carries the better message when it parses.
		if parseErr == nil && res.Error != "" {
			return nil, fmt.Errorf("encryption: helper %s: %s", args[0], res.Error)
		}
		return nil, fmt.Errorf("encryption: helper %s: %w: %s", args[0], runErr, clipHelperOutput(stderr.String()))
	}
	if parseErr != nil {
		return nil, fmt.Errorf("encryption: helper %s: unexpected output: %s", args[0], clipHelperOutput(stdout.String()))
	}
	if res.Error != "" {
		return nil, fmt.Errorf("encryption: helper %s: %s", args[0], res.Error)
	}
	if !res.OK {
		return nil, fmt.Errorf("encryption: helper %s: response lacks the ok flag: %s", args[0], clipHelperOutput(stdout.String()))
	}
	return &res, nil
}

// clipHelperOutput shortens helper output for error messages (at most
// ~200 bytes, cut at a UTF-8 rune boundary — the E13S1 clip pattern).
func clipHelperOutput(s string) string {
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

// ErrNoHelperDaemon reports that no helper daemon is running: there is
// no biometric session cache to invalidate (the daemon is the only place
// sessions live — a missing daemon means nothing to lock).
var ErrNoHelperDaemon = errors.New("encryption: no helper daemon is running")

const (
	// daemonTimeout bounds dial and IO against the helper daemon;
	// invalidation only clears a cache, it never waits for a biometric.
	daemonTimeout = 5 * time.Second
	// maxDaemonResponse bounds one daemon response frame (golock's own
	// sanity limit; the invalidation reply is a few dozen bytes).
	maxDaemonResponse = 1 << 20 // 1 MiB
)

// DaemonClient manages the biometric session cache of the helper daemon
// over its documented IPC socket (E14S1): 4-byte little-endian length
// prefix + JSON, request {"id","action","payload"}, response with
// "result" or "error" (research record: the helper's daemon.rs/ipc.rs
// header and the varlock wrapper's daemon client — behavioral reference
// only, per ADR 0002). The socket lives under the varlock user directory
// because that is where the user-installed helper's daemon listens
// (D10 option b); this is the helper's runtime interface, not golock
// reading varlock config or formats (clean-room unaffected).
//
// golock never spawns the daemon (varlock's wrapper owns its lifecycle);
// [DaemonClient.InvalidateSession] only talks to a daemon that is already
// running, matching the documented `lock` behavior: no daemon → nothing
// to lock.
type DaemonClient struct{}

// InvalidateSession invalidates every cached biometric session of the
// helper daemon. A daemon that is not running yields
// [ErrNoHelperDaemon] (callers report "nothing to lock", exit 0 per the
// documented §3.4 behavior); a daemon that answers with an error yields
// that error. On Windows the named-pipe daemon client is not implemented
// in E14S1 (flagged integration point — no Windows host to build it
// against); the call fails loudly instead of pretending the session is
// gone.
func (c *DaemonClient) InvalidateSession(ctx context.Context) error {
	if runtime.GOOS == "windows" {
		return errors.New("encryption: the Windows named-pipe daemon client is not implemented in E14S1 (integration point) — the biometric session could not be invalidated")
	}
	socket, err := helperDaemonSocket()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, daemonTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		return fmt.Errorf("%w: %s (%v)", ErrNoHelperDaemon, socket, err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(daemonTimeout)); err != nil {
		return fmt.Errorf("encryption: set daemon deadline: %w", err)
	}
	if err := writeDaemonFrame(conn, map[string]any{
		"id":     fmt.Sprintf("golock-%d", time.Now().UnixNano()),
		"action": "invalidate-session",
	}); err != nil {
		return fmt.Errorf("encryption: send invalidate-session: %w", err)
	}
	body, err := readDaemonFrame(conn)
	if err != nil {
		return fmt.Errorf("encryption: read daemon response: %w", err)
	}
	var res struct {
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return fmt.Errorf("encryption: daemon response is not valid JSON: %w", err)
	}
	if res.Error != "" {
		return fmt.Errorf("encryption: helper daemon: %s", res.Error)
	}
	return nil
}

// helperDaemonSocket returns the documented daemon socket path of the
// user-installed helper, following the varlock user-directory chain
// (functional analysis §6.4): $XDG_CONFIG_HOME/varlock (absolute XDG) →
// legacy ~/.varlock (when it exists) → ~/.config/varlock.
func helperDaemonSocket() (string, error) {
	const socketRel = "local-encrypt/daemon.sock"
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "varlock", socketRel), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("encryption: resolve home dir for the helper daemon socket: %w", err)
	}
	legacyDir := filepath.Join(home, ".varlock")
	if st, serr := os.Stat(legacyDir); serr == nil && st.IsDir() {
		return filepath.Join(legacyDir, socketRel), nil
	}
	return filepath.Join(home, ".config", "varlock", socketRel), nil
}

// writeDaemonFrame writes one length-prefixed JSON frame (uint32
// little-endian length — the documented daemon framing).
func writeDaemonFrame(w io.Writer, msg any) error {
	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal daemon request: %w", err)
	}
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(body)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

// readDaemonFrame reads one length-prefixed JSON frame, bounded by
// [maxDaemonResponse].
func readDaemonFrame(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(lenBuf[:])
	if size == 0 || size > maxDaemonResponse {
		return nil, fmt.Errorf("daemon frame size %d out of bounds", size)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}

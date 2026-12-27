package encryption

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// writeFakeHelper writes an executable POSIX shell script standing in
// for the varlock native helper (the E13S1 fake-CLI pattern): it records
// argv and stdin and replays canned JSON. The real helper binary is
// never a test dependency (WP E14S1 acceptance 2). stdin is captured
// into $VL_FAKE_STDIN so the script body can still use it.
func writeFakeHelper(t *testing.T, dir, argvFile, stdinFile, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake helper is a POSIX shell script")
	}
	record := "VL_FAKE_STDIN=$(cat)\n" +
		"printf '%s\\n' \"$@\" > " + argvFile + "\n" +
		"printf '%s' \"$VL_FAKE_STDIN\" > " + stdinFile + "\n"
	path := filepath.Join(dir, "varlock-local-encrypt")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+record+script), 0o755); err != nil {
		t.Fatalf("write fake helper: %v", err)
	}
	return path
}

// The retry budget stays far below the test timeout: exec of a freshly
// written fake script hits ETXTBSY under parallel load (house precedent:
// PR #58 / internal/migrate). Only ETXTBSY is retried.
const (
	etxtbsyRetryBudget  = 5 * time.Second
	etxtbsyRetryBackoff = 50 * time.Millisecond
)

// helperWithRetry calls fn, retrying only a transient ETXTBSY.
func helperWithRetry(t *testing.T, fn func() error) error {
	t.Helper()
	deadline := time.Now().Add(etxtbsyRetryBudget)
	for attempt := 1; ; attempt++ {
		err := fn()
		if err == nil || !errors.Is(err, syscall.ETXTBSY) {
			return err
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %d attempts: %v", attempt, err)
		}
		t.Logf("attempt %d: %v; retrying", attempt, err)
		time.Sleep(etxtbsyRetryBackoff)
	}
}

// TestExecHelperInvocation pins the exact documented helper invocations
// (research record: docs/tasks/E14S1.log.md): encrypt and decrypt run
// the JSON CLI with --data-stdin and the pinned default key id, and the
// base64 data travels on stdin (never argv).
func TestExecHelperInvocation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake")
	}
	dir := t.TempDir()
	argvFile := filepath.Join(dir, "argv.txt")
	stdinFile := filepath.Join(dir, "stdin.txt")
	bin := writeFakeHelper(t, dir, argvFile, stdinFile,
		"printf '{\"ok\":true,\"ciphertext\":\"aGktcGF5bG9hZA==\"}\\n'\n")
	h := NewExecHelper(bin)

	// Encrypt: stdin is base64("s3cret"), the JSON ciphertext is
	// base64("hi-payload") — the payload stays opaque bytes.
	err := helperWithRetry(t, func() error {
		payload, err := h.Encrypt(t.Context(), []byte("s3cret"))
		if err != nil {
			return err
		}
		if string(payload) != "hi-payload" {
			t.Errorf("payload = %q, want hi-payload (the opaque decoded ciphertext)", payload)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	argv := readFileTrimmed(t, argvFile)
	want := "encrypt\n--data-stdin\n--key-id\nvarlock-default"
	if argv != want {
		t.Errorf("encrypt argv = %q, want %q", argv, want)
	}
	if got := readFileTrimmed(t, stdinFile); got != "czNjcmV0" { // base64("s3cret")
		t.Errorf("encrypt stdin = %q, want the base64 plaintext", got)
	}

	// Decrypt: same CLI shape; the plaintext comes back as JSON.
	bin2 := writeFakeHelper(t, dir, argvFile, stdinFile,
		"printf '{\"ok\":true,\"plaintext\":\"s3cret\"}\\n'\n")
	h2 := NewExecHelper(bin2)
	err = helperWithRetry(t, func() error {
		plaintext, err := h2.Decrypt(t.Context(), []byte("hi-payload"))
		if err != nil {
			return err
		}
		if string(plaintext) != "s3cret" {
			t.Errorf("plaintext = %q, want s3cret", plaintext)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	argv = readFileTrimmed(t, argvFile)
	want = "decrypt\n--data-stdin\n--key-id\nvarlock-default"
	if runtime.GOOS == "windows" {
		want += "\n--via-daemon"
	}
	if argv != want {
		t.Errorf("decrypt argv = %q, want %q", argv, want)
	}
	if got := readFileTrimmed(t, stdinFile); got != "aGktcGF5bG9hZA==" { // base64("hi-payload")
		t.Errorf("decrypt stdin = %q, want the base64 payload", got)
	}
}

// TestExecHelperRoundTrip drives a data-preserving fake pair: the
// encrypt fake echoes its stdin base64 as the ciphertext (so the opaque
// payload equals the plaintext bytes), the decrypt fake base64-decodes
// its stdin and returns it as the JSON plaintext.
func TestExecHelperRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake")
	}
	// Data-preserving fakes in separate dirs (the encrypt fake echoes
	// its stdin base64 as the ciphertext, so the opaque payload equals
	// the plaintext bytes; the decrypt fake decodes its stdin back).
	encDir := t.TempDir()
	encBin := writeFakeHelper(t, encDir, filepath.Join(encDir, "argv.txt"), filepath.Join(encDir, "stdin.txt"),
		"printf '{\"ok\":true,\"ciphertext\":\"%s\"}\\n' \"$VL_FAKE_STDIN\"\n")
	decDir := t.TempDir()
	decBin := writeFakeHelper(t, decDir, filepath.Join(decDir, "argv.txt"), filepath.Join(decDir, "stdin.txt"),
		"printf '{\"ok\":true,\"plaintext\":\"%s\"}\\n' \"$(printf '%s' \"$VL_FAKE_STDIN\" | base64 -d)\"\n")
	h := NewExecHelper(encBin)
	hd := NewExecHelper(decBin)

	err := helperWithRetry(t, func() error {
		payload, err := h.Encrypt(t.Context(), []byte("round-trip-value"))
		if err != nil {
			return err
		}
		plaintext, err := hd.Decrypt(t.Context(), payload)
		if err != nil {
			return err
		}
		if string(plaintext) != "round-trip-value" {
			t.Errorf("round-trip = %q, want round-trip-value", plaintext)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("round-trip: %v", err)
	}
}

func TestExecHelperErrorPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake")
	}
	tests := []struct {
		name   string
		script string
		want   string
	}{
		{
			name:   "helper JSON error",
			script: "printf '{\"error\":\"key not found in keyring\"}\\n'\nexit 1\n",
			want:   "key not found in keyring",
		},
		{
			name:   "non-JSON output",
			script: "printf 'not json at all\\n'\n",
			want:   "unexpected output",
		},
		{
			name:   "missing ok flag",
			script: "printf '{\"ciphertext\":\"x\"}\\n'\n",
			want:   "ok flag",
		},
		{
			name:   "exit failure without JSON",
			script: "echo 'segfault-ish' >&2\nexit 3\n",
			want:   "segfault-ish",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := writeFakeHelper(t, dir, filepath.Join(dir, "argv.txt"), filepath.Join(dir, "stdin.txt"), tc.script)
			h := NewExecHelper(bin)
			err := helperWithRetry(t, func() error {
				_, err := h.Encrypt(t.Context(), []byte("x"))
				if err == nil {
					t.Fatal("Encrypt exited without error")
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Errorf("err = %v, want it to mention %q", err, tc.want)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		})
	}
}

func TestExecHelperRejectsNonUTF8Plaintext(t *testing.T) {
	t.Parallel()
	// The helper's decrypt rejects non-UTF-8 data, so Encrypt validates
	// up front instead of writing an undecryptable value. No helper
	// binary exists here — a missing-binary exec error would differ.
	h := NewExecHelper(filepath.Join(t.TempDir(), "nonexistent-helper"))
	_, err := h.Encrypt(t.Context(), []byte{0xff, 0xfe})
	if err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("err = %v, want the UTF-8 constraint message", err)
	}
}

func TestExecHelperMissingBinary(t *testing.T) {
	t.Parallel()
	h := NewExecHelper(filepath.Join(t.TempDir(), "nonexistent-helper"))
	if _, err := h.Decrypt(t.Context(), []byte("payload")); err == nil {
		t.Fatal("Decrypt with a missing binary exited without error")
	}
}

// TestDaemonClientInvalidateSession drives a fake daemon over the
// documented IPC framing (uint32 LE length + JSON) and pins the request
// and the response handling.
func TestDaemonClientInvalidateSession(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix-socket fake daemon")
	}
	tests := []struct {
		name    string
		reply   string
		wantErr string
	}{
		{"success", `{"result":"all sessions invalidated"}`, ""},
		{"daemon error", `{"error":"session store wedged"}`, "session store wedged"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// The unix socket path must stay below the kernel's sun_path
			// limit, so the listener root is a short /tmp dir (t.TempDir
			// paths can exceed the limit on this host).
			sockRoot, err := os.MkdirTemp("/tmp", "golockd")
			if err != nil {
				t.Fatalf("mkdirtemp: %v", err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(sockRoot) })
			t.Setenv("XDG_CONFIG_HOME", sockRoot)
			t.Setenv("HOME", sockRoot)
			socketDir := filepath.Join(sockRoot, "varlock", "local-encrypt")
			if err := os.MkdirAll(socketDir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			listener, err := net.Listen("unix", filepath.Join(socketDir, "daemon.sock"))
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			t.Cleanup(func() { _ = listener.Close() })

			requests := make(chan []byte, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				body, rerr := readDaemonFrame(conn)
				if rerr != nil {
					return
				}
				requests <- body
				_ = writeDaemonFrame(conn, json.RawMessage(tc.reply))
				// Hold the connection open until the client is done.
				time.Sleep(200 * time.Millisecond)
			}()

			err = (&DaemonClient{}).InvalidateSession(t.Context())
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("InvalidateSession: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("InvalidateSession err = %v, want it to mention %q", err, tc.wantErr)
			}
			select {
			case body := <-requests:
				var req struct {
					ID     string `json:"id"`
					Action string `json:"action"`
				}
				if err := json.Unmarshal(body, &req); err != nil {
					t.Fatalf("request is not valid JSON: %v (%s)", err, body)
				}
				if req.Action != "invalidate-session" {
					t.Errorf("action = %q, want invalidate-session", req.Action)
				}
				if req.ID == "" {
					t.Error("request carries no id")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no daemon request received")
			}
		})
	}
}

func TestDaemonClientNoDaemon(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix-socket probe")
	}
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	err := (&DaemonClient{}).InvalidateSession(t.Context())
	if !errors.Is(err, ErrNoHelperDaemon) {
		t.Fatalf("InvalidateSession err = %v, want ErrNoHelperDaemon", err)
	}
	if !strings.Contains(err.Error(), filepath.Join(dir, "varlock", "local-encrypt", "daemon.sock")) {
		t.Errorf("err = %v, want it to name the socket path", err)
	}
}

func TestDaemonClientSocketPathChain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path chain")
	}
	// XDG wins when set to an absolute path.
	xdg := t.TempDir()
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("HOME", home)
	got, err := helperDaemonSocket()
	if err != nil {
		t.Fatalf("helperDaemonSocket: %v", err)
	}
	if want := filepath.Join(xdg, "varlock", "local-encrypt", "daemon.sock"); got != want {
		t.Errorf("socket = %q, want %q", got, want)
	}

	// Without XDG: the legacy ~/.varlock directory wins when it exists.
	t.Setenv("XDG_CONFIG_HOME", "")
	if err := os.MkdirAll(filepath.Join(home, ".varlock"), 0o700); err != nil {
		t.Fatalf("mkdir legacy: %v", err)
	}
	got, err = helperDaemonSocket()
	if err != nil {
		t.Fatalf("helperDaemonSocket legacy: %v", err)
	}
	if want := filepath.Join(home, ".varlock", "local-encrypt", "daemon.sock"); got != want {
		t.Errorf("legacy socket = %q, want %q", got, want)
	}

	// Without XDG and without legacy: the XDG default.
	plainHome := t.TempDir()
	t.Setenv("HOME", plainHome)
	got, err = helperDaemonSocket()
	if err != nil {
		t.Fatalf("helperDaemonSocket default: %v", err)
	}
	if want := filepath.Join(plainHome, ".config", "varlock", "local-encrypt", "daemon.sock"); got != want {
		t.Errorf("default socket = %q, want %q", got, want)
	}
}

func TestReadDaemonFrameBounds(t *testing.T) {
	t.Parallel()
	// Empty and oversized length prefixes are rejected before any body
	// read.
	if _, err := readDaemonFrame(strings.NewReader("\x00\x00\x00\x00")); err == nil {
		t.Error("empty frame accepted")
	}
	oversized := make([]byte, 4)
	binary.LittleEndian.PutUint32(oversized, maxDaemonResponse+1)
	if _, err := readDaemonFrame(strings.NewReader(string(oversized))); err == nil {
		t.Error("oversized frame accepted")
	}
	// A well-formed small frame round-trips.
	body := `{"result":"ok"}`
	frame := make([]byte, 0, 4+len(body))
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(body)))
	frame = append(frame, lenBuf[:]...)
	frame = append(frame, body...)
	got, err := readDaemonFrame(strings.NewReader(string(frame)))
	if err != nil || string(got) != body {
		t.Errorf("readDaemonFrame = %q (%v), want %q", got, err, body)
	}
}

func readFileTrimmed(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.TrimRight(string(data), "\n")
}

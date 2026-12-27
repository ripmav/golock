package commands

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/testing/cryptotest"
)

// The E14S1 hardware-backend CLI tests: encrypt/reveal/load dispatch by
// the envelope backend byte, lock talks to a (faked) session invalidator,
// and the fake helper follows the E13S1 fake-CLI pattern — the real
// varlock helper binary is never a test dependency (WP E14S1
// acceptance 2).

// fakeHardwareClient is the hand-written HelperClient fake for value
// building and lock-free dispatch tests: the payload is the plaintext
// with a marker prefix.
type fakeHardwareClient struct {
	encryptErr error
}

const fakeHWPrefix = "cmd-fake-hw:"

func (f *fakeHardwareClient) Encrypt(_ context.Context, plaintext []byte) ([]byte, error) {
	if f.encryptErr != nil {
		return nil, f.encryptErr
	}
	return []byte(fakeHWPrefix + string(plaintext)), nil
}

func (f *fakeHardwareClient) Decrypt(_ context.Context, payload []byte) ([]byte, error) {
	plaintext, ok := strings.CutPrefix(string(payload), fakeHWPrefix)
	if !ok {
		return nil, errors.New("fakeHardwareClient: payload is not fake-framed")
	}
	return []byte(plaintext), nil
}

// statefulHardwareClient is a fakeHardwareClient that fails the
// failOn-th Encrypt call (1-based; 0 = never fail) — a helper that
// dies mid-batch, the realistic fallback scenario.
type statefulHardwareClient struct {
	*fakeHardwareClient
	failOn int
	calls  int
}

func (f *statefulHardwareClient) Encrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	f.calls++
	if f.failOn == f.calls {
		return nil, errors.New("TPM busy")
	}
	return f.fakeHardwareClient.Encrypt(ctx, plaintext)
}

// fakeInvalidator is the hand-written sessionInvalidator fake for the
// lock tests.
type fakeInvalidator struct {
	err   error
	calls int
}

func (f *fakeInvalidator) InvalidateSession(context.Context) error {
	f.calls++
	return f.err
}

// The retry budget stays far below the test timeout: exec of a freshly
// written fake helper hits ETXTBSY under load (house precedent: PR #58 /
// internal/migrate). Only ETXTBSY is retried.
const (
	etxtbsyRetryBudget  = 5 * time.Second
	etxtbsyRetryBackoff = 50 * time.Millisecond
)

// warmFakeHelper execs the fake script once before the command under
// test, retrying only a transient ETXTBSY — any other outcome (success
// or a CLI-level failure) means the exec window is clear.
func warmFakeHelper(t *testing.T, bin string) {
	t.Helper()
	deadline := time.Now().Add(etxtbsyRetryBudget)
	for attempt := 1; ; attempt++ {
		_, err := encryption.NewExecHelper(bin).Decrypt(t.Context(), []byte("warmup"))
		if !errors.Is(err, syscall.ETXTBSY) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("fake helper still ETXTBSY after %d attempts", attempt)
		}
		t.Logf("warmup attempt %d: %v; retrying", attempt, err)
		time.Sleep(etxtbsyRetryBackoff)
	}
}

// writeFakeHelperScript writes an executable POSIX shell script standing
// in for the varlock native helper: a data-preserving encrypt/decrypt
// pair over the documented JSON CLI (encrypt echoes its stdin base64 as
// the ciphertext; decrypt base64-decodes its stdin back). Test values
// must be quote-free ASCII for the JSON interpolation.
func writeFakeHelperScript(t *testing.T, dir, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake helper is a POSIX shell script")
	}
	path := filepath.Join(dir, "varlock-local-encrypt")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatalf("write fake helper: %v", err)
	}
	return path
}

// dataPreservingHelperScript is the fake script body described above.
const dataPreservingHelperScript = `VL_FAKE_STDIN=$(cat)
case "$1" in
  encrypt) printf '{"ok":true,"ciphertext":"%s"}\n' "$VL_FAKE_STDIN" ;;
  decrypt) printf '{"ok":true,"plaintext":"%s"}\n' "$(printf '%s' "$VL_FAKE_STDIN" | base64 -d)" ;;
  *) printf '{"error":"unknown command %s"}\n' "$1" >&2; exit 1 ;;
esac
`

// fakeHelperEnv builds an encryptEnv whose detectHelper seam drives the
// fake helper script at path.
func fakeHelperEnv(t *testing.T, store *encryption.Store, stdin io.Reader, bin string) encryptEnv {
	t.Helper()
	return encryptEnv{
		stdin: stdin,
		store: func() (*encryption.Store, error) { return store, nil },
		detectHelper: func() (encryption.HelperClient, string) {
			return encryption.NewExecHelper(bin), bin
		},
	}
}

// hardwareValue builds the golock("local:<base64>") raw value of
// plaintext through the hardware backend over client.
func hardwareValue(t *testing.T, client encryption.HelperClient, plaintext string) string {
	t.Helper()
	envelope, err := encryption.NewHardwareBackend(client).Encrypt(t.Context(), []byte(plaintext))
	if err != nil {
		t.Fatalf("hardware encrypt: %v", err)
	}
	return `golock("local:` + base64.StdEncoding.EncodeToString(envelope) + `")`
}

// envelopeBackendOf decodes the base64 ciphertext line on stdout and
// reports its backend byte.
func envelopeBackendOf(t *testing.T, stdout string) (uint8, []byte) {
	t.Helper()
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	if len(lines) != 1 || lines[0] == "" {
		t.Fatalf("stdout = %q, want exactly one ciphertext line", stdout)
	}
	envelope, err := base64.StdEncoding.DecodeString(lines[0])
	if err != nil {
		t.Fatalf("stdout is not valid base64 ciphertext: %v", err)
	}
	backend, err := encryption.BackendOf(envelope)
	if err != nil {
		t.Fatalf("ciphertext is not a GLEN envelope: %v", err)
	}
	return backend, envelope
}

func TestEncryptHardwareViaCLI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake")
	}
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	bin := writeFakeHelperScript(t, dir, dataPreservingHelperScript)
	warmFakeHelper(t, bin)
	env := fakeHelperEnv(t, store, strings.NewReader("s3cret-value\n"), bin)

	code, stdout, stderr := runEncryptCmd(t, env, "encrypt")
	if code != 0 {
		t.Fatalf("encrypt exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	// stdout carries ONLY the ciphertext; the envelope is a hardware
	// one (backend 0x02) and the status names the backend + helper key.
	if strings.Contains(stdout, "encrypted") {
		t.Errorf("stdout carries status text: %q", stdout)
	}
	backend, _ := envelopeBackendOf(t, stdout)
	if backend != encryption.BackendHardwareHelper {
		t.Errorf("backend = 0x%02x, want 0x%02x", backend, encryption.BackendHardwareHelper)
	}
	for _, want := range []string{"hardware backend", encryption.HelperDefaultKeyID} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to mention %q", stderr, want)
		}
	}
	// The fake helper's data-preserving round trip proves the payload
	// stayed opaque end to end.
	if got := decryptHardwareStdout(t, bin, stdout); got != "s3cret-value" {
		t.Errorf("round-trip = %q, want s3cret-value", got)
	}
}

// decryptHardwareStdout decrypts the base64 ciphertext line on stdout
// through the fake helper (the round-trip contract).
func decryptHardwareStdout(t *testing.T, bin, stdout string) string {
	t.Helper()
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	envelope, err := base64.StdEncoding.DecodeString(lines[0])
	if err != nil {
		t.Fatalf("stdout is not valid base64: %v", err)
	}
	plaintext, err := encryption.NewHardwareBackend(encryption.NewExecHelper(bin)).Decrypt(t.Context(), envelope)
	if err != nil {
		t.Fatalf("hardware decrypt: %v", err)
	}
	return string(plaintext)
}

func TestEncryptHardwareBatchViaCLI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake")
	}
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	path := cryptotest.WriteFile(t, dir, ".env", "# @public\nPUBLIC_VAR=pub\nSECRET_VAR=hunter2\n")
	bin := writeFakeHelperScript(t, dir, dataPreservingHelperScript)
	warmFakeHelper(t, bin)
	env := fakeHelperEnv(t, store, strings.NewReader(""), bin)

	code, stdout, stderr := runEncryptCmd(t, env, "encrypt", "--file", path)
	if code != 0 {
		t.Fatalf("encrypt --file exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no output in --file mode", stdout)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	line := valueLine(t, string(data), "SECRET_VAR")
	envelope, ok, gerr := golockLocalEnvelope(line)
	if !ok || gerr != nil {
		t.Fatalf("SECRET_VAR not encrypted: %q (%v)", line, gerr)
	}
	if backend, _ := encryption.BackendOf(envelope); backend != encryption.BackendHardwareHelper {
		t.Errorf("batch wrote backend 0x%02x, want 0x%02x", backend, encryption.BackendHardwareHelper)
	}
	if !strings.Contains(stderr, "hardware") || !strings.Contains(stderr, "encrypted 1 value(s)") {
		t.Errorf("stderr = %q, want the hardware batch status", stderr)
	}
	// The @public value stayed plaintext.
	if !strings.Contains(string(data), "PUBLIC_VAR=pub") {
		t.Errorf("public value changed:\n%s", data)
	}
}

func TestEncryptHardwareFailureFallsBackToFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake")
	}
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	bin := writeFakeHelperScript(t, dir, "printf '{\"error\":\"TPM unavailable\"}\\n'\nexit 1\n")
	warmFakeHelper(t, bin)
	env := fakeHelperEnv(t, store, strings.NewReader("s3cret-value\n"), bin)

	code, stdout, stderr := runEncryptCmd(t, env, "encrypt")
	if code != 0 {
		t.Fatalf("encrypt exit = %d, want 0 via fallback (stderr: %s)", code, stderr)
	}
	// Loud-once warning, then the file backend: the envelope is 0x01
	// and decryptable with the store key.
	if !strings.Contains(stderr, "warning") || !strings.Contains(stderr, "TPM unavailable") ||
		!strings.Contains(stderr, "falling back to the file backend") {
		t.Errorf("stderr = %q, want the fallback warning", stderr)
	}
	backend, envelope := envelopeBackendOf(t, stdout)
	if backend != encryption.BackendFileECIES {
		t.Errorf("backend = 0x%02x, want 0x%02x (file fallback)", backend, encryption.BackendFileECIES)
	}
	kp, err := store.Load(encryption.DefaultKeyID)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	plaintext, err := encryption.Decrypt(kp.Private, envelope)
	if err != nil || string(plaintext) != "s3cret-value" {
		t.Errorf("fallback round-trip = %q (%v), want s3cret-value", plaintext, err)
	}
}

// TestEncryptHardwareBatchMixedStatusLine pins E14S1 bug round 1,
// finding 2: a hardware failure on the 2nd of 3 encrypts splits the
// batch across backends, and the status line must report the true split
// (1 hardware + 2 file, each with its own key) instead of a single
// sticky backend label.
func TestEncryptHardwareBatchMixedStatusLine(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	path := cryptotest.WriteFile(t, dir, ".env", "A=a-value\nB=b-value\nC=c-value\n")
	client := &statefulHardwareClient{fakeHardwareClient: &fakeHardwareClient{}, failOn: 2}
	env := encryptEnv{
		stdin: strings.NewReader(""),
		store: func() (*encryption.Store, error) { return store, nil },
		detectHelper: func() (encryption.HelperClient, string) {
			return client, "fake-helper"
		},
	}

	code, _, stderr := runEncryptCmd(t, env, "encrypt", "--file", path)
	if code != 0 {
		t.Fatalf("encrypt --file exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	// A goes through the helper (call 1), B fails the helper (call 2 →
	// loud-once warning), C never reaches the helper.
	if client.calls != 2 {
		t.Errorf("helper encrypt calls = %d, want 2", client.calls)
	}
	if !strings.Contains(stderr, "warning") || !strings.Contains(stderr, "falling back to the file backend") {
		t.Errorf("stderr = %q, want the loud-once fallback warning", stderr)
	}
	if !strings.Contains(stderr, "encrypted 3 value(s)") {
		t.Errorf("stderr = %q, want the 3-value summary", stderr)
	}
	for _, want := range []string{
		`1 via hardware backend (key "` + encryption.HelperDefaultKeyID + `")`,
		`2 via file backend (key "` + encryption.DefaultKeyID + `")`,
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to mention %q", stderr, want)
		}
	}
	if sticky := `(key "` + encryption.DefaultKeyID + `", file backend`; strings.Contains(stderr, sticky) {
		t.Errorf("stderr = %q, want the split, not the sticky single-backend label %q", stderr, sticky)
	}

	// The file really holds the split: A is a hardware envelope that
	// decrypts via the helper fake, B/C are file envelopes that decrypt
	// via the store key.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	kp, err := store.Load(encryption.DefaultKeyID)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	hwBackend := encryption.NewHardwareBackend(client)
	for key, want := range map[string]string{"A": "a-value", "B": "b-value", "C": "c-value"} {
		envelope, ok, gerr := golockLocalEnvelope(valueLine(t, string(data), key))
		if !ok || gerr != nil {
			t.Fatalf("key %q not encrypted: %v", key, gerr)
		}
		backend, berr := encryption.BackendOf(envelope)
		if berr != nil {
			t.Fatalf("key %q: %v", key, berr)
		}
		var plaintext []byte
		switch key {
		case "A":
			if backend != encryption.BackendHardwareHelper {
				t.Errorf("A backend = 0x%02x, want 0x%02x (hardware)", backend, encryption.BackendHardwareHelper)
			}
			plaintext, err = hwBackend.Decrypt(t.Context(), envelope)
		default:
			if backend != encryption.BackendFileECIES {
				t.Errorf("%s backend = 0x%02x, want 0x%02x (file)", key, backend, encryption.BackendFileECIES)
			}
			plaintext, err = encryption.Decrypt(kp.Private, envelope)
		}
		if err != nil || string(plaintext) != want {
			t.Errorf("key %q round-trip = %q (%v), want %q", key, plaintext, err, want)
		}
	}
}

func TestEncryptKeyWithHardwareConflicts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake")
	}
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	bin := writeFakeHelperScript(t, dir, dataPreservingHelperScript)
	warmFakeHelper(t, bin)
	env := fakeHelperEnv(t, store, strings.NewReader("value\n"), bin)

	code, stdout, stderr := runEncryptCmd(t, env, "encrypt", "--key", "some-key")
	if code == 0 {
		t.Fatal("encrypt --key with an active hardware backend exited 0, want failure")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no ciphertext on the conflict error", stdout)
	}
	for _, want := range []string{"--key", "hardware", encryption.HelperDefaultKeyID} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to mention %q", stderr, want)
		}
	}
}

func TestRevealHardwareViaCLI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake")
	}
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	client := &fakeHardwareClient{}
	cryptotest.WriteFile(t, dir, ".env",
		"API_KEY="+hardwareValue(t, client, "hw-s3cret")+"\n")
	env := revealEnv{
		store: func() (*encryption.Store, error) { return store, nil },
		detectHelper: func() (encryption.HelperClient, string) {
			return client, "fake-helper"
		},
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newRevealCommand(&outBuf, &errBuf, env))
	code := cli.New(reg).Run([]string{"reveal", dir}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("reveal exit = %d, want 0 (stderr: %s)", code, errBuf.String())
	}
	if outBuf.String() != "API_KEY=hw-s3cret\n" {
		t.Errorf("stdout = %q, want the decrypted hardware value", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "hardware backend") {
		t.Errorf("stderr = %q, want the hardware-backend status note", errBuf.String())
	}
}

func TestRevealHardwareWithoutHelperFailsLoud(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	client := &fakeHardwareClient{}
	cryptotest.WriteFile(t, dir, ".env", "API_KEY="+hardwareValue(t, client, "hw-s3cret")+"\n")

	// Zero-value detectHelper: no helper available. The command must
	// fail loudly before any plaintext reaches stdout.
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newRevealCommand(&outBuf, &errBuf, revealEnv{
		store: func() (*encryption.Store, error) { return store, nil },
	}))
	code := cli.New(reg).Run([]string{"reveal", dir}, &outBuf, &errBuf)
	if code == 0 {
		t.Fatal("reveal with a hardware value and no helper exited 0, want failure")
	}
	if outBuf.String() != "" {
		t.Errorf("stdout = %q, want no plaintext before the failure", outBuf.String())
	}
	for _, want := range []string{"hardware", "native helper"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Errorf("stderr = %q, want it to mention %q", errBuf.String(), want)
		}
	}
}

func TestRevealMixedBackends(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	client := &fakeHardwareClient{}
	cryptotest.WriteFile(t, dir, ".env",
		"FILE_VAL="+cryptotest.LockValue(t, store, "", "file-value")+"\n"+
			"HW_VAL="+hardwareValue(t, client, "hw-value")+"\n")

	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newRevealCommand(&outBuf, &errBuf, revealEnv{
		store: func() (*encryption.Store, error) { return store, nil },
		detectHelper: func() (encryption.HelperClient, string) {
			return client, "fake-helper"
		},
	}))
	code := cli.New(reg).Run([]string{"reveal", dir}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("reveal exit = %d, want 0 (stderr: %s)", code, errBuf.String())
	}
	if outBuf.String() != "FILE_VAL=file-value\nHW_VAL=hw-value\n" {
		t.Errorf("stdout = %q, want both backends' values", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "hardware backend") || !strings.Contains(errBuf.String(), "golock-default") {
		t.Errorf("stderr = %q, want the mixed-backend status", errBuf.String())
	}
}

func TestRevealKeyWithHardwareConflicts(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	client := &fakeHardwareClient{}
	cryptotest.WriteFile(t, dir, ".env", "HW_VAL="+hardwareValue(t, client, "hw-value")+"\n")

	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newRevealCommand(&outBuf, &errBuf, revealEnv{
		store: func() (*encryption.Store, error) { return store, nil },
		detectHelper: func() (encryption.HelperClient, string) {
			return client, "fake-helper"
		},
	}))
	code := cli.New(reg).Run([]string{"reveal", "--key", "some-key", dir}, &outBuf, &errBuf)
	if code == 0 {
		t.Fatal("reveal --key with hardware values exited 0, want failure")
	}
	if outBuf.String() != "" {
		t.Errorf("stdout = %q, want no plaintext on the conflict error", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "--key") {
		t.Errorf("stderr = %q, want the --key explanation", errBuf.String())
	}
}

func TestLockInvalidatesSession(t *testing.T) {
	t.Parallel()
	inv := &fakeInvalidator{}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newLockCommand(&outBuf, &errBuf, lockEnv{invalidate: inv}))

	code := cli.New(reg).Run([]string{"lock"}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("lock exit = %d, want 0 (stderr: %s)", code, errBuf.String())
	}
	if inv.calls != 1 {
		t.Errorf("invalidator calls = %d, want 1", inv.calls)
	}
	if outBuf.String() != "" {
		t.Errorf("stdout = %q, want no output", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "invalidated") {
		t.Errorf("stderr = %q, want the session-invalidated message", errBuf.String())
	}
}

func TestLockNoDaemonNothingToInvalidate(t *testing.T) {
	t.Parallel()
	inv := &fakeInvalidator{err: fmt.Errorf("probe: %w", encryption.ErrNoHelperDaemon)}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newLockCommand(&outBuf, &errBuf, lockEnv{invalidate: inv}))

	code := cli.New(reg).Run([]string{"lock"}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("lock exit = %d, want 0 (no daemon is nothing to lock)", code)
	}
	for _, want := range []string{"nothing to invalidate", "file backend"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Errorf("stderr = %q, want it to mention %q", errBuf.String(), want)
		}
	}
}

func TestLockDaemonErrorFails(t *testing.T) {
	t.Parallel()
	inv := &fakeInvalidator{err: errors.New("session store wedged")}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newLockCommand(&outBuf, &errBuf, lockEnv{invalidate: inv}))

	code := cli.New(reg).Run([]string{"lock"}, &outBuf, &errBuf)
	if code == 0 {
		t.Fatal("lock with a failing daemon exited 0, want failure (never fake success)")
	}
	if !strings.Contains(errBuf.String(), "session store wedged") {
		t.Errorf("stderr = %q, want the daemon error surfaced", errBuf.String())
	}
}

func TestListKeyBackendStatus(t *testing.T) {
	// Not parallel: the subtests use t.Setenv (forbidden under parallel).
	tests := []struct {
		name   string
		helper encryption.HelperClient
		path   string
		want   string
	}{
		{"file", nil, "", "encryption backend: file"},
		{"hardware", &fakeHardwareClient{}, "/opt/varlock/bin/varlock-local-encrypt", "encryption backend: hardware (/opt/varlock/bin/varlock-local-encrypt)"},
		{"hardware without path", &fakeHardwareClient{}, "", "encryption backend: hardware"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// t.Setenv forbids t.Parallel (the detection seam reads env).
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			var outBuf, errBuf bytes.Buffer
			reg := cli.NewRegistry()
			reg.Register(newListKeyCommand(&outBuf, &errBuf, listKeyEnv{
				detectHelper: func() (encryption.HelperClient, string) { return tc.helper, tc.path },
			}))
			code := cli.New(reg).Run([]string{"list-key"}, &outBuf, &errBuf)
			if code != 0 {
				t.Fatalf("list-key exit = %d, want 0 (stderr: %s)", code, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), tc.want) {
				t.Errorf("stderr = %q, want it to contain %q", errBuf.String(), tc.want)
			}
		})
	}
}

// TestLoadDecryptsHardwareValueE2E is the WP's e2e-style round trip
// through the production wiring: the fake helper sits on PATH, the load
// command's composition root auto-detects it, and a hardware-backend
// value decrypts at resolve time without any key store involvement.
func TestLoadDecryptsHardwareValueE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake")
	}
	binDir := t.TempDir()
	bin := writeFakeHelperScript(t, binDir, dataPreservingHelperScript)
	warmFakeHelper(t, bin)
	encryption.ResetHelperCache()
	t.Cleanup(encryption.ResetHelperCache)
	// The fake dir leads PATH (detection finds the fake first), and the
	// ambient PATH stays available so the script can use base64.
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	// Build the hardware value through the same fake helper.
	helper := encryption.NewExecHelper(bin)
	raw := hardwareValue(t, helper, "hw-s3cret")
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env", "API_KEY="+raw+"\n")

	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&outBuf, &errBuf))
	code := cli.New(reg).Run([]string{"load", dir}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("load exit = %d, want 0 (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "API_KEY=hw-s3cret") {
		t.Errorf("stdout = %q, want the decrypted hardware value", outBuf.String())
	}
	if strings.Contains(outBuf.String(), "local:") {
		t.Errorf("stdout carries the raw envelope: %q", outBuf.String())
	}
}

// TestRevealHardwareValueWithoutHelperE2E is the loud-failure half of
// the e2e pair: a hardware value on a host without the helper fails
// with the setup pointer instead of a silent wrong-key retry.
func TestRevealHardwareValueWithoutHelperE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake")
	}
	binDir := t.TempDir()
	bin := writeFakeHelperScript(t, binDir, dataPreservingHelperScript)
	warmFakeHelper(t, bin)
	encryption.ResetHelperCache()
	t.Cleanup(encryption.ResetHelperCache)
	t.Setenv("PATH", binDir)

	// Build the value while the helper "exists", then hide it.
	helper := encryption.NewExecHelper(bin)
	raw := hardwareValue(t, helper, "hw-s3cret")
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env", "API_KEY="+raw+"\n")

	t.Setenv("PATH", "")
	encryption.ResetHelperCache()

	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newRevealCommand(&outBuf, &errBuf, revealEnv{
		store:        func() (*encryption.Store, error) { return encryption.NewStore() },
		detectHelper: encryption.DetectHelper,
	}))
	code := cli.New(reg).Run([]string{"reveal", dir}, &outBuf, &errBuf)
	if code == 0 {
		t.Fatal("reveal of a hardware value without the helper exited 0, want failure")
	}
	if outBuf.String() != "" {
		t.Errorf("stdout = %q, want no plaintext before the failure", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "native helper") {
		t.Errorf("stderr = %q, want the helper setup pointer", errBuf.String())
	}
}

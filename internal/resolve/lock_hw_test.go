package resolve

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/load"
)

// fakeHardware is the hand-written HelperClient fake for the resolve
// tests (WP E14S1 acceptance 2): the payload is the plaintext with a
// marker prefix — opaque to everything except this fake.
type fakeHardware struct {
	encryptErr error
	encrypts   int
	decrypts   int
}

const fakeHWPrefix = "fake-hw:"

func (f *fakeHardware) Encrypt(_ context.Context, plaintext []byte) ([]byte, error) {
	if f.encryptErr != nil {
		return nil, f.encryptErr
	}
	f.encrypts++
	return []byte(fakeHWPrefix + string(plaintext)), nil
}

func (f *fakeHardware) Decrypt(_ context.Context, payload []byte) ([]byte, error) {
	f.decrypts++
	plaintext, ok := strings.CutPrefix(string(payload), fakeHWPrefix)
	if !ok {
		return nil, errors.New("fakeHardware: payload is not fake-framed")
	}
	return []byte(plaintext), nil
}

// hardwareRawValue encrypts plaintext through the hardware backend and
// returns the golock("local:<base64>") raw value.
func hardwareRawValue(t *testing.T, client encryption.HelperClient, plaintext string) string {
	t.Helper()
	envelope, err := encryption.NewHardwareBackend(client).Encrypt(t.Context(), []byte(plaintext))
	if err != nil {
		t.Fatalf("hardware encrypt: %v", err)
	}
	return `golock("local:` + base64.StdEncoding.EncodeToString(envelope) + `")`
}

// writtenBackEnvelope extracts the envelope of the single
// golock("local:<base64>") value in file content.
func writtenBackEnvelope(t *testing.T, content string) []byte {
	t.Helper()
	const prefix = `golock("local:`
	_, after, ok := strings.Cut(content, prefix)
	if !ok {
		t.Fatalf("no written-back golock() value in:\n%s", content)
	}
	rest := after
	before0, _, ok0 := strings.Cut(rest, `")`)
	if !ok0 {
		t.Fatalf("unterminated written-back value in:\n%s", content)
	}
	envelope, err := base64.StdEncoding.DecodeString(before0)
	if err != nil {
		t.Fatalf("written-back value is not valid base64: %v", err)
	}
	return envelope
}

func TestGolockHardwareDecryptRoundTrip(t *testing.T) {
	store, dir := testLock(t)
	client := &fakeHardware{}
	raw := hardwareRawValue(t, client, "hw-s3cret")
	path := writeEnvFile(t, dir, "API_KEY="+raw+"\n")

	eng := newTestEngine(nil, WithLock(LockOptions{
		Store:  store,
		Helper: client,
		Prompt: func(string) (string, error) { t.Fatal("prompt must not fire on decrypt"); return "", nil },
	}))
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res["API_KEY"] != "hw-s3cret" {
		t.Errorf("resolved %q, want hw-s3cret", res["API_KEY"])
	}
	if client.decrypts != 1 {
		t.Errorf("helper decrypts = %d, want 1", client.decrypts)
	}
	// Decrypt never writes back.
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(after) != "API_KEY="+raw+"\n" {
		t.Errorf("decrypt modified the file:\n%s", after)
	}
}

func TestGolockHardwareDecryptWithoutHelperFailsLoud(t *testing.T) {
	store, dir := testLock(t)
	// A hardware value exists (built here with the fake); the engine is
	// wired WITHOUT a helper — decryption must fail loudly with the
	// setup pointer, never fall back to the file key.
	raw := hardwareRawValue(t, &fakeHardware{}, "hw-s3cret")
	writeEnvFile(t, dir, "API_KEY="+raw+"\n")

	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	eng := newTestEngine(nil, WithLock(LockOptions{Store: store, Prompt: fixedPrompter(t)}))
	_, err = eng.Resolve(cfg)
	if err == nil {
		t.Fatal("resolve exited without error")
	}
	if !errors.Is(err, encryption.ErrNoHardwareBackend) {
		t.Errorf("err = %v, want ErrNoHardwareBackend", err)
	}
	if !strings.Contains(err.Error(), "native helper") {
		t.Errorf("err = %v, want the helper setup pointer", err)
	}
}

func TestGolockHardwareDecryptWithoutStore(t *testing.T) {
	// Hardware-backend values need no file key store at all.
	dir := t.TempDir()
	client := &fakeHardware{}
	raw := hardwareRawValue(t, client, "hw-s3cret")
	writeEnvFile(t, dir, "API_KEY="+raw+"\n")

	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	eng := newTestEngine(nil, WithLock(LockOptions{
		Helper: client,
		Prompt: func(string) (string, error) { t.Fatal("prompt must not fire on decrypt"); return "", nil },
	}))
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("resolve without store: %v", err)
	}
	if res["API_KEY"] != "hw-s3cret" {
		t.Errorf("resolved %q, want hw-s3cret", res["API_KEY"])
	}
}

func TestGolockMixedBackendsOneConfig(t *testing.T) {
	store, dir := testLock(t)
	client := &fakeHardware{}
	fileRaw := encryptValue(t, store, "file-value")
	hwRaw := hardwareRawValue(t, client, "hw-value")
	writeEnvFile(t, dir, "A="+fileRaw+"\nB="+hwRaw+"\n")

	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	eng := newTestEngine(nil, WithLock(LockOptions{Store: store, Helper: client, Prompt: fixedPrompter(t)}))
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res["A"] != "file-value" || res["B"] != "hw-value" {
		t.Errorf("resolved A=%q B=%q, want file-value / hw-value", res["A"], res["B"])
	}
}

func TestGolockPromptEncryptsViaHardware(t *testing.T) {
	store, dir := testLock(t)
	client := &fakeHardware{}
	writeEnvFile(t, dir, "NEW=golock(prompt)\n")

	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	eng := newTestEngine(nil, WithLock(LockOptions{
		Store:  store,
		Helper: client,
		Prompt: fixedPrompter(t, "prompted-secret"),
	}))
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res["NEW"] != "prompted-secret" {
		t.Errorf("resolved %q, want prompted-secret", res["NEW"])
	}
	if client.encrypts != 1 {
		t.Errorf("helper encrypts = %d, want 1", client.encrypts)
	}
	// The write-back is a hardware-backend envelope.
	data, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	envelope := writtenBackEnvelope(t, string(data))
	if backend, berr := encryption.BackendOf(envelope); berr != nil || backend != encryption.BackendHardwareHelper {
		t.Errorf("write-back backend = 0x%02x (%v), want 0x%02x", backend, berr, encryption.BackendHardwareHelper)
	}
}

func TestGolockPromptHardwareFailureFallsBackToFile(t *testing.T) {
	store, dir := testLock(t)
	client := &fakeHardware{encryptErr: errors.New("helper exploded")}
	var warnings []string
	writeEnvFile(t, dir, "NEW=golock(prompt)\n")

	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	eng := newTestEngine(nil, WithLock(LockOptions{
		Store:  store,
		Helper: client,
		Prompt: fixedPrompter(t, "prompted-secret"),
		Warn: func(format string, args ...any) {
			warnings = append(warnings, fmt.Sprintf(format, args...))
		},
	}))
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res["NEW"] != "prompted-secret" {
		t.Errorf("resolved %q, want prompted-secret", res["NEW"])
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "helper exploded") {
		t.Errorf("warnings = %q, want one hardware-failure warning", warnings)
	}
	// The write-back fell back to the file backend and is decryptable
	// with the store key.
	data, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	envelope := writtenBackEnvelope(t, string(data))
	if backend, _ := encryption.BackendOf(envelope); backend != encryption.BackendFileECIES {
		t.Errorf("write-back backend = 0x%02x, want 0x%02x (file fallback)", backend, encryption.BackendFileECIES)
	}
	kp, err := store.Load(DefaultKeyID)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	plaintext, err := encryption.Decrypt(kp.Private, envelope)
	if err != nil || string(plaintext) != "prompted-secret" {
		t.Errorf("fallback round-trip = %q (%v), want prompted-secret", plaintext, err)
	}
}

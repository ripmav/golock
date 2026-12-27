package encryption

import (
	"context"
	"crypto/ecdh"
	"errors"
	"strings"
	"testing"
)

// fakeHelper is the hand-written HelperClient fake (WP E14S1 acceptance
// 2): it treats the payload as opaque bytes — the fake "ciphertext" is
// the plaintext with a marker prefix — and never sees GLEN framing
// (HardwareBackend wraps it), proving the opacity separation.
type fakeHelper struct {
	encryptErr error
	decryptErr error

	lastPlaintext []byte
	lastPayload   []byte
	decryptCalls  int
}

const fakePayloadPrefix = "hw-fake-payload:"

// mustKeyPair generates a P-256 pair for the dispatch tests.
func mustKeyPair(t *testing.T) *KeyPair {
	t.Helper()
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate key pair: %v", err)
	}
	return &KeyPair{KeyID: "test", Private: priv, Public: pub}
}

// mustPub returns a fresh recipient public key.
func mustPub(t *testing.T) *ecdh.PublicKey {
	t.Helper()
	_, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate key pair: %v", err)
	}
	return pub
}

// fileEnvelopeFor encrypts "file-value" for kp (a pre-hybridization
// 0x01 envelope); the caller supplies the key pair so it can decrypt.
func fileEnvelopeFor(t *testing.T, kp *KeyPair) []byte {
	t.Helper()
	envelope, err := Encrypt(kp.Public, []byte("file-value"))
	if err != nil {
		t.Fatalf("encrypt file envelope: %v", err)
	}
	return envelope
}

// mustHardwareEnvelopeOf encrypts plaintext through the hardware backend.
func mustHardwareEnvelopeOf(t *testing.T, hw *HardwareBackend, plaintext string) []byte {
	t.Helper()
	envelope, err := hw.Encrypt(t.Context(), []byte(plaintext))
	if err != nil {
		t.Fatalf("hardware encrypt %q: %v", plaintext, err)
	}
	return envelope
}

func (f *fakeHelper) Encrypt(_ context.Context, plaintext []byte) ([]byte, error) {
	if f.encryptErr != nil {
		return nil, f.encryptErr
	}
	f.lastPlaintext = append([]byte(nil), plaintext...)
	return []byte(fakePayloadPrefix + string(plaintext)), nil
}

func (f *fakeHelper) Decrypt(_ context.Context, payload []byte) ([]byte, error) {
	f.decryptCalls++
	if f.decryptErr != nil {
		return nil, f.decryptErr
	}
	f.lastPayload = append([]byte(nil), payload...)
	plaintext, ok := strings.CutPrefix(string(payload), fakePayloadPrefix)
	if !ok {
		return nil, errors.New("fakeHelper: payload is not opaque-fake framed")
	}
	return []byte(plaintext), nil
}

// hardwareEnvelope builds a hardware-backend envelope with an arbitrary
// opaque payload (the framing under test, independent of any client).
func hardwareEnvelope(payload []byte) []byte {
	return sealHardwareEnvelope(payload)
}

func TestBackendOf(t *testing.T) {
	t.Parallel()
	fileEnv, err := Encrypt(mustPub(t), []byte("x"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	hwEnv := hardwareEnvelope([]byte("opaque"))
	tests := []struct {
		name     string
		envelope []byte
		want     uint8
		wantErr  error
	}{
		{"file backend", fileEnv, BackendFileECIES, nil},
		{"hardware backend", hwEnv, BackendHardwareHelper, nil},
		{"empty payload hardware", hardwareEnvelope(nil), BackendHardwareHelper, nil},
		{"truncated", []byte("GLEN\x01"), 0, ErrTruncated},
		{"bad magic", []byte("XXXX\x01\x01..."), 0, ErrUnsupported},
		{"bad version", append([]byte("GLEN\x02"), BackendFileECIES), 0, ErrUnsupported},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := BackendOf(tc.envelope)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("BackendOf err = %v, want %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("BackendOf = 0x%02x, want 0x%02x", got, tc.want)
			}
		})
	}
}

func TestHardwareBackendRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client := &fakeHelper{}
	hw := NewHardwareBackend(client)

	if hw.ID() != BackendHardwareHelper {
		t.Errorf("ID = 0x%02x, want 0x%02x", hw.ID(), BackendHardwareHelper)
	}
	for _, plaintext := range []string{"", "s3cret-value", "unicode — ✓"} {
		envelope, err := hw.Encrypt(ctx, []byte(plaintext))
		if err != nil {
			t.Fatalf("Encrypt(%q): %v", plaintext, err)
		}
		// The envelope carries the backend byte and the opaque payload —
		// never golock crypto structure.
		backend, err := BackendOf(envelope)
		if err != nil || backend != BackendHardwareHelper {
			t.Fatalf("BackendOf = 0x%02x (%v), want 0x%02x", backend, err, BackendHardwareHelper)
		}
		// The client saw the plaintext, not the framing.
		if string(client.lastPlaintext) != plaintext {
			t.Errorf("client plaintext = %q, want %q", client.lastPlaintext, plaintext)
		}
		got, err := hw.Decrypt(ctx, envelope)
		if err != nil {
			t.Fatalf("Decrypt(%q): %v", plaintext, err)
		}
		if string(got) != plaintext {
			t.Errorf("round-trip = %q, want %q", got, plaintext)
		}
		// The client saw exactly the opaque payload Encrypt produced
		// (the fake's marker framing, never the GLEN header).
		if want := fakePayloadPrefix + plaintext; string(client.lastPayload) != want {
			t.Errorf("decrypt payload = %q, want the opaque %q", client.lastPayload, want)
		}
	}
}

func TestHardwareBackendFraming(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	hw := NewHardwareBackend(&fakeHelper{})
	payload := []byte("opaque-payload")
	good := hardwareEnvelope(payload)

	tests := []struct {
		name     string
		envelope []byte
	}{
		{"truncated header", good[:hwHeaderLen-1]},
		{"empty envelope", nil},
		{"trailing garbage", append(append([]byte(nil), good...), 'x')},
		{"file backend envelope", fileEnvelopeFor(t, mustKeyPair(t))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := hw.Decrypt(ctx, tc.envelope); !errors.Is(err, ErrUnsupported) && !errors.Is(err, ErrTruncated) {
				t.Errorf("Decrypt err = %v, want ErrUnsupported or ErrTruncated", err)
			}
		})
	}

	// A declared length that under-reports the payload is truncation,
	// rejected before any helper call (the fake counts calls).
	client := &fakeHelper{}
	counting := NewHardwareBackend(client)
	liar := hardwareEnvelope(payload)
	liar[hwHeaderLen-1]-- // payloadLen 11 instead of 14
	if _, err := counting.Decrypt(ctx, liar); !errors.Is(err, ErrTruncated) {
		t.Errorf("Decrypt err = %v, want ErrTruncated", err)
	}
	if client.decryptCalls != 0 {
		t.Errorf("helper called %d times for a malformed envelope, want 0", client.decryptCalls)
	}
}

func TestHardwareBackendNilClient(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var hw *HardwareBackend
	if _, err := hw.Encrypt(ctx, []byte("x")); err == nil {
		t.Error("nil hardware backend Encrypt exited without error")
	}
	if _, err := hw.Decrypt(ctx, hardwareEnvelope([]byte("x"))); err == nil {
		t.Error("nil hardware backend Decrypt exited without error")
	}
}

func TestDecryptEnvelopeDispatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	kp := mustKeyPair(t)
	hw := NewHardwareBackend(&fakeHelper{})

	// 0x01 → file backend with the private key.
	fileEnv := fileEnvelopeFor(t, kp)
	got, err := DecryptEnvelope(ctx, fileEnv, kp.Private, nil)
	if err != nil || string(got) != "file-value" {
		t.Fatalf("file dispatch = %q (%v), want file-value", got, err)
	}
	// 0x02 → hardware backend.
	hwEnv := mustHardwareEnvelopeOf(t, hw, "hw-value")
	got, err = DecryptEnvelope(ctx, hwEnv, nil, hw)
	if err != nil || string(got) != "hw-value" {
		t.Fatalf("hardware dispatch = %q (%v), want hw-value", got, err)
	}
	// 0x02 without a helper fails loudly — never a file-key retry.
	if _, err := DecryptEnvelope(ctx, hwEnv, kp.Private, nil); !errors.Is(err, ErrNoHardwareBackend) {
		t.Errorf("hardware dispatch without helper err = %v, want ErrNoHardwareBackend", err)
	}
	// 0x01 without a private key fails.
	if _, err := DecryptEnvelope(ctx, fileEnv, nil, hw); err == nil {
		t.Error("file dispatch without private key exited without error")
	}
	// An unknown backend id is unsupported.
	unknown := append(append([]byte("GLEN"), Version), 0x03)
	unknown = append(unknown, make([]byte, headerLen-len(magic)-versionLen-backendLen)...)
	if _, err := DecryptEnvelope(ctx, unknown, kp.Private, hw); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unknown backend err = %v, want ErrUnsupported", err)
	}
	// Garbage fails before dispatch.
	if _, err := DecryptEnvelope(ctx, []byte("nope-nope-nope-nope"), kp.Private, hw); !errors.Is(err, ErrUnsupported) {
		t.Errorf("garbage err = %v, want ErrUnsupported", err)
	}
}

// TestFileEnvelopeBackwardCompatibility pins acceptance criterion 1 of
// E14S1: 0x01 envelopes produced before hybridization stay readable —
// the backend-conditional parser branches on the backend byte without
// touching the 0x01 layout.
func TestFileEnvelopeBackwardCompatibility(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	kp := mustKeyPair(t)
	envelope := fileEnvelopeFor(t, kp)

	// The legacy direct path still works unchanged.
	got, err := Decrypt(kp.Private, envelope)
	if err != nil || string(got) != "file-value" {
		t.Fatalf("legacy Decrypt = %q (%v), want file-value", got, err)
	}
	// The new dispatch routes it to the same path.
	got, err = DecryptEnvelope(ctx, envelope, kp.Private, nil)
	if err != nil || string(got) != "file-value" {
		t.Fatalf("DecryptEnvelope = %q (%v), want file-value", got, err)
	}
	// And the file Decrypt still refuses a hardware envelope (a
	// ≥99-byte one reaches the backend check; shorter ones are caught
	// by the length check first).
	if _, err := Decrypt(kp.Private, hardwareEnvelope(make([]byte, 90))); !errors.Is(err, ErrUnsupported) {
		t.Errorf("file Decrypt on hardware envelope err = %v, want ErrUnsupported", err)
	}
}

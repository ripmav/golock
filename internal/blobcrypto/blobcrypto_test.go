package blobcrypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"testing/cryptotest"
)

// newDeterministicKey returns a key from a fixed random stream
// (crypto ignores custom readers since Go 1.26, so testing/cryptotest
// is the supported way to make crypto tests deterministic — no
// flakiness).
func newDeterministicKey(t *testing.T, seed uint64) Key {
	t.Helper()
	cryptotest.SetGlobalRandom(t, seed)
	hexKey, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	key, err := ParseKey(hexKey)
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	return key
}

func TestParseKey(t *testing.T) {
	lower := strings.Repeat("ab", KeyLen) // 64 lowercase hex chars
	upper := strings.ToUpper(lower)       // 64 uppercase hex chars
	tests := []struct {
		name    string
		in      string
		wantErr error
	}{
		{name: "valid lowercase", in: lower},
		{name: "valid uppercase", in: upper},
		{name: "too short", in: lower[:HexKeyLen-1], wantErr: ErrInvalidKey},
		{name: "too long", in: lower + "0", wantErr: ErrInvalidKey},
		{name: "empty", in: "", wantErr: ErrInvalidKey},
		{name: "non-hex", in: strings.Repeat("zz", KeyLen), wantErr: ErrInvalidKey},
		{name: "hex-like non-hex char", in: "g" + lower[1:], wantErr: ErrInvalidKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := ParseKey(tt.in)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("ParseKey(%q) error = %v, want %v", tt.in[:min(len(tt.in), 8)], err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseKey(%q): unexpected error: %v", tt.in[:8], err)
			}
			want, _ := hex.DecodeString(tt.in)
			if !bytes.Equal(key[:], want) {
				t.Errorf("ParseKey(%q) decoded %x, want %x", tt.in[:8], key[:], want)
			}
		})
	}
}

func TestKeyStringRoundTrip(t *testing.T) {
	in := strings.Repeat("0F", KeyLen)
	key, err := ParseKey(in)
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	if got := key.String(); got != strings.Repeat("0f", KeyLen) {
		t.Errorf("Key.String() = %q, want lowercase hex", got)
	}
}

func TestKeyFromEnv(t *testing.T) {
	valid := strings.Repeat("a5", KeyLen)
	tests := []struct {
		name    string
		env     map[string]string
		wantErr error
	}{
		{name: "set", env: map[string]string{KeyEnvVar: valid}},
		{name: "set with surrounding whitespace", env: map[string]string{KeyEnvVar: "  " + valid + "\n"}},
		{name: "unset", env: map[string]string{}, wantErr: ErrKeyUnset},
		{name: "empty", env: map[string]string{KeyEnvVar: ""}, wantErr: ErrKeyUnset},
		{name: "invalid", env: map[string]string{KeyEnvVar: "nothex"}, wantErr: ErrInvalidKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(k string) string { return tt.env[k] }
			key, err := KeyFromEnv(getenv)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("KeyFromEnv error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("KeyFromEnv: unexpected error: %v", err)
			}
			if key.String() != strings.ToLower(valid) {
				t.Error("KeyFromEnv returned the wrong key")
			}
		})
	}
}

func TestKeyFromEnvDefaultUsesProcessEnv(t *testing.T) {
	t.Setenv(KeyEnvVar, strings.Repeat("12", KeyLen))
	key, err := KeyFromEnvDefault()
	if err != nil {
		t.Fatalf("KeyFromEnvDefault: %v", err)
	}
	if key.String() != strings.Repeat("12", KeyLen) {
		t.Error("KeyFromEnvDefault returned the wrong key")
	}
}

func TestGenerate(t *testing.T) {
	first, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	second, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(first) != HexKeyLen {
		t.Errorf("Generate produced %d chars, want %d", len(first), HexKeyLen)
	}
	if _, err := hex.DecodeString(first); err != nil {
		t.Errorf("Generate output is not hex: %v", err)
	}
	if first == second {
		t.Error("Generate returned the same key twice")
	}
	if _, err := ParseKey(first); err != nil {
		t.Errorf("ParseKey(Generate()): %v", err)
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := newDeterministicKey(t, 0x4536533101) // "E6S1" + 01

	large := make([]byte, 64*1024)
	if _, err := rand.Read(large); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	allBytes := make([]byte, 256)
	for i := range allBytes {
		allBytes[i] = byte(i) // 0x00..0xff
	}

	tests := []struct {
		name      string
		plaintext []byte
	}{
		{name: "empty", plaintext: nil},
		{name: "small", plaintext: []byte("DATABASE_URL=postgres://localhost/db")},
		{name: "all byte values", plaintext: allBytes},
		{name: "large 64k", plaintext: large},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envelope, err := key.Encrypt(tt.plaintext)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			got, err := key.Decrypt(envelope)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(got, tt.plaintext) {
				t.Errorf("round-trip mismatch: got %d bytes, want %d", len(got), len(tt.plaintext))
			}
		})
	}
}

func TestEnvelopeShape(t *testing.T) {
	key := newDeterministicKey(t, 0x4536533102)
	plaintext := []byte("SECRET=hunter2")

	envelope, err := key.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !bytes.HasPrefix(envelope, []byte(magic)) {
		t.Fatalf("envelope does not start with magic %q: %q", magic, envelope)
	}
	payload, err := base64.StdEncoding.DecodeString(string(envelope[len(magic):]))
	if err != nil {
		t.Fatalf("envelope body is not standard base64: %v", err)
	}
	// iv (12) || ciphertext (== plaintext) || tag (16)
	if len(payload) != NonceLen+len(plaintext)+gcmTagLen {
		t.Errorf("payload length = %d, want %d", len(payload), NonceLen+len(plaintext)+gcmTagLen)
	}
}

func TestEncryptUsesFreshNonce(t *testing.T) {
	// Real (non-deterministic) randomness: the assertion is structural
	// (two encryptions must differ), so randomness cannot make this
	// flaky.
	key, err := ParseKey(strings.Repeat("cd", KeyLen))
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	plaintext := []byte("same plaintext")
	first, err := key.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	second, err := key.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Error("two encryptions of the same plaintext produced identical envelopes (nonce reuse?)")
	}
}

func TestDecryptRejectsBadInput(t *testing.T) {
	key := newDeterministicKey(t, 0x4536533103)
	otherKey, err := ParseKey(strings.Repeat("7e", KeyLen))
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	envelope, err := key.Encrypt([]byte("payload"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	tests := []struct {
		name        string
		input       []byte
		wantErr     error
		useOtherKey bool
	}{
		{name: "empty", input: nil, wantErr: ErrMalformed},
		{name: "magic only", input: []byte(magic), wantErr: ErrMalformed},
		{name: "varlock magic", input: []byte("varlock:v1:YWJj"), wantErr: ErrMalformed},
		{name: "wrong magic", input: append([]byte("golock:blob:v2:"), envelope[len(magic):]...), wantErr: ErrMalformed},
		{name: "invalid base64", input: []byte(magic + "!!!not base64!!!"), wantErr: ErrMalformed},
		{name: "payload too short", input: []byte(magic + base64.StdEncoding.EncodeToString(make([]byte, MinPayloadLen-1))), wantErr: ErrMalformed},
		{name: "tampered body", input: tamper(envelope), wantErr: ErrDecrypt},
		{name: "wrong key", input: envelope, wantErr: ErrDecrypt, useOtherKey: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := key
			if tt.useOtherKey {
				k = otherKey
			}
			got, err := k.Decrypt(tt.input)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Decrypt error = %v, want %v", err, tt.wantErr)
			}
			if got != nil {
				t.Error("Decrypt returned data together with an error")
			}
		})
	}
}

// tamper flips one base64 payload character so the decoded bytes
// change (authenticity must fail), without touching the magic.
func tamper(envelope []byte) []byte {
	out := append([]byte(nil), envelope...)
	i := len(out) - 1
	switch out[i] {
	case 'A':
		out[i] = 'B'
	default:
		out[i] = 'A'
	}
	return out
}

func TestErrorsDoNotLeakKeyMaterial(t *testing.T) {
	secret := strings.Repeat("9d", KeyLen)
	_, err := ParseKey("x" + secret[1:])
	if err == nil {
		t.Fatal("ParseKey accepted an invalid key")
	}
	if strings.Contains(err.Error(), secret) {
		t.Error("ParseKey error leaks the key material")
	}

	key, err := ParseKey(secret)
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	wrong, err := ParseKey(strings.Repeat("11", KeyLen))
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	envelope, err := key.Encrypt([]byte("payload"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := wrong.Decrypt(tamper(envelope)); err == nil {
		t.Fatal("Decrypt accepted a tampered envelope")
	} else if strings.Contains(err.Error(), secret) {
		t.Error("Decrypt error leaks the key material")
	}
}

func TestGoldenEnvelope(t *testing.T) {
	// Deterministic key + deterministic nonce stream => byte-identical
	// envelopes across runs, pinning the wire format.
	key := newDeterministicKey(t, 0x4536533104)
	envelope, err := key.Encrypt([]byte("golden"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	const golden = "golock:blob:v1:McsdXKgZoELLRSyZ0HprdHnG0+jJy6WTKqtSbPQSI4v+Yg=="
	if string(envelope) != golden {
		t.Errorf("envelope changed:\n got %s\nwant %s", envelope, golden)
	}
	got, err := key.Decrypt([]byte(golden))
	if err != nil {
		t.Fatalf("Decrypt(golden): %v", err)
	}
	if string(got) != "golden" {
		t.Errorf("Decrypt(golden) = %q, want %q", got, "golden")
	}
}

// FuzzDecrypt feeds arbitrary bytes to Decrypt with a fixed key: it
// must never panic, and success must yield a non-nil result.
func FuzzDecrypt(f *testing.F) {
	key := mustParseKey(f, strings.Repeat("3c", KeyLen))
	seedEnvelope, err := key.Encrypt([]byte("fuzz seed"))
	if err != nil {
		f.Fatalf("Encrypt: %v", err)
	}
	f.Add(seedEnvelope)
	f.Add([]byte(magic))
	f.Add(append([]byte(magic), seedEnvelope[len(magic):len(magic)+10]...))
	f.Add([]byte("varlock:v1:YWJjZGVm"))
	f.Add(make([]byte, 128))

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := key.Decrypt(data)
		if err != nil {
			return
		}
		if got == nil {
			t.Error("Decrypt returned nil plaintext without error")
		}
	})
}

func mustParseKey(f *testing.F, s string) Key {
	key, err := ParseKey(s)
	if err != nil {
		f.Fatalf("ParseKey: %v", err)
	}
	return key
}

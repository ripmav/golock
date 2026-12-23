package cache

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// TestSealOpenRoundTrip checks the entry crypto: seal produces a
// distinct payload per call (fresh nonce) and open returns the
// plaintext for the same keyID/key binding.
func TestSealOpenRoundTrip(t *testing.T) {
	t.Parallel()
	raw := mustParseKey(t, strings.Repeat("ab", 32))
	enc, err := deriveEncKey(raw[:])
	if err != nil {
		t.Fatalf("deriveEncKey: %v", err)
	}
	id := keyID(raw[:])

	sealed, err := seal(enc, id, "entry", []byte(`"hello"`))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	again, err := seal(enc, id, "entry", []byte(`"hello"`))
	if err != nil {
		t.Fatalf("seal again: %v", err)
	}
	if sealed == again {
		t.Error("seal produced identical payloads: the nonce is not fresh")
	}

	got, err := open(enc, id, "entry", sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(got) != `"hello"` {
		t.Errorf("open = %s, want %q", got, `"hello"`)
	}
}

// TestOpenBindingFailures checks the swap protection: the ciphertext
// is bound to its key id AND its entry key — reading it under any
// other binding (or with another encryption key, or tampered) fails
// with ErrDecrypt, never with plaintext.
func TestOpenBindingFailures(t *testing.T) {
	t.Parallel()
	raw := mustParseKey(t, strings.Repeat("cd", 32))
	enc, err := deriveEncKey(raw[:])
	if err != nil {
		t.Fatalf("deriveEncKey: %v", err)
	}
	id := keyID(raw[:])
	sealed, err := seal(enc, id, "alpha", []byte(`"secret"`))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	otherRaw := mustParseKey(t, strings.Repeat("ef", 32))
	otherEnc, err := deriveEncKey(otherRaw[:])
	if err != nil {
		t.Fatalf("deriveEncKey other: %v", err)
	}

	tests := []struct {
		name    string
		enc     [keyLen]byte
		id      string
		key     string
		payload string
	}{
		{"swapped entry key", enc, id, "beta", sealed},
		{"swapped key id", enc, keyID(otherRaw[:]), "alpha", sealed},
		{"wrong encryption key", otherEnc, id, "alpha", sealed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := open(tc.enc, tc.id, tc.key, tc.payload)
			if !errors.Is(err, ErrDecrypt) {
				t.Errorf("open error = %v, want ErrDecrypt", err)
			}
		})
	}

	t.Run("tampered payload", func(t *testing.T) {
		t.Parallel()
		payload, err := base64.StdEncoding.DecodeString(sealed)
		if err != nil {
			t.Fatalf("decode sealed: %v", err)
		}
		// Flip a bit in the ciphertext (past the nonce).
		payload[len(payload)-1] ^= 0x01
		tampered := base64.StdEncoding.EncodeToString(payload)
		if _, err := open(enc, id, "alpha", tampered); !errors.Is(err, ErrDecrypt) {
			t.Errorf("open error = %v, want ErrDecrypt", err)
		}
	})
}

// TestOpenMalformed covers the format errors: invalid base64 and an
// impossible length (below nonce+tag).
func TestOpenMalformed(t *testing.T) {
	t.Parallel()
	raw := mustParseKey(t, strings.Repeat("12", 32))
	enc, err := deriveEncKey(raw[:])
	if err != nil {
		t.Fatalf("deriveEncKey: %v", err)
	}
	id := keyID(raw[:])

	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"invalid base64", "not base64!!"},
		{"too short", base64.StdEncoding.EncodeToString(make([]byte, minPayloadLen-1))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := open(enc, id, "k", tc.payload); !errors.Is(err, ErrMalformed) {
				t.Errorf("open error = %v, want ErrMalformed", err)
			}
		})
	}
}

// TestKeyIDDerivation pins the key-id contract: deterministic, 16 hex
// characters, different raw keys yield different ids.
func TestKeyIDDerivation(t *testing.T) {
	t.Parallel()
	a := mustParseKey(t, strings.Repeat("aa", 32))
	a2 := mustParseKey(t, strings.Repeat("aa", 32))
	b := mustParseKey(t, strings.Repeat("bb", 32))
	if keyID(a[:]) != keyID(a2[:]) {
		t.Error("keyID is not deterministic for the same raw key")
	}
	if keyID(a[:]) == keyID(b[:]) {
		t.Error("different raw keys yielded the same key id")
	}
	if len(keyID(a[:])) != keyIDHexLen {
		t.Errorf("key id length = %d, want %d", len(keyID(a[:])), keyIDHexLen)
	}
}

// TestParseCacheKey covers the key validation: 64 hex characters
// (upper- or lowercase), everything else is rejected without echoing
// the material.
func TestParseCacheKey(t *testing.T) {
	t.Parallel()
	valid := strings.Repeat("ab", 32)
	got, err := parseCacheKey(valid)
	if err != nil {
		t.Fatalf("parseCacheKey valid: %v", err)
	}
	if got[0] != 0xab {
		t.Errorf("parseCacheKey decoded %x, want ab…", got[0])
	}
	upper, err := parseCacheKey(strings.ToUpper(valid))
	if err != nil {
		t.Fatalf("parseCacheKey uppercase: %v", err)
	}
	if upper != got {
		t.Error("uppercase and lowercase hex decoded differently")
	}

	for _, tc := range []struct {
		name  string
		input string
	}{
		{"too short", strings.Repeat("ab", 31)},
		{"too long", strings.Repeat("ab", 33)},
		{"non-hex", strings.Repeat("zz", 32)},
		{"empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := parseCacheKey(tc.input)
			if !errors.Is(err, ErrInvalidKey) {
				t.Errorf("parseCacheKey error = %v, want ErrInvalidKey", err)
			}
		})
	}
}

// TestKeyFromEnv covers the environment route: unset → ErrNoKey,
// malformed → ErrInvalidKey.
func TestKeyFromEnv(t *testing.T) {
	t.Parallel()
	_, err := keyFromEnv(func(string) string { return "" })
	if !errors.Is(err, ErrNoKey) {
		t.Errorf("keyFromEnv unset error = %v, want ErrNoKey", err)
	}
	_, err = keyFromEnv(func(string) string { return "nothex" })
	if !errors.Is(err, ErrInvalidKey) {
		t.Errorf("keyFromEnv invalid error = %v, want ErrInvalidKey", err)
	}
}

// mustParseKey parses a test key or fails the test.
func mustParseKey(t *testing.T, s string) cacheKey {
	t.Helper()
	k, err := parseCacheKey(s)
	if err != nil {
		t.Fatalf("parseCacheKey(%q): %v", s, err)
	}
	return k
}

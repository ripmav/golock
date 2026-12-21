package encryption

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"testing/cryptotest"
)

// newDeterministicKeyPair returns a key pair from a fixed random
// stream (crypto ignores custom readers since Go 1.26, so
// testing/cryptotest is the supported way to make crypto tests
// deterministic — no flakiness).
func newDeterministicKeyPair(t *testing.T) (*ecdh.PrivateKey, *ecdh.PublicKey) {
	t.Helper()
	cryptotest.SetGlobalRandom(t, 0x4535533101) // "E5S1" + 01
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	return priv, pub
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	// Real (non-deterministic) keys: the assertions are structural
	// (round-trip equality), so randomness cannot make this flaky.
	large := make([]byte, 4096)
	if _, err := rand.Read(large); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	binary := make([]byte, 256)
	for i := range binary {
		binary[i] = byte(i) // 0x00..0xff
	}

	tests := []struct {
		name      string
		plaintext []byte
	}{
		{"empty", nil},
		{"empty-slice", []byte{}},
		{"short-ascii", []byte("hunter2")},
		{"unicode", []byte("pässwörtchen — ✓ — Ω≈∞ π")},
		{"binary-all-bytes", binary},
		{"large-4k", large},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			priv, pub, err := GenerateKeyPair()
			if err != nil {
				t.Fatalf("GenerateKeyPair: %v", err)
			}
			envelope, err := Encrypt(pub, tc.plaintext)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			wantLen := headerLen + nonceLen + len(tc.plaintext) + tagLen
			if len(envelope) != wantLen {
				t.Errorf("envelope length = %d, want %d", len(envelope), wantLen)
			}
			got, err := Decrypt(priv, envelope)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Errorf("round-trip mismatch: got %q, want %q", got, tc.plaintext)
			}
		})
	}
}

func TestEncryptDecryptDeterministicKeys(t *testing.T) {
	priv, pub := newDeterministicKeyPair(t)
	plaintext := []byte("deterministic round trip")
	envelope, err := Encrypt(pub, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := Decrypt(priv, envelope)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("round-trip mismatch: got %q, want %q", got, plaintext)
	}
}

// TestEnvelopeComponents checks every payload constituent at its
// documented offset (magic, version, backend, ephemeralPub, nonce,
// ciphertext, tag) and cross-checks splitEnvelope (white-box).
func TestEnvelopeComponents(t *testing.T) {
	_, pub := newDeterministicKeyPair(t)
	plaintext := []byte("component check")
	envelope, err := Encrypt(pub, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	t.Run("magic", func(t *testing.T) {
		if got := string(envelope[:magicLen]); got != "GLEN" {
			t.Errorf("magic = %q, want %q", got, "GLEN")
		}
	})
	t.Run("version", func(t *testing.T) {
		if v := envelope[magicLen]; v != Version || Version != 0x01 {
			t.Errorf("version byte = 0x%02x, want 0x01", v)
		}
	})
	t.Run("backend", func(t *testing.T) {
		if b := envelope[magicLen+versionLen]; b != BackendFileECIES || BackendFileECIES != 0x01 {
			t.Errorf("backend byte = 0x%02x, want 0x01 (file backend)", b)
		}
	})
	t.Run("ephemeralPub", func(t *testing.T) {
		ephPub := envelope[magicLen+versionLen+backendLen : headerLen]
		if len(ephPub) != ephemeralPubL {
			t.Fatalf("ephemeralPub length = %d, want %d", len(ephPub), ephemeralPubL)
		}
		if ephPub[0] != 0x04 {
			t.Errorf("ephemeralPub prefix = 0x%02x, want 0x04 (uncompressed)", ephPub[0])
		}
		// Must be a valid P-256 point.
		if _, err := ecdh.P256().NewPublicKey(ephPub); err != nil {
			t.Errorf("ephemeralPub is not a valid P-256 point: %v", err)
		}
	})
	t.Run("nonce", func(t *testing.T) {
		nonce := envelope[headerLen : headerLen+nonceLen]
		if len(nonce) != nonceLen {
			t.Fatalf("nonce length = %d, want %d", len(nonce), nonceLen)
		}
		if bytes.Equal(nonce, make([]byte, nonceLen)) {
			t.Error("nonce is all zero")
		}
	})
	t.Run("ciphertext-and-tag", func(t *testing.T) {
		sealed := envelope[headerLen+nonceLen:]
		// GCM is a stream cipher: len(ct) == len(plaintext), tag appended.
		if len(sealed) != len(plaintext)+tagLen {
			t.Fatalf("ciphertext+tag length = %d, want %d", len(sealed), len(plaintext)+tagLen)
		}
		// The tag is the last 16 bytes of the sealed output.
		tag := sealed[len(sealed)-tagLen:]
		if len(tag) != tagLen {
			t.Errorf("tag length = %d, want %d", len(tag), tagLen)
		}
	})
	t.Run("splitEnvelope", func(t *testing.T) {
		header, nonce, sealed, err := splitEnvelope(envelope)
		if err != nil {
			t.Fatalf("splitEnvelope: %v", err)
		}
		if !bytes.Equal(header, envelope[:headerLen]) {
			t.Error("splitEnvelope header mismatch")
		}
		if !bytes.Equal(nonce, envelope[headerLen:headerLen+nonceLen]) {
			t.Error("splitEnvelope nonce mismatch")
		}
		if !bytes.Equal(sealed, envelope[headerLen+nonceLen:]) {
			t.Error("splitEnvelope sealed mismatch")
		}
	})
}

// TestFreshNonceAndEphemeralKey encrypts the same plaintext twice and
// verifies semantic security: nonce and ephemeral public key differ,
// while both envelopes decrypt to the same plaintext.
func TestFreshNonceAndEphemeralKey(t *testing.T) {
	_, pub := newDeterministicKeyPair(t)
	plaintext := []byte("same plaintext twice")

	env1, err := Encrypt(pub, plaintext)
	if err != nil {
		t.Fatalf("Encrypt #1: %v", err)
	}
	env2, err := Encrypt(pub, plaintext)
	if err != nil {
		t.Fatalf("Encrypt #2: %v", err)
	}

	if bytes.Equal(env1, env2) {
		t.Error("two encryptions of the same plaintext are identical")
	}
	if bytes.Equal(env1[headerLen:headerLen+nonceLen], env2[headerLen:headerLen+nonceLen]) {
		t.Error("nonce reused across encryptions")
	}
	eph1 := env1[magicLen+versionLen+backendLen : headerLen]
	eph2 := env2[magicLen+versionLen+backendLen : headerLen]
	if bytes.Equal(eph1, eph2) {
		t.Error("ephemeral public key reused across encryptions")
	}
}

func TestDecryptWrongKey(t *testing.T) {
	_, pubA := newDeterministicKeyPair(t)
	privB, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	envelope, err := Encrypt(pubA, []byte("for A only"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := Decrypt(privB, envelope); !errors.Is(err, ErrDecrypt) {
		t.Errorf("Decrypt with wrong key error = %v, want ErrDecrypt", err)
	}
}

func TestDecryptTampered(t *testing.T) {
	priv, pub := newDeterministicKeyPair(t)
	envelope, err := Encrypt(pub, []byte("tamper detection"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	tests := []struct {
		name    string
		offset  int
		wantErr error // nil = any error is fine (no panic)
	}{
		{"magic", 0, nil},
		{"magic-last", magicLen - 1, nil},
		{"version", magicLen, ErrUnsupported},
		{"backend", magicLen + versionLen, ErrUnsupported},
		{"ephemeralPub-first", magicLen + versionLen + backendLen, nil},
		{"ephemeralPub-last", headerLen - 1, nil},
		{"nonce-first", headerLen, nil},
		{"nonce-last", headerLen + nonceLen - 1, nil},
		{"ciphertext-first", headerLen + nonceLen, nil},
		{"ciphertext-last", len(envelope) - tagLen - 1, nil},
		{"tag-first", len(envelope) - tagLen, nil},
		{"tag-last", len(envelope) - 1, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tampered := bytes.Clone(envelope)
			tampered[tc.offset] ^= 0xFF
			_, err := Decrypt(priv, tampered)
			if err == nil {
				t.Fatal("Decrypt of tampered envelope succeeded, want error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestDecryptTruncated(t *testing.T) {
	priv, pub := newDeterministicKeyPair(t)
	envelope, err := Encrypt(pub, []byte("truncation checks"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	for n := range minEnvelopeLen {
		if _, err := Decrypt(priv, envelope[:n]); !errors.Is(err, ErrTruncated) {
			t.Fatalf("Decrypt of %d-byte prefix: error = %v, want ErrTruncated", n, err)
		}
	}
}

func TestEncryptDecryptBadKeys(t *testing.T) {
	t.Run("encrypt-nil-public", func(t *testing.T) {
		if _, err := Encrypt(nil, []byte("x")); err == nil {
			t.Error("Encrypt with nil public key succeeded, want error")
		}
	})
	t.Run("encrypt-x25519-public", func(t *testing.T) {
		x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		if _, err := Encrypt(x25519.PublicKey(), []byte("x")); err == nil {
			t.Error("Encrypt with X25519 public key succeeded, want error")
		}
	})
	t.Run("decrypt-nil-private", func(t *testing.T) {
		if _, err := Decrypt(nil, make([]byte, minEnvelopeLen)); err == nil {
			t.Error("Decrypt with nil private key succeeded, want error")
		}
	})
	t.Run("decrypt-x25519-private", func(t *testing.T) {
		x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		if _, err := Decrypt(x25519, make([]byte, minEnvelopeLen)); err == nil {
			t.Error("Decrypt with X25519 private key succeeded, want error")
		}
	})
}

// TestKeyDerivationBinding checks that the HKDF info binds both public
// keys: the same shared secret with swapped roles derives a different
// key (defense against key-substitution mistakes).
func TestKeyDerivationBinding(t *testing.T) {
	_, pub := newDeterministicKeyPair(t)
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	k1, err := deriveKey(shared, eph.PublicKey().Bytes(), pub.Bytes())
	if err != nil {
		t.Fatalf("deriveKey: %v", err)
	}
	k2, err := deriveKey(shared, pub.Bytes(), eph.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("deriveKey: %v", err)
	}
	if bytes.Equal(k1, k2) {
		t.Error("derived key ignores public-key order in HKDF info")
	}
	// Sanity: derivation is HKDF-SHA256 with the golock salt.
	want, err := hkdf.Key(sha256.New, shared, []byte(hkdfSalt),
		string(append(slices.Clone(eph.PublicKey().Bytes()), pub.Bytes()...)), aesKeyLen)
	if err != nil {
		t.Fatalf("hkdf.Key: %v", err)
	}
	if !bytes.Equal(k1, want) {
		t.Error("deriveKey does not match HKDF-SHA256(salt=golock-ecies-v1, info=ephPub||recipientPub)")
	}
}

// goldenEnvelope is a committed test vector: fixed random stream
// (cryptotest seed 0x4535533101), fixed plaintext, fixed key pair.
// It pins the envelope byte layout; if a future Go version changes how
// randomness is consumed, regenerate the vector (see
// docs/tasks/E5S1.log.md).
const (
	goldenSeed      = 0x4535533101
	goldenPlaintext = "golock goldensecret"
	goldenPrivHex   = "8739358803e82a60eaa1ffb7b26db97e74d7849fc56249d942a4fc673e17a7d4"
	goldenPubHex    = "04ab60f681a5a49c2a01084b586b1cef91d54b0b71965b9aa67d724d9c593a51bca1a8a276c65d13fe38a1b0c3036769311b64e0f6502803a8818aadc450c370cd"
	goldenEnvHex    = "474c454e01010445b4f92b251596b9541136ed5ef1ca88269abb97e7e20413f95774618e226e0e4b6429d867f6525164e01a695554f0b4f98f1b8912540d4dbbf2fc0fd5a5d28dc6df574fb388fba49fd3f6c90428b30957e4c80a01cbb768205c7b3f09a734a447d975c52dd8adec893e88ba218513"
)

func TestGoldenVector(t *testing.T) {
	cryptotest.SetGlobalRandom(t, goldenSeed)
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if got := hex.EncodeToString(priv.Bytes()); got != goldenPrivHex {
		t.Errorf("private key = %s, want %s", got, goldenPrivHex)
	}
	if got := hex.EncodeToString(pub.Bytes()); got != goldenPubHex {
		t.Errorf("public key = %s, want %s", got, goldenPubHex)
	}
	envelope, err := Encrypt(pub, []byte(goldenPlaintext))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if got := hex.EncodeToString(envelope); got != goldenEnvHex {
		t.Errorf("envelope = %s,\nwant %s\n(regenerate the vector if Go changed its random consumption)", got, goldenEnvHex)
	}

	// The committed envelope must decrypt with the committed key,
	// independent of any random stream.
	got, err := Decrypt(priv, mustHex(t, goldenEnvHex))
	if err != nil {
		t.Fatalf("Decrypt(golden): %v", err)
	}
	if string(got) != goldenPlaintext {
		t.Errorf("plaintext = %q, want %q", got, goldenPlaintext)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString: %v", err)
	}
	return b
}

// FuzzDecrypt feeds arbitrary bytes to Decrypt with a fixed key: it
// must never panic, and success must yield a non-nil result.
func FuzzDecrypt(f *testing.F) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		f.Fatalf("GenerateKeyPair: %v", err)
	}
	seed, err := Encrypt(pub, []byte("fuzz seed"))
	if err != nil {
		f.Fatalf("Encrypt: %v", err)
	}
	f.Add(seed)
	f.Add([]byte("GLEN"))
	f.Add(make([]byte, minEnvelopeLen))

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Decrypt(priv, data)
		if err != nil {
			return
		}
		if got == nil {
			t.Error("Decrypt returned nil plaintext without error")
		}
	})
}

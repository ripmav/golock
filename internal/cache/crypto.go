package cache

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
)

const (
	// keyLen is the cache key length in bytes (256 bit).
	keyLen = 32
	// hexKeyLen is the hex-encoded cache key length (64 characters).
	hexKeyLen = keyLen * 2
	// nonceLen is the AES-GCM standard nonce size.
	nonceLen = 12
	// gcmTagLen is the length of the GCM authentication tag appended
	// by cipher.AEAD.Seal.
	gcmTagLen = 16
	// keyIDHexLen is the length (hex characters) of the derived cache
	// key id — the cache file name component.
	keyIDHexLen = 16

	// keyIDPrefix domain-separates the key-id derivation.
	keyIDPrefix = "golock-cache-key-id-v1"
	// encKeySalt / encKeyInfo domain-separate the cache encryption
	// key from the raw GOLOCK_CACHE_KEY material and from the
	// _GOLOCK_ENV_KEY blob key (the same secret must never serve two
	// purposes with the same derived key).
	encKeySalt = "golock-cache-v1"
	encKeyInfo = "golock-cache-enc-v1"
	// entryAADPrefix domain-separates the per-entry AAD.
	entryAADPrefix = "golock-cache-entry-v1"
)

// cacheKey is the raw 256-bit cache key material (GOLOCK_CACHE_KEY).
type cacheKey [keyLen]byte

// keyFromEnv reads, validates and parses the cache key from the
// environment; it fails with ErrNoKey when unset and ErrInvalidKey on
// a malformed key (messages never echo the key material).
func keyFromEnv(getenv func(string) string) (cacheKey, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	s := getenv(KeyEnvVar)
	if s == "" {
		return cacheKey{}, ErrNoKey
	}
	return parseCacheKey(s)
}

// parseCacheKey validates s as a 64-character hex key (upper- or
// lowercase) and returns the decoded key.
func parseCacheKey(s string) (cacheKey, error) {
	if len(s) != hexKeyLen {
		return cacheKey{}, fmt.Errorf("%w: expected %d hex characters, got %d", ErrInvalidKey, hexKeyLen, len(s))
	}
	var k cacheKey
	if _, err := hex.Decode(k[:], []byte(s)); err != nil {
		return cacheKey{}, fmt.Errorf("%w: not a hex string", ErrInvalidKey)
	}
	return k, nil
}

// keyID derives the cache key id (the cache file name component) from
// the raw key material: the first keyIDHexLen hex characters of
// SHA-256(keyIDPrefix || raw). It is deterministic (rotation changes
// it), one-way (the secret is not reversible from the file name) and
// path-safe.
func keyID(raw []byte) string {
	m := sha256.New()
	_, _ = m.Write([]byte(keyIDPrefix))
	_, _ = m.Write(raw)
	sum := m.Sum(nil)
	return hex.EncodeToString(sum)[:keyIDHexLen]
}

// deriveEncKey derives the AES-256-GCM cache key from the raw material
// via HKDF-SHA256 (salt "golock-cache-v1"), domain-separated from the
// raw key and from _GOLOCK_ENV_KEY.
func deriveEncKey(raw []byte) ([keyLen]byte, error) {
	var enc [keyLen]byte
	key, err := hkdf.Key(sha256.New, raw, []byte(encKeySalt), encKeyInfo, keyLen)
	if err != nil {
		return enc, fmt.Errorf("cache: derive cache key: %w", err)
	}
	copy(enc[:], key)
	return enc, nil
}

// entryAAD builds the GCM AAD of one entry: the domain prefix, the
// cache key id and the cache key name. Binding all three makes a
// ciphertext unreadable outside its own file (keyID) and outside its
// own entry (key name) — the swap protection of §7.3.
func entryAAD(keyID, key string) []byte {
	return []byte(entryAADPrefix + "|" + keyID + "|" + key)
}

// ErrMalformed reports an entry payload with a wrong encoding or an
// impossible length.
var ErrMalformed = errors.New("cache: malformed entry")

// minPayloadLen is the shortest valid payload: nonce plus tag.
const minPayloadLen = nonceLen + gcmTagLen

// seal encrypts plaintext under enc with the entry AAD and returns
// base64(nonce || ciphertext || tag). Every call uses a fresh random
// nonce.
func seal(enc [keyLen]byte, keyID, key string, plaintext []byte) (string, error) {
	gcm, err := aead(enc)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("cache: generate nonce: %w", err)
	}
	// Seal appends the 16-byte GCM tag; the entry AAD binds the
	// ciphertext to keyID and key.
	sealed := gcm.Seal(nil, nonce, plaintext, entryAAD(keyID, key))
	payload := make([]byte, 0, nonceLen+len(sealed))
	payload = append(payload, nonce...)
	payload = append(payload, sealed...)
	return base64.StdEncoding.EncodeToString(payload), nil
}

// open decodes and decrypts a sealed payload under enc with the entry
// AAD. It fails with ErrMalformed on a wrong encoding/length and with
// ErrDecrypt when the tag does not verify (tampering, swapped entry,
// wrong key).
func open(enc [keyLen]byte, keyID, key, encoded string) ([]byte, error) {
	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 payload", ErrMalformed)
	}
	if len(payload) < minPayloadLen {
		return nil, fmt.Errorf("%w: payload too short: got %d bytes, want at least %d", ErrMalformed, len(payload), minPayloadLen)
	}
	gcm, err := aead(enc)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, payload[:nonceLen], payload[nonceLen:], entryAAD(keyID, key))
	if err != nil {
		// GCM open failures carry no useful detail; keep the message
		// generic so nothing about the failure leaks.
		return nil, fmt.Errorf("%w: entry is not authentic for this key", ErrDecrypt)
	}
	return plaintext, nil
}

// aead builds the AES-256-GCM AEAD for enc.
func aead(enc [keyLen]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(enc[:])
	if err != nil {
		return nil, fmt.Errorf("cache: new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cache: new gcm: %w", err)
	}
	return gcm, nil
}

// Package blobcrypto implements golock's own symmetric blob envelope
// (WP E6S1, Epic E6, Milestone 2) for frozen env files, the
// __GOLOCK_ENV blob and framework build output.
//
// The scheme is AES-256-GCM with a symmetric 256-bit key, inspired by
// the design documented in docs/varlock-functional-analysis.md §6.3, but
// — per ADR 0002 (docs/adr/0002-clean-room-formate.md) — it is a
// clean-room implementation with its own envelope: no varlock wire
// compatibility, no interop fixtures, varlock magic and
// `_VARLOCK_ENV_KEY` are not recognized.
//
// Cryptography (stdlib only, T1):
//
//   - AES-256-GCM for authenticated encryption (crypto/aes,
//     crypto/cipher) with a fresh 12-byte random nonce per
//     encryption (crypto/rand) and a 16-byte auth tag,
//   - the envelope prefix (magic) is used as GCM additional
//     authenticated data (AAD), so tampering with the prefix is
//     detected even if the prefix check were ever bypassed.
//
// Envelope format (text; own golock design, naming per D9):
//
//	"golock:blob:v1:" + base64(iv || ciphertext || tag)
//
// with base64 = standard alphabet (encoding/base64, with padding),
// iv = 12 random bytes, ciphertext = GCM-Seal output of the plaintext
// (len == len(plaintext)) and tag = the 16-byte GCM auth tag. The
// literal prefix magic || version byte ("golock:blob:v1:") is the AAD;
// version bumps get a new magic, so old envelopes fail closed.
//
// Key: 256-bit symmetric, represented as 64 lowercase-or-uppercase hex
// characters, provided via the environment variable `_GOLOCK_ENV_KEY`
// (D9 naming; see KeyEnvVar). There is deliberately no alias without
// the leading underscore: the underscore keeps the variable out of the
// POSIX-portable-name space and golock controls its own launch
// environments (frozen/run), so varlock's fallback alias (§6.3) is not
// needed. `Generate` produces fresh keys as 32 random bytes in hex —
// this helper is independent of the E5S2 P-256 generate-key command
// (internal/encryption), which manages a different key type.
//
// Package name rationale: the envelope is symmetric (unlike the
// ECIES envelope in internal/encryption, which needs the recipient's
// key pair), so a separate package keeps the two crypto schemes from
// leaking into each other's API; "blob" matches the artifacts it
// protects (frozen file, __GOLOCK_ENV blob, build output).
//
// Scope (E6S1): key parsing/validation + envelope encrypt/decrypt +
// key generation helper only. freeze (E6S2), frozen loading (E6S3) and
// the __GOLOCK_ENV blob wiring (E6S4) consume this package in later
// stories.
package blobcrypto

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// KeyLen is the symmetric key length in bytes (256 bit).
const KeyLen = 32

// HexKeyLen is the length of the hex representation of a key.
const HexKeyLen = KeyLen * 2

// NonceLen is the AES-GCM nonce length in bytes.
const NonceLen = 12

// KeyEnvVar is the environment variable carrying the hex key (D9:
// golock-flavored name; see the package doc for the alias decision).
const KeyEnvVar = "_GOLOCK_ENV_KEY"

// Errors reported by this package.
var (
	// ErrInvalidKey reports a key that is not exactly 64 hex
	// characters (wrong length or non-hex bytes).
	ErrInvalidKey = errors.New("blobcrypto: invalid key")

	// ErrKeyUnset reports a missing key environment variable.
	ErrKeyUnset = errors.New("blobcrypto: key environment variable not set")

	// ErrMalformed reports an envelope with a wrong magic, invalid
	// base64 or an impossible length.
	ErrMalformed = errors.New("blobcrypto: malformed envelope")

	// ErrDecrypt reports a failed decryption: the envelope was
	// tampered with or the key does not match.
	ErrDecrypt = errors.New("blobcrypto: decryption failed")
)

// Key is a symmetric AES-256 blob key.
type Key [KeyLen]byte

// ParseKey validates s as a 64-character hex key (upper- or
// lowercase) and returns the decoded 32-byte key. It fails with
// [ErrInvalidKey] on wrong length or non-hex characters; error
// messages never echo the offending key material.
func ParseKey(s string) (Key, error) {
	if len(s) != HexKeyLen {
		return Key{}, fmt.Errorf("%w: expected %d hex characters, got %d", ErrInvalidKey, HexKeyLen, len(s))
	}
	var k Key
	if _, err := hex.Decode(k[:], []byte(s)); err != nil {
		return Key{}, fmt.Errorf("%w: not a hex string: %w", ErrInvalidKey, err)
	}
	return k, nil
}

// String returns the lowercase hex representation of the key. Callers
// must treat the result as secret material (never log it).
func (k Key) String() string {
	return hex.EncodeToString(k[:])
}

// KeyFromEnv reads and parses the key from the environment variable
// [KeyEnvVar] using the given getenv function (os.Getenv in
// production; tests inject their own). It fails with [ErrKeyUnset] if
// the variable is unset or empty, and with [ErrInvalidKey] on bad
// format.
func KeyFromEnv(getenv func(string) string) (Key, error) {
	s := getenv(KeyEnvVar)
	if s == "" {
		return Key{}, fmt.Errorf("%w: %s", ErrKeyUnset, KeyEnvVar)
	}
	return ParseKey(strings.TrimSpace(s))
}

// Generate returns a fresh 256-bit key as 64 hex characters: 32 random
// bytes from crypto/rand. It is the generate-key helper for blob keys,
// separate from the E5S2 P-256 key generation in internal/encryption.
func Generate() (string, error) {
	buf := make([]byte, KeyLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("blobcrypto: generate key: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// envGetenv is the default getenv used by [KeyFromEnvDefault].
func envGetenv(key string) string { return os.Getenv(key) }

// KeyFromEnvDefault reads the blob key from the process environment
// via os.Getenv (see [KeyFromEnv]).
func KeyFromEnvDefault() (Key, error) {
	return KeyFromEnv(envGetenv)
}

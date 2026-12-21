package blobcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

const (
	// Magic prefixes every envelope and doubles as the GCM AAD, so
	// tampering with the prefix fails authentication. Version bumps
	// produce a new magic ("golock:blob:v2:"), keeping old envelopes
	// from being silently reinterpreted.
	magic = "golock:blob:v1:"

	// gcmTagLen is the length of the GCM authentication tag appended
	// by cipher.AEAD.Seal.
	gcmTagLen = 16

	// MinPayloadLen is the smallest valid base64 payload: nonce plus
	// tag, no plaintext.
	MinPayloadLen = NonceLen + gcmTagLen
)

// IsEnvelope reports whether data starts with the envelope magic. It
// is a cheap format hint for readers that accept both envelopes and
// plaintext documents (the frozen loader, E6S3): a true result does
// NOT guarantee a valid envelope — [Key.Decrypt] still verifies the
// full structure and the GCM tag (a magic-prefixed but otherwise
// corrupt file fails there with [ErrMalformed], never silently).
func IsEnvelope(data []byte) bool {
	return len(data) >= len(magic) && string(data[:len(magic)]) == magic
}

// Encrypt encrypts plaintext with the key and returns the envelope as
// text: magic + base64(iv || ciphertext || tag) (see the package doc).
// Every call uses a fresh random nonce, so encrypting the same
// plaintext twice yields different envelopes.
func (k Key) Encrypt(plaintext []byte) ([]byte, error) {
	gcm, err := k.aead()
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, NonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("blobcrypto: generate nonce: %w", err)
	}

	// Seal appends the 16-byte GCM tag; the magic prefix binds as AAD.
	sealed := gcm.Seal(nil, nonce, plaintext, []byte(magic))

	payload := make([]byte, 0, NonceLen+len(sealed))
	payload = append(payload, nonce...)
	payload = append(payload, sealed...)

	envelope := make([]byte, 0, len(magic)+base64.StdEncoding.EncodedLen(len(payload)))
	envelope = append(envelope, magic...)
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(payload)))
	base64.StdEncoding.Encode(encoded, payload)
	envelope = append(envelope, encoded...)
	return envelope, nil
}

// Decrypt parses and decrypts an envelope produced by Encrypt. It
// fails with [ErrMalformed] on a wrong magic, invalid base64 or an
// impossible length, and with [ErrDecrypt] if the tag does not verify
// (tampering or wrong key). As in internal/encryption, GCM open
// failures never reveal which part failed.
func (k Key) Decrypt(envelope []byte) ([]byte, error) {
	if !strings.HasPrefix(string(envelope), magic) {
		return nil, fmt.Errorf("%w: missing magic %q", ErrMalformed, magic)
	}
	body := envelope[len(magic):]
	payload, err := base64.StdEncoding.DecodeString(string(body))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 body: %w", ErrMalformed, err)
	}
	if len(payload) < MinPayloadLen {
		return nil, fmt.Errorf("%w: payload too short: got %d bytes, want at least %d", ErrMalformed, len(payload), MinPayloadLen)
	}

	gcm, err := k.aead()
	if err != nil {
		return nil, err
	}
	nonce := payload[:NonceLen]
	sealed := payload[NonceLen:]

	plaintext, err := gcm.Open(nil, nonce, sealed, []byte(magic))
	if err != nil {
		// GCM open failures carry no useful detail; keep the message
		// generic so nothing about the failure leaks.
		return nil, fmt.Errorf("%w: envelope is not authentic for this key", ErrDecrypt)
	}
	return plaintext, nil
}

// aead builds the AES-256-GCM AEAD for the key.
func (k Key) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, fmt.Errorf("blobcrypto: new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("blobcrypto: new gcm: %w", err)
	}
	return gcm, nil
}

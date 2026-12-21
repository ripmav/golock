// Package encryption implements golock's own end-to-end encryption for
// values at rest (WP E5S1, Epic E5, Milestone 2).
//
// The scheme is ECIES, inspired by the design documented in
// docs/varlock-functional-analysis.md §6.4, but — per ADR 0002
// (docs/adr/0002-clean-room-formate.md) — it is a clean-room
// implementation with its own envelope: no varlock wire compatibility,
// no interop fixtures.
//
// Cryptography (stdlib only, T1):
//
//   - P-256 ECDH for key agreement (crypto/ecdh, crypto/elliptic),
//   - HKDF-SHA256 for key derivation (crypto/hkdf) with salt
//     "golock-ecies-v1" and info = ephemeralPub || recipientPub, which
//     binds both public keys into the derived key,
//   - AES-256-GCM for authenticated encryption (crypto/cipher,
//     crypto/aes) with a fresh 12-byte nonce per encryption.
//
// Envelope format (binary; own golock design, naming per D9):
//
//	magic        4 B   "GLEN" (goLock ENvelope)
//	version      1 B   envelope format version, currently 0x01
//	backend      1 B   backend id: 0x01 = pure-Go file backend
//	                    (ADR 0005); hardware backends (backlog E14) get
//	                    their own ids so the format never breaks
//	ephemeralPub 65 B  uncompressed P-256 point (0x04 || X || Y)
//	nonce        12 B  AES-GCM nonce, unique per encryption
//	ciphertext   n B   encrypted plaintext (n == len(plaintext))
//	tag          16 B  GCM authentication tag (appended by AEAD.Seal)
//
// The prefix magic || version || backend || ephemeralPub is used as GCM
// additional authenticated data (AAD), so tampering with any header
// byte is detected on decrypt.
//
// Naming (D9): every identifier is golock-flavored ("GLEN",
// "golock-ecies-v1"), never varlock. The package name is
// internal/encryption — plain and descriptive; rationale in
// docs/tasks/E5S1.log.md.
//
// Scope (E5S1): pure cryptography + envelope only. Key storage/file
// backend (E5S2), value resolver (E5S3), CLI commands (E5S4) and
// hardware backends (E14) are separate stories.
package encryption

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
)

const (
	// Version is the envelope format version produced by this package.
	Version uint8 = 0x01

	// BackendFileECIES is the backend id of the pure-Go file backend
	// (ADR 0005). Hardware backends (backlog E14) will use their own
	// ids, so hybridization needs no format break.
	BackendFileECIES uint8 = 0x01
)

const (
	magic         = "GLEN"
	magicLen      = len(magic) // 4
	versionLen    = 1
	backendLen    = 1
	ephemeralPubL = 65 // uncompressed P-256 point: 0x04 || X(32) || Y(32)
	nonceLen      = 12 // AES-GCM standard nonce size
	tagLen        = 16 // GCM tag
	aesKeyLen     = 32 // AES-256
	p256ScalarLen = 32 // P-256 private scalar

	// headerLen is magic || version || backend || ephemeralPub; it also
	// serves as the GCM additional authenticated data (AAD).
	headerLen = magicLen + versionLen + backendLen + ephemeralPubL // 71

	// minEnvelopeLen is the shortest valid envelope (empty plaintext):
	// header + nonce + tag.
	minEnvelopeLen = headerLen + nonceLen + tagLen // 99
)

// hkdfSalt is the HKDF-SHA256 salt. Naming is golock-flavored per D9 —
// deliberately not varlock's salt (ADR 0002 clean-room).
const hkdfSalt = "golock-ecies-v1"

var (
	// ErrTruncated reports an envelope that is too short or has
	// component lengths that cannot add up.
	ErrTruncated = errors.New("encryption: envelope truncated")

	// ErrUnsupported reports an unknown magic, format version or
	// backend id.
	ErrUnsupported = errors.New("encryption: unsupported envelope")

	// ErrDecrypt reports a failed decryption: the envelope was
	// tampered with or the private key does not match the recipient
	// public key it was encrypted for.
	ErrDecrypt = errors.New("encryption: decryption failed")
)

// GenerateKeyPair generates a new P-256 key pair. Encrypt only needs
// the public key; Decrypt needs the private key. Key storage is out of
// scope (E5S2).
func GenerateKeyPair() (priv *ecdh.PrivateKey, pub *ecdh.PublicKey, err error) {
	priv, err = ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("encryption: generate key pair: %w", err)
	}
	return priv, priv.PublicKey(), nil
}

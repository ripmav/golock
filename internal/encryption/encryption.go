// Package encryption implements golock's end-to-end encryption for
// values at rest (WP E5S1, hybridized by E14S1).
//
// # Backends (ADR 0005)
//
// Two backends share the GLEN envelope, dispatched by the backend byte:
//
//   - 0x01 BackendFileECIES — the pure-Go file backend: ECIES, inspired
//     by docs/varlock-functional-analysis.md §6.4 but — per ADR 0002
//     (docs/adr/0002-clean-room-formate.md) — a clean-room implementation
//     with its own envelope: no varlock wire compatibility, no interop
//     fixtures. Cryptography is stdlib only (T1): P-256 ECDH key
//     agreement, HKDF-SHA256 derivation (salt "golock-ecies-v1", info =
//     ephemeralPub || recipientPub, binding both public keys into the
//     derived key) and AES-256-GCM with a fresh 12-byte nonce per
//     encryption. Keys are P-256 key pairs in the file key store.
//   - 0x02 BackendHardwareHelper — the native-helper hardware backend
//     (TPM on Linux/Windows, Secure Enclave on macOS; varlock's
//     user-installed helper binaries, detected at runtime per D10
//     option b — golock never bundles or downloads them). The helper's
//     ciphertext is an opaque payload (ADR 0005): golock code never
//     parses it beyond the helper's documented JSON CLI (HelperClient,
//     ExecHelper). One shared id covers all helper backends — which
//     helper produced the payload is a detection-time fact, not an
//     envelope fact; a future non-helper hardware backend gets its own
//     id. 0x01 is never reused.
//
// # Envelope formats (binary; naming per D9)
//
// File backend (backend 0x01):
//
//	magic        4 B   "GLEN" (goLock ENvelope)
//	version      1 B   envelope format version, currently 0x01
//	backend      1 B   0x01 (BackendFileECIES)
//	ephemeralPub 65 B  uncompressed P-256 point (0x04 || X || Y)
//	nonce        12 B  AES-GCM nonce, unique per encryption
//	ciphertext   n B   encrypted plaintext (n == len(plaintext))
//	tag          16 B  GCM authentication tag (appended by AEAD.Seal)
//
// The prefix magic || version || backend || ephemeralPub is used as GCM
// AAD, so tampering with any header byte is detected on decrypt.
//
// Hardware backend (backend 0x02, E14S1):
//
//	magic        4 B   "GLEN"
//	version      1 B   envelope format version, currently 0x01
//	backend      1 B   0x02 (BackendHardwareHelper)
//	payloadLen   4 B   uint32 big-endian payload length
//	payload      n B   the helper's opaque ciphertext (never parsed)
//
// The parser branches on the backend byte, so hybridization broke no
// format: existing 0x01 envelopes stay readable, and 0x02 envelopes
// carry no golock crypto structure at all (the helper's payload keeps
// its own integrity). The declared payload length must match the
// envelope exactly — truncation is rejected before any helper call.
// DecryptEnvelope dispatches on the backend byte; a 0x02 value with no
// helper available fails with ErrNoHardwareBackend (never a silent
// file-key retry).
//
// Naming (D9): every golock identifier is golock-flavored ("GLEN",
// "golock-ecies-v1"), never varlock; the one deliberate exception is
// HelperDefaultKeyID — the helper's own key namespace, spoken like any
// other documented helper protocol detail (E13S1 precedent). Rationale
// for the package name in docs/tasks/E5S1.log.md.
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
	// (ADR 0005). The hardware backend (BackendHardwareHelper, E14S1)
	// uses its own id, so hybridization needs no format break.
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
	// serves as the GCM AAD.
	headerLen = magicLen + versionLen + backendLen + ephemeralPubL // 71

	// minEnvelopeLen is the shortest valid envelope (empty plaintext):
	// header + nonce + tag.
	minEnvelopeLen = headerLen + nonceLen + tagLen // 99
)

// hkdfSalt is the HKDF-SHA256 salt; deliberately not varlock's salt
// (ADR 0002 clean-room, D9 naming).
const hkdfSalt = "golock-ecies-v1"

var (
	// ErrTruncated reports an envelope that is too short or has
	// component lengths that cannot add up.
	ErrTruncated = errors.New("encryption: envelope truncated")

	// ErrUnsupported reports an unknown magic, format version or
	// backend id.
	ErrUnsupported = errors.New("encryption: unsupported envelope")

	// ErrDecrypt reports a failed decryption: the envelope was tampered
	// with or the private key does not match the recipient public key
	// it was encrypted for.
	ErrDecrypt = errors.New("encryption: decryption failed")
)

// GenerateKeyPair generates a new P-256 key pair; Encrypt only needs
// the public key, Decrypt the private key. Key storage is out of scope
// (E5S2).
func GenerateKeyPair() (priv *ecdh.PrivateKey, pub *ecdh.PublicKey, err error) {
	priv, err = ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("encryption: generate key pair: %w", err)
	}
	return priv, priv.PublicKey(), nil
}

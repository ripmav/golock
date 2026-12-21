package encryption

import (
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// KeyFileFormatVersion is the version of the key-file JSON format
	// produced by this package. Bump on incompatible changes and
	// reject unknown versions on load (forward compatibility).
	KeyFileFormatVersion = 1

	// DefaultKeyID is the key id of the default key pair (D9:
	// golock-flavored, deliberately not varlock's "varlock-default").
	DefaultKeyID = "golock-default"

	// keyFileCurve is the recorded curve identifier. The file backend
	// (ADR 0005) only produces P-256 keys; the field exists so a
	// future format revision can introduce other curves without
	// ambiguity.
	keyFileCurve = "P-256"

	// maxKeyIDLen bounds key ids (a filename component).
	maxKeyIDLen = 64
)

// ErrKeyNotFound reports a key id with no key file in the store.
var ErrKeyNotFound = errors.New("encryption: key not found")

// KeyFile is the on-disk JSON representation of a stored P-256 key
// pair. It is golock's own format (ADR 0002 clean-room): the field
// names and layout are designed for this repo, with no varlock
// wire-compatibility claim — see docs/tasks/E5S2.log.md for the
// rationale.
//
// Example:
//
//	{
//	  "version": 1,
//	  "key_id": "golock-default",
//	  "curve": "P-256",
//	  "created_at": "2026-12-19T12:00:00Z",
//	  "public_key": "<130 hex chars, uncompressed P-256 point>",
//	  "private_key": "<64 hex chars, 32-byte P-256 scalar>"
//	}
type KeyFile struct {
	// Version is the KeyFileFormatVersion the file was written with.
	Version int `json:"version"`
	// KeyID is the id of the key pair (a single path-safe filename
	// component, see validKeyID).
	KeyID string `json:"key_id"`
	// Curve identifies the curve of the key pair ("P-256").
	Curve string `json:"curve"`
	// CreatedAt is the creation timestamp in RFC 3339 (UTC).
	CreatedAt string `json:"created_at"`
	// PublicKey is the hex-encoded uncompressed P-256 point
	// (0x04 || X || Y, 65 bytes -> 130 hex chars).
	PublicKey string `json:"public_key"`
	// PrivateKey is the hex-encoded 32-byte P-256 private scalar
	// (256-bit -> 64 hex chars).
	PrivateKey string `json:"private_key"`
}

// KeyPair is an in-memory key pair plus its store metadata.
type KeyPair struct {
	// KeyID is the id the pair is stored under.
	KeyID string
	// CreatedAt is when the pair was generated (UTC).
	CreatedAt time.Time
	// Private is the P-256 private key (needed for Decrypt).
	Private *ecdh.PrivateKey
	// Public is the P-256 public key (needed for Encrypt).
	Public *ecdh.PublicKey
}

// keyFile builds the JSON representation of kp.
func (kp *KeyPair) keyFile() (*KeyFile, error) {
	if kp.Private == nil || kp.Public == nil {
		return nil, errors.New("encryption: key pair has nil keys")
	}
	if kp.Private.Curve() != ecdh.P256() || kp.Public.Curve() != ecdh.P256() {
		return nil, errors.New("encryption: key pair is not P-256")
	}
	if kp.CreatedAt.IsZero() {
		return nil, errors.New("encryption: key pair has no creation time")
	}
	return &KeyFile{
		Version:    KeyFileFormatVersion,
		KeyID:      kp.KeyID,
		Curve:      keyFileCurve,
		CreatedAt:  kp.CreatedAt.UTC().Format(time.RFC3339),
		PublicKey:  hex.EncodeToString(kp.Public.Bytes()),
		PrivateKey: hex.EncodeToString(kp.Private.Bytes()),
	}, nil
}

// keyPair parses kf back into an in-memory key pair. It validates the
// format version, curve and key material.
func (kf *KeyFile) keyPair() (*KeyPair, error) {
	if kf.Version != KeyFileFormatVersion {
		return nil, fmt.Errorf("encryption: unsupported key file version %d (want %d)", kf.Version, KeyFileFormatVersion)
	}
	if kf.Curve != keyFileCurve {
		return nil, fmt.Errorf("encryption: unsupported key file curve %q (want %q)", kf.Curve, keyFileCurve)
	}
	if !validKeyID(kf.KeyID) {
		return nil, fmt.Errorf("encryption: invalid key id %q in key file", kf.KeyID)
	}
	createdAt, err := time.Parse(time.RFC3339, kf.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("encryption: key file created_at: %w", err)
	}
	privBytes, err := hex.DecodeString(kf.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("encryption: key file private_key: %w", err)
	}
	priv, err := ecdh.P256().NewPrivateKey(privBytes)
	if err != nil {
		return nil, fmt.Errorf("encryption: key file private_key: %w", err)
	}
	pubBytes, err := hex.DecodeString(kf.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("encryption: key file public_key: %w", err)
	}
	pub, err := ecdh.P256().NewPublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("encryption: key file public_key: %w", err)
	}
	if !pub.Equal(priv.PublicKey()) {
		return nil, errors.New("encryption: key file public/private key do not match")
	}
	return &KeyPair{
		KeyID:     kf.KeyID,
		CreatedAt: createdAt,
		Private:   priv,
		Public:    pub,
	}, nil
}

// validKeyID reports whether id is safe to use as a key id: a
// non-empty, bounded, path-safe component ([A-Za-z0-9._-], never "."
// or ".."). Key ids become filenames under the store's keys directory,
// so path separators and traversal are rejected.
func validKeyID(id string) bool {
	if id == "" || len(id) > maxKeyIDLen || id == "." || id == ".." {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	// Reject any residual traversal oddity ("..." contains "..").
	return !strings.Contains(id, "..")
}

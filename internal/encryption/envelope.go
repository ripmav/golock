package encryption

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// Encrypt encrypts plaintext for the holder of pub (ECIES: ephemeral
// P-256 ECDH + HKDF-SHA256 + AES-256-GCM) and returns the envelope in
// the format documented on the package. Only the public key is needed.
func Encrypt(pub *ecdh.PublicKey, plaintext []byte) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("encryption: nil recipient public key")
	}
	recipientPub := pub.Bytes()
	if pub.Curve() != ecdh.P256() || len(recipientPub) != ephemeralPubL {
		return nil, fmt.Errorf("encryption: recipient key is not P-256 (curve %v, %d bytes)", pub.Curve(), len(recipientPub))
	}

	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("encryption: generate ephemeral key: %w", err)
	}
	ephemeralPub := eph.PublicKey().Bytes()

	shared, err := eph.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("encryption: key agreement: %w", err)
	}
	key, err := deriveKey(shared, ephemeralPub, recipientPub)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("encryption: generate nonce: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("encryption: new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("encryption: new gcm: %w", err)
	}

	header := make([]byte, 0, headerLen)
	header = append(header, magic...)
	header = append(header, Version, BackendFileECIES)
	header = append(header, ephemeralPub...)

	// Seal appends the 16-byte GCM tag to the ciphertext.
	sealed := gcm.Seal(nil, nonce, plaintext, header)

	envelope := make([]byte, 0, headerLen+nonceLen+len(sealed))
	envelope = append(envelope, header...)
	envelope = append(envelope, nonce...)
	envelope = append(envelope, sealed...)
	return envelope, nil
}

// Decrypt decrypts an envelope produced by Encrypt using the recipient
// private key. It fails with [ErrDecrypt] if the envelope was tampered
// with or the key does not match.
func Decrypt(priv *ecdh.PrivateKey, envelope []byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("encryption: nil private key")
	}
	if priv.Curve() != ecdh.P256() || len(priv.Bytes()) != p256ScalarLen {
		return nil, fmt.Errorf("encryption: private key is not P-256 (curve %v, %d bytes)", priv.Curve(), len(priv.Bytes()))
	}

	header, nonce, sealed, err := splitEnvelope(envelope)
	if err != nil {
		return nil, err
	}
	ephemeralPub := header[magicLen+versionLen+backendLen:]

	eph, err := ecdh.P256().NewPublicKey(ephemeralPub)
	if err != nil {
		return nil, fmt.Errorf("encryption: ephemeral public key: %w", err)
	}
	shared, err := priv.ECDH(eph)
	if err != nil {
		return nil, fmt.Errorf("encryption: key agreement: %w", err)
	}
	key, err := deriveKey(shared, ephemeralPub, priv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("encryption: new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("encryption: new gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, sealed, header)
	if err != nil {
		// GCM open failures carry no useful detail; never leak which
		// part failed.
		return nil, fmt.Errorf("%w: envelope is not authentic for this key", ErrDecrypt)
	}
	return plaintext, nil
}

// deriveKey derives the 32-byte AES-256 key from the ECDH shared
// secret. The HKDF info binds ephemeral and recipient public keys, so
// a key derived for one recipient cannot be replayed against another.
func deriveKey(shared, ephemeralPub, recipientPub []byte) ([]byte, error) {
	info := make([]byte, 0, len(ephemeralPub)+len(recipientPub))
	info = append(info, ephemeralPub...)
	info = append(info, recipientPub...)
	key, err := hkdf.Key(sha256.New, shared, []byte(hkdfSalt), string(info), aesKeyLen)
	if err != nil {
		return nil, fmt.Errorf("encryption: derive key: %w", err)
	}
	return key, nil
}

// splitEnvelope validates the envelope prefix (magic, version,
// backend) and splits it into header (the GCM AAD), nonce and the
// sealed ciphertext||tag.
func splitEnvelope(envelope []byte) (header, nonce, sealed []byte, err error) {
	if len(envelope) < minEnvelopeLen {
		return nil, nil, nil, fmt.Errorf("%w: got %d bytes, want at least %d", ErrTruncated, len(envelope), minEnvelopeLen)
	}
	if string(envelope[:magicLen]) != magic {
		return nil, nil, nil, fmt.Errorf("%w: bad magic %q", ErrUnsupported, string(envelope[:magicLen]))
	}
	if v := envelope[magicLen]; v != Version {
		return nil, nil, nil, fmt.Errorf("%w: version 0x%02x", ErrUnsupported, v)
	}
	if b := envelope[magicLen+versionLen]; b != BackendFileECIES {
		return nil, nil, nil, fmt.Errorf("%w: backend 0x%02x", ErrUnsupported, b)
	}
	header = envelope[:headerLen]
	nonce = envelope[headerLen : headerLen+nonceLen]
	sealed = envelope[headerLen+nonceLen:]
	return header, nonce, sealed, nil
}

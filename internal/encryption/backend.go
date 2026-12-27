package encryption

import (
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// BackendHardwareHelper is the backend id of the native-helper hardware
// backend (TPM on Linux/Windows, Secure Enclave on macOS; E14S1, ADR 0005).
//
// One shared id covers all varlock-native-helper backends: per ADR 0005 the
// helper's ciphertext is a single opaque payload format, so the envelope
// parser needs no platform distinction — which helper produced the payload
// is a detection-time fact (the binary found on the host), not an envelope
// fact. A future hardware backend that is not a varlock helper gets its own
// id. 0x01 (BackendFileECIES) is never reused.
const BackendHardwareHelper uint8 = 0x02

// hwHeaderLen is the hardware envelope header: magic || version || backend
// || payloadLen (uint32 big-endian).
const hwHeaderLen = magicLen + versionLen + backendLen + 4 // 10

// ErrNoHardwareBackend reports a hardware-backend value (envelope backend
// 0x02) with no native helper available on this host. Decryption fails
// loudly instead of falling back to the file backend: a file-key retry
// would be a silent wrong-key decryption attempt (WP E14S1).
var ErrNoHardwareBackend = errors.New("encryption: hardware-backend value but no native helper is available — install the varlock helper (varlock-local-encrypt on Linux/Windows, VarlockEnclave on macOS) or decrypt on a machine that has it; see docs/architecture.md (Encryption backends)")

// BackendOf reports the backend id of an envelope (the byte after magic
// and version), validating those first.
func BackendOf(envelope []byte) (uint8, error) {
	if len(envelope) < magicLen+versionLen+backendLen {
		return 0, fmt.Errorf("%w: got %d bytes, want at least %d", ErrTruncated, len(envelope), magicLen+versionLen+backendLen)
	}
	if string(envelope[:magicLen]) != magic {
		return 0, fmt.Errorf("%w: bad magic %q", ErrUnsupported, string(envelope[:magicLen]))
	}
	if v := envelope[magicLen]; v != Version {
		return 0, fmt.Errorf("%w: version 0x%02x", ErrUnsupported, v)
	}
	return envelope[magicLen+versionLen], nil
}

// HardwareBackend adapts a [HelperClient] to the GLEN envelope format:
// [HardwareBackend.Encrypt] wraps the client's opaque payload in the
// backend-conditional hardware layout (backend byte [BackendHardwareHelper]),
// [HardwareBackend.Decrypt] unwraps that layout before handing the payload
// to the client. The payload itself stays opaque to golock (ADR 0005,
// ADR 0002 clean-room): only the framing is golock's.
type HardwareBackend struct {
	client HelperClient
}

// NewHardwareBackend returns a HardwareBackend driving client.
func NewHardwareBackend(client HelperClient) *HardwareBackend {
	return &HardwareBackend{client: client}
}

// ID returns the envelope backend id this backend writes and reads.
func (b *HardwareBackend) ID() uint8 { return BackendHardwareHelper }

// Encrypt returns a hardware-backend GLEN envelope for plaintext: the
// client's opaque payload, length-framed behind the backend-conditional
// header. The envelope layout is documented on the package.
func (b *HardwareBackend) Encrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	if b == nil || b.client == nil {
		return nil, errors.New("encryption: hardware backend has no helper client")
	}
	payload, err := b.client.Encrypt(ctx, plaintext)
	if err != nil {
		return nil, err
	}
	if uint64(len(payload)) > math.MaxUint32 {
		return nil, fmt.Errorf("encryption: hardware payload too large for the envelope framing: %d bytes", len(payload))
	}
	return sealHardwareEnvelope(payload), nil
}

// Decrypt decrypts a hardware-backend GLEN envelope: it validates the
// backend-conditional framing, then hands the opaque payload to the
// client. An envelope of another backend yields [ErrUnsupported].
func (b *HardwareBackend) Decrypt(ctx context.Context, envelope []byte) ([]byte, error) {
	if b == nil || b.client == nil {
		return nil, errors.New("encryption: hardware backend has no helper client")
	}
	payload, err := splitHardwareEnvelope(envelope)
	if err != nil {
		return nil, err
	}
	return b.client.Decrypt(ctx, payload)
}

// sealHardwareEnvelope frames an opaque payload in the hardware layout:
// magic || version || backend || payloadLen (uint32 BE) || payload.
func sealHardwareEnvelope(payload []byte) []byte {
	envelope := make([]byte, 0, hwHeaderLen+len(payload))
	envelope = append(envelope, magic...)
	envelope = append(envelope, Version, BackendHardwareHelper)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	envelope = append(envelope, lenBuf[:]...)
	envelope = append(envelope, payload...)
	return envelope
}

// splitHardwareEnvelope validates the hardware layout and returns the
// opaque payload; the declared length must match the envelope exactly
// (trailing garbage or truncation is rejected before any helper call).
func splitHardwareEnvelope(envelope []byte) ([]byte, error) {
	if len(envelope) < hwHeaderLen {
		return nil, fmt.Errorf("%w: hardware envelope got %d bytes, want at least %d", ErrTruncated, len(envelope), hwHeaderLen)
	}
	if string(envelope[:magicLen]) != magic {
		return nil, fmt.Errorf("%w: bad magic %q", ErrUnsupported, string(envelope[:magicLen]))
	}
	if v := envelope[magicLen]; v != Version {
		return nil, fmt.Errorf("%w: version 0x%02x", ErrUnsupported, v)
	}
	if b := envelope[magicLen+versionLen]; b != BackendHardwareHelper {
		return nil, fmt.Errorf("%w: backend 0x%02x (not a hardware envelope)", ErrUnsupported, b)
	}
	declared := uint64(binary.BigEndian.Uint32(envelope[magicLen+versionLen+backendLen:]))
	if declared != uint64(len(envelope)-hwHeaderLen) {
		return nil, fmt.Errorf("%w: hardware payload length %d, envelope holds %d bytes", ErrTruncated, declared, len(envelope)-hwHeaderLen)
	}
	return envelope[hwHeaderLen:], nil
}

// DecryptEnvelope decrypts an envelope with the backend it names
// (E14S1 dispatch): 0x01 → the pure-Go file backend with priv
// ([Decrypt]); 0x02 → the hardware helper backend (hw == nil yields
// [ErrNoHardwareBackend], never a file-key retry). An unknown backend
// id yields [ErrUnsupported].
func DecryptEnvelope(ctx context.Context, envelope []byte, priv *ecdh.PrivateKey, hw *HardwareBackend) ([]byte, error) {
	backend, err := BackendOf(envelope)
	if err != nil {
		return nil, err
	}
	switch backend {
	case BackendFileECIES:
		if priv == nil {
			return nil, errors.New("encryption: file-backend envelope but no private key")
		}
		return Decrypt(priv, envelope)
	case BackendHardwareHelper:
		if hw == nil {
			return nil, ErrNoHardwareBackend
		}
		return hw.Decrypt(ctx, envelope)
	default:
		return nil, fmt.Errorf("%w: backend 0x%02x", ErrUnsupported, backend)
	}
}

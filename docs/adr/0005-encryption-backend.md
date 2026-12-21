# 5. Encryption backends: pure-Go file backend first, hybrid with hardware backends later (backlog)

Date: 2026-12-19

## Status

Accepted

## Context

D6 ([decisions-open.md](../decisions-open.md)): how does golock encrypt sensitive values
in env files (the `varlock("local:…")` pendant)? The original uses native helpers (Rust
binaries for Linux/Windows TPM, a Swift binary for the macOS Secure Enclave) with a pure
file fallback. Since golock writes its own envelope format per D1(b), the helpers would
speak their varlock wire format; the Go stdlib covers ECDH/HKDF/AES-GCM, but not TPM/
Secure Enclave.

User decision 2026-12-19: "Yes, exactly as proposed. We start with (a) and later maximize
by going hybrid (c). The hybridization goes into the backlog."

## Decision

- **Now (M2/E5): pure-Go file backend (a).** Own envelope (ECDH P-256 or X25519 + HKDF +
  AES-256-GCM, all stdlib), keypairs as JSON (mode 0600) in the XDG config directory.
  Runs everywhere, zero external dependencies, fully clean-room.
- **Backlog (E14): hybridization (c).** Later, native helpers (varlock's Rust/Swift
  binaries: TPM, Secure Enclave, biometrics) are added as auto-detected backends **on
  top of** the stable file backend; their ciphertext is treated as an opaque backend
  format.

## Consequences

- The first delivery (M2) has no hardware keys/biometrics; the protection is filesystem
  access (0600), not hardware.
- The native-helper story from epic E5 moved with a new ID (E14S1) into the backlog
  milestone (po move rule: a moved story gets a new ID in the new epic).
- The envelope design (E5S1) must allow multiple backends (backend identifier in the
  value syntax) so that hybridization needs no format break.
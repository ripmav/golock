# 5. Encryption-Backends: pur-Go Datei-Backend zuerst, Hybrid mit Hardware-Backends später (Backlog)

Date: 2026-12-19

## Status

Accepted

## Context

D6 ([decisions-open.md](../decisions-open.md)): Wie verschlüsselt golock sensible Werte in
Env-Dateien (das `varlock("local:…")`-Pendant)? Das Original nutzt native Helfer (Rust-Binaries
für Linux/Windows TPM, Swift-Binary für macOS Secure Enclave) mit reinem Datei-Fallback.
Da golock nach D1(b) ein eigenes Envelope-Format schreibt, sprächen die Helfer deren
varlock-Wire-Format; Go-Stdlib deckt ECDH/HKDF/AES-GCM ab, TPM/Secure-Enclave nicht.

User-Entscheidung 2026-12-19: „Ja genau wie vorgeschlagen. Wir starten mit (a) und später
maximieren wir indem wir auf hybrid (c) setzen. Die Hybridisierung kommt ins Backlog."

## Decision

- **Jetzt (M2/E5): pur-Go Datei-Backend (a).** Eigenes Envelope (ECDH P-256 oder X25519 +
  HKDF + AES-256-GCM, alles Stdlib), Keypairs als JSON (Mode 0600) im XDG-Config-Verzeichnis.
  Läuft überall, null externe Abhängigkeiten, komplett clean-room.
- **Backlog (E14): Hybridisierung (c).** Später native Helfer (varlocks Rust-/Swift-Binaries:
  TPM, Secure Enclave, Biometrie) als Auto-Detect-Backends **auf** dem stabilen Datei-Backend
  aufsetzen; deren Ciphertext wird als opacityates Backend-Format behandelt.

## Consequences

- Die erste Lieferung (M2) hat keine Hardware-Keys/Biometrie; der Schutz ist
  Dateisystem-Zugriff (0600), nicht Hardware.
- Die Native-Helfer-Story aus Epic E5 wanderte mit neuer ID (E14S1) ins Backlog-Milestone
  (po-Move-Regel: beim Move bekommt die Story eine neue ID im neuen Epic).
- Das Envelope-Design (E5S1) muss mehrere Backends zulassen (Backend-Kennung in der
  Value-Syntax), damit die Hybridisierung keinen Formatbruch braucht.
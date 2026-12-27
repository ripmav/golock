# Plugin handout — Passbolt

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST) · **Status:** not started

## Goal

Resolve references from a self-hosted Passbolt team password manager using an account kit
+ passphrase, OpenPGP-encrypted secrets, addressed by UUID.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** a Passbolt secret **UUID**.
- **Auth:** **account kit + passphrase** (the kit holds the user's OpenPGP key material);
  secrets are OpenPGP-encrypted and decrypted client-side.
- **Interface:** Passbolt's REST API.

## Contrib registration

- Resolver function for Passbolt UUID references + `@initPassbolt(...)` init decorator
  (base URL, account kit, passphrase, `id=` segmentation) + data types for kit/passphrase
  if typed. Register through `internal/plugin`; activate via `@plugin(passbolt)` +
  `@initPassbolt(...)`.
- Account kit + passphrase handed over as `$ITEM` references, never inline.

## Dependency strategy (T1)

**`net/http` for the REST API.** The hard part is **OpenPGP**: Passbolt secrets are PGP
-encrypted and the account kit is a PGP key. Hand-rolling OpenPGP is a very large effort
— prefer **exec-ing `gpg`** (the system binary) for the decrypt + kit handling, which
keeps E10S3 dependency-free. If a Go OpenPGP library is genuinely required, justify it in
the PR (T1) — do not add it casually.

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - A UUID reference resolves to the decrypted secret via the REST API + PGP decrypt.
  - Auth (kit + passphrase) failure, unknown UUID, and decrypt failure surface as located
    errors (never the secret, never the kit).

## Tests

`httptest` server faking Passbolt's REST endpoints (secret fetch); a fake `gpg` script
fixture (or a test keypair) for the decrypt path. Table-driven; no real Passbolt, no
network.

## Open questions

- Passbolt's API + PGP scheme has evolved across versions — confirm the target version's
  surface against Passbolt's docs (varlock is inspiration only).
- Whether `gpg` exec or a Go PGP library is acceptable for the target environment (flag
  the choice + any dep in the PR).
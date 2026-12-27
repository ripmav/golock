# Plugin handout — KeePass

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (CLI) · **Status:** not started

## Goal

Resolve KeePass references from a KDBX database, via `keepassxc-cli` (preferred) or
direct KDBX-4.0 parsing, with keyfile/password auth and bulk reads.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** a KeePass entry/group + field reference.
- **Auth:** database **password and/or keyfile**.
- **Interface:** `keepassxc-cli` (exec) **or** KDBX-4.0 read directly (varlock uses WASM
  for the direct path).

## Contrib registration

- Resolver function for KeePass references + `@initKeePass(...)` init decorator (database
  path, password/keyfile, `id=` segmentation) + data types for password/keyfile if typed.
  Register through `internal/plugin`; activate via `@plugin(keepass)` +
  `@initKeePass(...)`.
- Password/keyfile handed over as `$ITEM` references, never inline.

## Dependency strategy (T1)

**Exec `keepassxc-cli`** for E10S3 — no new dependency. Direct KDBX-4.0 parsing (varlock's
WASM path) is a **large** binary-format effort (KDBX 4 = KDBX3 + HMAC block + inner
header + compressed XML, plus Argon2/AES/KDF variants): treat it as out of scope unless
the session has a strong reason, and if attempted, justify any KDF/crypto dependency in
the PR. `keepassxc-cli` covers password + keyfile auth and bulk show.

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - Password-only, keyfile-only, and password+keyfile auth all work through the CLI.
  - Bulk: multiple references resolve without re-prompting / re-opening per value where
    the CLI allows.
  - Wrong-password / missing-keyfile / missing-entry surface as located errors (never the
    secret).

## Tests

Fake `keepassxc-cli` script fixture on PATH (ETXTBSY-retry pattern): record argv, canned
entries, auth failures. Table-driven; no real database, no network. (If the direct KDBX
path is attempted, add a golden-file KDBX fixture — but that is the heavy path.)

## Open questions

- `keepassxc-cli` output format (and `--key-file-file` vs stdin for the keyfile password)
  — verify against the installed CLI's `--help`.
- Whether E10S3 needs the direct KDBX path at all, or `keepassxc-cli` suffices (default:
  suffices).
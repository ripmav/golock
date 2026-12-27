# Plugin handout — Pass (passwordstore)

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (CLI) · **Status:** not started

## Goal

Resolve references from the standard unix `pass` password store (GPG-encrypted files in
`~/.password-store`), with auto-inference of the entry and bulk reads.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** a `pass` entry path; **auto-infer** the entry, bulk.
- **Auth:** the user's existing GPG keyring (no separate credential).
- **Interface:** the `pass` CLI — exec it (`pass show <entry>`; `pass ls` / `pass find`
  for inference/bulk).

## Contrib registration

- Resolver function for `pass` references + `@initPass(...)` init decorator (store path /
  `PASSWORD_STORE_DIR`, `id=` segmentation) — minimal init (auth is the keyring). Register
  through `internal/plugin`; activate via `@plugin(pass)` + `@initPass(...)`.
- No sensitive inline inputs typically (GPG handles auth) — but a store passphrase, if
  used, is a `$ITEM` reference.

## Dependency strategy (T1)

**Exec the `pass` CLI** — no SDK, no new dependency. GPG decryption is `pass`'s job (do
not hand-roll OpenPGP). Detect `pass` on PATH; missing is a loud located error. Pass the
entry as a single argv entry (no interpolation).

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff (when a passphrase is used), secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - Auto-inference: a reference that names a prefix/substring resolves to the unique
    matching entry; ambiguous matches error loudly (list candidates, never guess silently).
  - Bulk: multiple entries resolve with bounded `pass` invocations.
  - Missing entry / GPG failure / locked store surface as located errors (never the secret).

## Tests

Fake `pass` script fixture on PATH (ETXTBSY-retry pattern): record argv, canned entries,
`pass ls` output for inference, GPG failures. Table-driven; no real store, no network.

## Open questions

- Multi-store / `PASSWORD_STORE_DIR` handling and `pass` insert-vs-show semantics — verify
  against the installed `pass --help`.
- Whether auto-inference should be opt-in per reference or default (varlock: auto-infer)
  — confirm the UX in the PR.
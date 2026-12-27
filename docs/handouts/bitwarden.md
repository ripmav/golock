# Plugin handout — Bitwarden

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST + CLI) · **Status:** not started

## Goal

Resolve Bitwarden references two ways: the secrets-manager REST API with a machine token,
and the password-manager / Vaultwarden path through the `bw` CLI.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** a Bitwarden item/field reference (cipher id or name +
  field). Two backends:
  - **Secrets manager:** REST API with a **machine token** (client id/secret → access
    token → cipher scopes → items).
  - **Password manager / Vaultwarden:** the `bw` CLI (`bw get …`).
- **Auth:** machine token (REST) or a `bw` login/session (CLI).

## Contrib registration

- Resolver function for Bitwarden references + `@initBitwarden(...)` init decorator
  (backend selection rest-vs-cli, machine token / `bw` profile, `id=` segmentation) +
  data type for the machine token if typed. Register through `internal/plugin`; activate
  via `@plugin(bitwarden)` + `@initBitwarden(...)`.
- Machine token handed over as a `$ITEM` reference, never inline.

## Dependency strategy (T1)

- REST path: `net/http` + hand-rolled token/cipher calls — **no SDK, no new dependency**.
- CLI path: **exec `bw`** — no new dependency.
- Pick one primary path for E10S3 if both are too much (document the choice); the REST
  machine-token path is the CI-friendly default.

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution through the real
  load/resolve path, `$ITEM` handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - The selected backend (REST machine token or `bw`) resolves; the other is optional and
    loud when selected but unavailable.
  - REST: machine-token → access-token exchange and cipher/item fetch are bounded and
    cached per resolve (no token fetch per value).
  - Parse errors and backend non-zero/HTTP-error responses surface as located errors
    naming the reference (never the secret).

## Tests

REST: `httptest` server faking the token + items endpoints. CLI: fake `bw` script fixture
on PATH (ETXTBSY-retry pattern). Table-driven; no real Bitwarden/Vaultwarden, no network.

## Open questions

- Vaultwarden compatibility (self-hosted) may differ from cloud Bitwarden on the `bw`
  surface — verify against the target's docs, not varlock.
- Whether E10S3 ships one backend or both is a scope call for the implementing session
  (flag it in the PR if both).
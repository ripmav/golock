# Plugin handout — Doppler

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST) · **Status:** not started

## Goal

Resolve Doppler-managed secrets via the Doppler API using a service token, with bulk
fetch (`@setValuesBulk`-style) for many values.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** `doppler()` resolver + bulk via `@setValuesBulk`.
- **Auth:** a Doppler **service token** (`dp.st.…`).
- **Interface:** Doppler's REST API (secret resolution by slug/config).

## Contrib registration

- Resolver function `doppler()` + `@initDoppler(...)` init decorator (service token,
  workspace/config, `id=` segmentation) + data type for the token if typed. Register
  through `internal/plugin`; activate via `@plugin(doppler)` + `@initDoppler(...)`.
- The service token handed over as a `$ITEM` reference, never inline.

## Dependency strategy (T1)

**`net/http` against the Doppler REST API** — no SDK, no new dependency. Bulk: one API
call (or a bounded batch) for many slugs rather than one request per value.

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - A Doppler secret reference resolves via the API with the service token.
  - Bulk: `@setValuesBulk`-style resolution fetches many secrets in bounded calls.
  - Bad token / unknown slug / API error surface as located errors (never the secret,
    never the token).

## Tests

`httptest` server faking Doppler's resolve + bulk endpoints. Table-driven; no real
Doppler, no network.

## Open questions

- Doppler's API shape (resolve endpoint, bulk semantics) — confirm against Doppler's
  current docs (varlock is inspiration only).
- Whether `doppler()` is a single resolver or per-config resolvers (flag in the PR).
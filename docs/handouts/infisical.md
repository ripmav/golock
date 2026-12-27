# Plugin handout — Infisical

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST) · **Status:** not started

## Goal

Resolve Infisical secrets using machine identity (Universal Auth) or OIDC, scoped to
project/environment, with tag support and self-hosted support.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** an Infisical secret reference (key, optionally
  project/environment/tag-scoped).
- **Auth:** **machine identity (Universal Auth** — client id/secret**)** or **OIDC**.
- **Interface:** Infisical's REST API; **self-hosted** base URL supported.

## Contrib registration

- Resolver function for Infisical references + `@initInfisical(...)` init decorator
  (auth mode, client id/secret or OIDC config, project, environment, base URL for
  self-hosted, `id=` segmentation) + data types for the credentials if typed. Register
  through `internal/plugin`; activate via `@plugin(infisical)` + `@initInfisical(...)`.
- Client secret / OIDC material handed over as `$ITEM` references, never inline.

## Dependency strategy (T1)

**`net/http` against the Infisical REST API** — no SDK, no new dependency. Universal Auth
(client id/secret → token → secrets) is straightforward REST. OIDC is the heavier path —
if OIDC is too much for E10S3, ship Universal Auth and flag OIDC as a follow-up (do not
add an OIDC library without PR justification).

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - Universal Auth resolves secrets for the configured project/environment; tags scope the
    lookup.
  - Self-hosted base URL works (not hardcoded to cloud).
  - Bad credentials / unknown project/env/key / API error surface as located errors
    (never the secret, never the client secret).

## Tests

`httptest` server faking Infisical's auth (Universal Auth token) + secret endpoints,
cloud + self-hosted base URLs. Table-driven; no real Infisical, no network.

## Open questions

- Whether OIDC is in scope for E10S3 or deferred to Universal Auth only (flag in the PR).
- Infisical API version/shape — confirm against Infisical's current docs (varlock is
  inspiration only).
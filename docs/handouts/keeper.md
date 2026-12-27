# Plugin handout — Keeper

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST/SDK) · **Status:** not started

## Goal

Resolve Keeper references by UID / title / `#field` against the Keeper secrets manager,
authenticating with a base64 config token (credentials + private key).

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** access by **UID / title / `#field`**.
- **Auth:** base64 config token — Keeper credentials (username + password / SAML /
  device info) plus an **RSA private key** used to unwrap the data key.
- **Interface:** Keeper's REST/SDK surface (varlock calls it the "secrets manager SDK").

## Contrib registration

- Resolver function for Keeper references + `@initKeeper(...)` init decorator (config
  token, `id=` segmentation) + data type for the config token if typed. Register through
  `internal/plugin`; activate via `@plugin(keeper)` + `@initKeeper(...)`.
- The config token (and its private key) handed over as `$ITEM` references, never inline.

## Dependency strategy (T1)

**`net/http` for the REST surface; RSA unwrapping with `crypto/rsa` (stdlib).** Keeper's
auth is the hard part (credentials → data-key unwrap → enterprise tree). If the full
auth flow proves too heavy for E10S3, ship the UID/title/`#field` read path against a
documented minimal auth (e.g. an access token supplied via `$ITEM`) and flag the rest as
a follow-up — but do **not** add a Keeper SDK dependency without PR justification.

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - UID, title, and `#field` reference forms all resolve (or the supported subset is
    documented + the rest errors loudly, not silently).
  - Config-token parse + key-unwrap failures surface as located errors (never the secret,
    never the private key).

## Tests

`httptest` server faking Keeper's auth + record endpoints; a generated RSA keypair in the
test for the unwrap path. Table-driven; no real Keeper, no network.

## Open questions

- Keeper's enterprise/data-key unwrap is proprietary and involved — confirm the minimal
  viable auth for E10S3 against Keeper's current API docs (varlock is inspiration only).
- Whether SAML/device auth is in scope for E10S3 or deferred (flag in the PR).
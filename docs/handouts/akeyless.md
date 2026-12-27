# Plugin handout — Akeyless

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST) · **Status:** not started

## Goal

Resolve Akeyless secrets (static, dynamic, and rotated) via Akeyless's REST API without an
SDK, authenticated with an API key or OIDC.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** an Akeyless item name (static / dynamic / rotated).
- **Auth:** **API key** or **OIDC**.
- **Interface:** Akeyless's REST API ("REST API without SDK").

## Contrib registration

- Resolver function for Akeyless items + `@initAkeyless(...)` init decorator (auth mode,
  API key or OIDC config, target/gateway URL, `id=` segmentation) + data types for
  credentials if typed. Register through `internal/plugin`; activate via `@plugin(akeyless)`
  + `@initAkeyless(...)`.
- API key / OIDC material handed over as `$ITEM` references, never inline.

## Dependency strategy (T1)

**`net/http` against the Akeyless REST API** — no SDK, no new dependency. API-key auth +
item get is REST. Dynamic/rotated secrets may involve a generate/get step — model it, but
keep E10S3 to the read path unless dynamic generation is trivially additive.

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - A static item resolves via API-key auth; dynamic/rotated resolve if in scope (else
    loudly "not supported in this cut").
  - Bad key / unknown item / denied access surface as located errors (never the secret,
    never the key).

## Tests

`httptest` server faking Akeyless auth + item-get (static; dynamic if in scope).
Table-driven; no real Akeyless, no network.

## Open questions

- Whether dynamic/rotated secret generation is in scope for E10S3 or static-only (flag in
  the PR).
- Akeyless API shape (gateway vs direct, auth endpoint) — confirm against Akeyless's
  current docs (varlock is inspiration only).
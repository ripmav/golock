# Plugin handout — Google Secret Manager

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST) · **Status:** not started

## Goal

Resolve Google Secret Manager secret versions via ADC / service-account JSON / OIDC WIF,
with versioned access.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** a Secret Manager secret reference (name + optional
  version).
- **Auth:** **ADC (application default credentials) / SA-JSON / OIDC WIF** (workload
  identity federation).
- **Interface:** Google Secret Manager REST API (`GET /v1/projects/*/secrets/*/versions/*`).

## Contrib registration

- Resolver function for Secret Manager references + `@initGoogle(...)` init decorator
  (project, version, credential mode, `id=` segmentation) + data type for SA-JSON if typed.
  Register through `internal/plugin`; activate via `@plugin(google-secrets)` +
  `@initGoogle(...)`.
- SA-JSON / WIF material handed over as `$ITEM` references, never inline; ADC needs no
  inline secret.

## Dependency strategy (T1)

**`net/http` against the Secret Manager REST API** — **no Google SDK** (large dependency
tree — T1). ADC is the tricky part: support the practical core (well-known file /
`GOOGLE_APPLICATION_CREDENTIALS` + metadata-server token) and flag the rest; OIDC WIF is a
token-exchange REST flow (optional for E10S3). Access-token fetch + secret get are REST.

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - A secret reference resolves at a specific version (latest if unspecified) via at least
    one credential path (ADC or SA-JSON; flag the cut).
  - Bad credentials / unknown secret/version / denied IAM surface as located errors
    (never the secret, never the credentials).

## Tests

`httptest` server faking the Google OAuth token endpoint + Secret Manager access endpoint.
Table-driven; no real GCP, no network.

## Open questions

- How much of ADC E10S3 implements (the metadata-server + `GOOGLE_APPLICATION_CREDENTIALS`
  paths are the practical core) — flag the cut in the PR.
- Whether OIDC WIF is in scope or deferred.
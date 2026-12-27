# Plugin handout — Azure Key Vault

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST) · **Status:** not started

## Goal

Resolve Azure Key Vault secrets (and App Configuration, including Key Vault references)
via REST without the Azure SDK, authenticated with managed identity / CLI / service
principal / OIDC.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** a Key Vault secret reference; also **App Configuration**
  including its **Key Vault references**.
- **Auth:** **managed identity / Azure CLI / service principal / OIDC**.
- **Interface:** Azure Key Vault + App Configuration REST APIs ("REST without SDK").

## Contrib registration

- Resolver function for Key Vault / App Configuration references + `@initAzure(...)` init
  decorator (vault URL / subscription, auth mode, tenant, `id=` segmentation) + data types
  for a service-principal secret if typed. Register through `internal/plugin`; activate
  via `@plugin(azure-keyvault)` + `@initAzure(...)`.
- Service-principal secret / client credentials handed over as `$ITEM` references, never
  inline; managed identity needs no inline secret.

## Dependency strategy (T1)

**`net/http` against the Key Vault + App Configuration REST APIs** — **no Azure SDK**
(large dependency tree — T1). Auth: managed identity (IMDS token request) and
service-principal (OAuth client-credentials token) are REST token flows; Azure CLI
detection is an exec fallback (optional). Azure Key Vault REST is JSON — straightforward.

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - A Key Vault secret reference resolves (at least one auth path — managed identity or
    service principal; flag the cut).
  - App Configuration Key Vault references resolve if in scope (else loudly unsupported).
  - Bad auth / unknown secret / denied RBAC surface as located errors (never the secret,
    never the credentials).

## Tests

`httptest` server faking the Azure AD token endpoint + Key Vault / App Configuration
secret endpoints. Table-driven; no real Azure, no network.

## Open questions

- Which auth paths ship in E10S3 (managed identity + service principal are the practical
  core; CLI detection / OIDC may be follow-ups) — flag in the PR.
- Whether App Configuration (incl. KV references) is in scope or Key Vault only.
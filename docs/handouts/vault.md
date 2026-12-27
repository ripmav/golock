# Plugin handout — HashiCorp Vault / OpenBao

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST) · **Status:** not started

## Goal

Resolve Vault (and OpenBao) KV-v2 secrets with the common auth methods — token, AppRole,
JWT/OIDC, and Vault CLI detection — across namespaces.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** a Vault KV-v2 path (mount + key, optional version).
- **Auth:** **token / AppRole (role id + secret id) / JWT-OIDC / Vault CLI detection**
  (`vault token helper`); **namespaces** supported.
- **Interface:** Vault's KV-v2 HTTP API (OpenBao is wire-compatible).

## Contrib registration

- Resolver function for Vault paths + `@initVault(...)` init decorator (auth method,
  address, namespace, mount, `id=` segmentation) + data types for credentials if typed.
  Register through `internal/plugin`; activate via `@plugin(vault)` + `@initVault(...)`.
- AppRole secret id / JWT / token handed over as `$ITEM` references, never inline.

## Dependency strategy (T1)

**`net/http` against the KV-v2 HTTP API** — no SDK, no new dependency. KV-v2 read is a
simple GET (`/v1/<mount>/data/<key>`); auth-method token acquisition is REST. CLI
detection (`vault token helper`) is an exec fallback — optional for E10S3. OpenBao works
via the same API (base URL differs).

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - KV-v2 read resolves at least at the token + AppRole auth paths (JWT-OIDC / CLI
    detection optional — flag if deferred).
  - Namespaces + KV-v2 metadata (version) handled or loudly rejected if unsupported.
  - Auth failure / unknown path / denied policy surface as located errors (never the
    secret, never the credentials).

## Tests

`httptest` server faking Vault's auth (token + AppRole login) + KV-v2 read endpoints,
with + without namespace. Table-driven; no real Vault/OpenBao, no network.

## Open questions

- Which auth methods ship in E10S3 (token + AppRole are the practical core; JWT-OIDC and
  CLI detection may be follow-ups) — flag the cut in the PR.
- OpenBao compatibility is assumed wire-compatible — verify the target version.
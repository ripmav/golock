# Plugin handout — AWS SigV4 (proxy transform)

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** proxy transform
(NOT a secret backend) · **Status:** not started

## Goal

Add an `aws-sigv4` **proxy transform scheme**: the golock proxy re-signs outgoing requests
with real AWS credentials (fetched from a secret backend), so clients talk to AWS and
S3-compatible services (R2, MinIO, B2) without holding the keys.

## Prerequisites

- Contrib model (E10S1, PR #74) + proxy transform registration (E11S3 — `RegisterProxyTransformScheme`,
  already exercised by the E10S1 acceptance test with `hmac-sha256`/`hmac-sha512`/`http-basic`).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/proxy` (transform schemes + the E11 epic), `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Transform scheme:** `aws-sigv4` — the proxy **re-signs** requests with real keys.
- **Scope:** AWS APIs **and S3-compatible** services (R2, MinIO, B2) — SigV4 with a
  service-specific endpoint/region.
- **Keys:** the real AWS credentials come from a **secret backend** (e.g. the aws-secrets
  plugin or `exec()`) — this transform consumes them, it does not store them.

## Contrib registration

- Register an `aws-sigv4` **proxy transform scheme** through the contrib model
  (`RegisterProxyTransformScheme`); configure via the existing proxy-rule decorators
  (no new root/item decorator needed unless the scheme requires one). Coordinate with the
  **aws-secrets** handout if both land (shared SigV4 signer).

## Dependency strategy (T1)

**Hand-rolled SigV4 signing** with `crypto/hmac` + `crypto/sha256` (stdlib) — **no AWS
SDK**. SigV4 is a well-specified algorithm (canonical request → string-to-sign → signature;
for S3-compatible targets the payload hash + endpoint/region handling differs slightly).
This is the same signer the aws-secrets plugin needs — prefer a **shared internal signer**
if both land (coordinate; do not duplicate).

## Acceptance (binding)

- Common (from `README.md`): registration through the contrib model, secret hygiene (the
  real keys never in errors/stdout/logs), fake-only tests, gates, docs.
- Plugin-specific:
  - A proxy rule with `aws-sigv4` re-signs a request: the outgoing request carries a valid
    `Authorization: AWS4-HMAC-SHA256 …` header computed from the fetched credentials.
  - S3-compatible target (R2/MinIO/B2) signing works (region/endpoint handled).
  - Missing/invalid credentials surface as a loud proxy error (never the keys).

## Tests

`httptest` server as the signing target: assert the reconstructed canonical request +
signature against a known-good vector (or a reference implementation in the test). Fake
the credential source. Table-driven; no real AWS, no network.

## Open questions

- Share the SigV4 signer with aws-secrets (ordering / a shared internal package) —
  coordinate in the PR.
- Whether streaming/chunked signing (S3 `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) is in scope
  or simple body signing suffices for E10S3 (flag the cut).
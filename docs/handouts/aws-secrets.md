# Plugin handout — AWS Secrets Manager / SSM Parameter Store

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST) · **Status:** not started

## Goal

Resolve AWS Secrets Manager and SSM Parameter Store secrets with zero-config auth (IAM
role / instance identity) or OIDC, including JSON key extraction from a secret value.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`. The **aws-sigv4** handout is related (SigV4 signing
  — reuse its approach if it lands first).

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** an AWS secret reference (Secrets Manager ARNA/name or
  SSM parameter path), with **JSON key extraction** (the secret value is JSON; pull a key).
- **Auth:** **zero-config** (IAM role / instance / ECS task / SSO — the AWS SDK default
  chain) or **OIDC**.
- **Interface:** AWS Secrets Manager + SSM Parameter Store HTTP APIs (SigV4-signed).

## Contrib registration

- Resolver function for AWS secret references + `@initAWS(...)` init decorator (region,
  service selection secretsmanager-vs-ssm, JSON key, profile/role override, `id=`
  segmentation) + data type for an explicit credential if used. Register through
  `internal/plugin`; activate via `@plugin(aws-secrets)` + `@initAWS(...)`.
- Explicit credentials (if any) handed over as `$ITEM` references, never inline; the
  zero-config path needs no inline secret.

## Dependency strategy (T1)

**`net/http` + hand-rolled SigV4 signing** (`crypto/hmac`, `crypto/sha256` — stdlib) for
the AWS APIs; **no AWS SDK** (it is a large dependency tree — T1). The default credential
chain (IMDS / env / profile) is the zero-config story; implement enough of it (env +
IMDSv2 + shared credentials file) for E10S3 and flag the rest. JSON key extraction is
`encoding/json` (stdlib). Coordinate SigV4 with the aws-sigv4 handout (shared signer if
both land).

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - Secrets Manager + SSM parameter references resolve (at least one via the zero-config
    chain, e.g. env credentials in tests).
  - JSON key extraction pulls the named key from a JSON secret value.
  - Bad credentials / unknown secret / denied IAM surface as located errors (never the
    secret, never the credentials).

## Tests

`httptest` server faking the AWS JSON/error protocols (Secrets Manager GetSecretValue,
SSM GetParameter) with SigV4 header verification; env-based test credentials. Table-driven;
no real AWS, no network.

## Open questions

- How much of the default credential chain E10S3 implements (env + IMDSv2 + shared file
  is the practical core) — flag the cut in the PR.
- Whether to share the SigV4 signer with the aws-sigv4 proxy-transform plugin (coordinate
  ordering / a shared internal package).
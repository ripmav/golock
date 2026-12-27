# Plugin handout — 1Password

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (CLI) · **Status:** not started

## Goal

Resolve `op(op://vault/item/field)` references from the 1Password CLI (`op`), supporting
both the local app (biometric unlock) and a service account (`op inject` batch) for CI.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md` (shared rules/gates/dev-cycle),
  `docs/varlock-functional-analysis.md` §7.5, ADR 0002 (clean-room) + ADR 0003,
  `internal/plugin` (registry + activation).

## Integration (from §7.5 — behavioral reference only, never copy code)

- **Reference syntax (varlock):** `op(op://vault/item/field)`.
- **Auth:** local app (biometrics / Touch ID via the `op` CLI desktop app) **or**
  service account (`OP_SERVICE_ACCOUNT_TOKEN`, `op inject` for batch/non-interactive).
- **Interface:** the `op` CLI — exec it; `op read op://vault/item/field` returns the
  secret. Batch mode (`op inject` / `op run`) for many values.

## Contrib registration

- Resolver function `op(op://…)` + an `@init1password(...)` init decorator (account /
  service-token selection, `id=` for instance segmentation) + data type if a typed
  token is needed. Register through `internal/plugin`; activate via `@plugin(1password)`
  + `@init1password(...)` in the schema.
- Sensitive inputs (service-account token) handed over as `$ITEM` references, never
  inline.

## Dependency strategy (T1)

**Exec the `op` CLI** — no SDK, no new dependency. Detect the CLI on PATH; a missing
`op` is a loud, located error at resolve time (not at load). Do not shell-interpolate
user data into the argv — pass the reference as a single argument.

## Acceptance (binding)

- Common (from `README.md`): contrib registration via the registry; `@plugin(1password)`
  + `@init1password(...)`; `op(op://…)` resolves through the real load/resolve path;
  `$ITEM` handoff for the service token; secret hygiene (a resolved secret never in
  errors/stdout/warnings/logs); fake-only tests; gates green; docs (architecture +
  README EN/DE if user-facing).
- Plugin-specific:
  - Local-app path and service-account path both resolve; the active path is selected by
    the init config (and is loud when neither is available).
  - Batch mode: multiple `op(...)` values resolve with a bounded number of `op` invocations
    (do not spawn one process per value when a batch call exists).
  - `op://vault/item/field` parse errors and `op` non-zero exits surface as located errors
    naming the reference (never the secret).

## Tests

Fake `op` as a script fixture on PATH (the ETXTBSY-retry pattern, PR #58 /
`internal/migrate`): record the argv, return canned secrets, simulate non-zero exits and
missing fields. Table-driven; no real 1Password, no network.

## Open questions

- Does the implementing session's `op` version support the batch form it plans to use —
  verify against the CLI's own `--help`, not varlock's usage.
- Biometric local-app unlock is interactive: document the non-interactive (service
  account) path as the CI story; the local path degrades to a prompt, never a hang.
# Plugin handout — Dashlane

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (CLI) · **Status:** not started

## Goal

Resolve `dl://` references through the official Dashlane CLI (`dcli`), with service
device keys for CI.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** `dl://…`.
- **Auth:** interactive login **or** service device keys for CI (non-interactive).
- **Interface:** the `dcli` CLI — exec it.

## Contrib registration

- Resolver function `dl(…)` + `@initDashlane(...)` init decorator (service device key /
  device id, `id=` for segmentation) + data type for the device key if typed. Register
  through `internal/plugin`; activate via `@plugin(dashlane)` + `@initDashlane(...)`.
- Device key handed over as a `$ITEM` reference, never inline.

## Dependency strategy (T1)

**Exec the `dcli` CLI** — no SDK, no new dependency. Detect on PATH; missing `dcli` is a
loud located error. Pass references as single argv entries (no interpolation).

## Acceptance (binding)

- Common (from `README.md`): as for every plugin (registration, declaration/init,
  resolution, `$ITEM` handoff, secret hygiene, fake-only tests, gates, docs).
- Plugin-specific:
  - Service-device-key (CI) path resolves non-interactively; the interactive path is
    documented and degrades to a prompt, never a hang.
  - `dl://` parse errors and `dcli` non-zero exits surface as located errors naming the
    reference (never the secret).

## Tests

Fake `dcli` script fixture on PATH (ETXTBSY-retry pattern): record argv, canned secrets,
non-zero exits. Table-driven; no real Dashlane, no network.

## Open questions

- Confirm the `dcli` subcommand/flag shape against the CLI's own `--help` (varlock's
  usage is inspiration only).
- Service device key lifecycle (rotation/revocation) is out of scope for E10S3 — document.
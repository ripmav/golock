# Plugin handout — Proton Pass

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (CLI) · **Status:** not started

## Goal

Resolve `pass://vault/item/field` references through the official Proton Pass CLI
(`pass-cli`), authenticated with a service token (PAT).

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** `pass://vault/item/field`.
- **Auth:** a **PAT** (personal/service access token) — non-interactive, CI-friendly.
- **Interface:** the official `pass-cli` — exec it.

## Contrib registration

- Resolver function `pass(…)` + `@initProtonPass(...)` init decorator (PAT, default
  vault, `id=` segmentation) + data type for the PAT if typed. Register through
  `internal/plugin`; activate via `@plugin(proton-pass)` + `@initProtonPass(...)`.
- The PAT handed over as a `$ITEM` reference, never inline.

## Dependency strategy (T1)

**Exec the `pass-cli`** — no SDK, no new dependency. Detect on PATH; missing is a loud
located error. Pass the PAT via the CLI's documented env/flag mechanism (not argv
interpolation); pass the reference as a single argv entry.

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, `$ITEM`
  handoff, secret hygiene, fake-only tests, gates, docs.
- Plugin-specific:
  - `pass://vault/item/field` resolves through `pass-cli` with the PAT.
  - Parse errors, unknown vault/item/field, and `pass-cli` non-zero exits surface as
    located errors naming the reference (never the secret, never the PAT).

## Tests

Fake `pass-cli` script fixture on PATH (ETXTBSY-retry pattern): record argv + env, canned
secrets, non-zero exits. Table-driven; no real Proton Pass, no network.

## Open questions

- Confirm the `pass-cli` subcommand/flag + PAT-passing shape against the CLI's own
  `--help`/docs (varlock is inspiration only).
- Name collision: the resolver is `pass(…)` but the unix `pass` plugin also uses `pass` —
  the two are distinct plugins; make the registered names unambiguous (e.g. distinct
  resolver names or a required plugin qualifier) and flag the choice in the PR.
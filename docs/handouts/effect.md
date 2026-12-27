# Plugin handout — Effect (codegen)

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** codegen
(NOT a secret backend) · **Status:** not started

## Goal

Add an **Effect** codegen generator: emit an Effect `Config` module (TypeScript) from the
golock schema, targeting Effect 3 and 4.

## Prerequisites

- Contrib model (E10S1, PR #74) + codegen generator registration (the `codegen.Emitter`
  shape, `BuiltinEmitters()` single source of truth) + plugin declaration/init lifecycle
  (E10S2, PR #75). Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5 + §7.6
  (codegen decorators), ADR 0002 + ADR 0003, `internal/codegen` (the emitters + `select.go`),
  `internal/plugin`.

## Integration (from §7.5 + §7.6 — behavioral reference only)

- **Codegen target:** the **Effect** `Config` module (varlock generates Effect `Config`
  modules; supports **Effect 3 & 4**).
- **Mechanism:** a codegen **emitter/generator** selected alongside the existing language
  emitters (goenv, tsenv, pythonenv, rustenv, …) — deterministic output from the schema,
  no value resolution.

## Contrib registration

- Register an **Effect codegen generator** through the contrib model's emitter seam
  (`ApplyEmitters` / the codegen registry), so it is selectable like the built-in
  emitters. Wire it into the codegen command's emitter set (extend `BuiltinEmitters()` or
  register via the contrib seam — follow how E10S1/E10S2 wired emitters).
- No `@plugin()` activation needed if it registers as a built-in emitter; if it is a
  plugin-contrib emitter, activate via `@plugin(effect)`.

## Dependency strategy (T1)

**Pure codegen — text output, no runtime dependency.** Emit Effect `Config` module source
for Effect 3 and 4 (the two majors differ in the `Config`/`Schema` API — generate the
right shape per target, or one target with the other flagged). No new Go dependency.

## Acceptance (binding)

- Common (from `README.md`): registration through the contrib/emit seam, deterministic
  output, fake-free tests (codegen is pure), gates, docs.
- Plugin-specific:
  - The Effect emitter is selectable and emits a compilable-shaped Effect `Config` module
    from a sample schema (golden-file test).
  - Effect 3 vs Effect 4 output distinguished (or one shipped + the other flagged).
  - Sensitive values are represented safely in the generated module (no secret literals —
    codegen never resolves values).

## Tests

Golden-file tests (`testdata/`) for the emitted Effect module(s), Effect 3 + 4. Pure
deterministic output — no fakes, no network. House convention: `*.golden -text` in
`.gitattributes` if golden files are added.

## Open questions

- Effect 3 vs 4: ship both or one first (flag in the PR).
- Whether the emitter is a built-in (always available) or a plugin-contrib (needs
  `@plugin(effect)`) — follow the E10S1/E10S2 emitter-wiring precedent.
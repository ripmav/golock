# 2. Clean-room: golock defines its own formats instead of varlock compatibility

Date: 2026-12-19

## Status

Accepted

## Context

D1 ([decisions-open.md](../decisions-open.md)): should golock read/write the varlock
formats 1:1 (`.env.schema`, `varlock("local:…")` values, frozen file, `__VARLOCK_ENV`
blob, crypto formats)? Trade-off: full compatibility makes golock a drop-in replacement,
but forces replicating JS quirks (auto-coercion, `undefined` vs. `""`, URL/RegExp
semantics — [functional analysis](../varlock-functional-analysis.md) §4.12) and binds
golock to the original's format decisions. Clean-room allows idiomatic Go design, but
loses compatibility with existing varlock projects.

User decision 2026-12-19: "b, a migration tool goes into the backlog".

## Decision

golock is **clean-room / idiomatic Go**:

- **Own file format** for schema/env files — inspired by the @env-spec concept
  (decorator comments, types, expansion), but with its own grammar and its own
  specification.
- **Own crypto envelope** for encrypted values, blobs, frozen files and cache. Proven
  algorithms (e.g. AES-256-GCM, ECDH + HKDF) are standards and remain allowed;
  envelopes, file names and namespace labels are our own.
- **No read/write guarantee** for varlock formats; no interop fixtures as a
  compatibility oracle. varlock docs and smoke tests serve at most as behavioral
  inspiration (edge cases), not as a specification.
- **Migration** from varlock projects is a backlog feature ([E13](../epics.md)), not a
  compatibility goal.

## Consequences

- The acceptance criteria of E1S5, E5S1 and E6S1 change from varlock interop to our own
  spec resp. round-trip tests.
- Existing varlock users need the migration tool (E13) or manual conversion;
  varlock-encrypted values are **not** directly decryptable by golock — the migration
  tool must bridge during migration (e.g. varlock CLI as a decrypt helper).
- Naming (binary, config directory, env namespace `VARLOCK_*` → ?) follows D8; the
  varlock names mentioned in the epics are placeholders.
- Freedom from JS quirks: no auto-coerce round-trip hacks, no `undefined`-vs-`""`
  double meaning needed — our own spec can be stricter and more consistent.
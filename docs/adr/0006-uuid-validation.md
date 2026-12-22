# 6. UUID validation: github.com/google/uuid

Date: 2026-12-20

## Status

Accepted

## Context

PR #12 (E2S5, `internal/typeconv`): change request from sBurmester — "Why not using
`uuid` with `MustParse` etc.?". The `uuid` type was hand-rolled (8-4-4-4-12 form check,
hex loop, `strings.ToLower`). Go's stdlib has **no** UUID package;
[github.com/google/uuid](https://github.com/google/uuid) is the de-facto standard library
(BSD-3-Clause, no transitive dependencies).

User decision 2026-12-20: "Please use `uuid` here" — with an ADR for the dependency
exception (analogous to kong/ADR 0004).

## Decision

golock uses `github.com/google/uuid` for UUID validation and normalization — an
**explicitly taken exception to T1** (stdlib-first, analogous to ADR 0004). One-line
justification: RFC-9562 UUID validation/normalization is missing from the stdlib;
`google/uuid` is the established standard.

- **Usage:** `uuid.Parse` for validation, `UUID.String()` for lowercase normalization.
  **Not** `MustParse` — the converter contract is error-based (errors instead of panics).
- **The canonical 8-4-4-4-12 form stays:** spec and tests pin the text form; 32 hex chars
  without hyphens, `urn:uuid:` and `{…}` are **invalid**. `uuid.Parse` would be laxer, so
  a form check (length + hyphen positions) before `uuid.Parse` stays.
- **Version/variant nibbles** are still not enforced (the `version` option from §4.4 is a
  follow-up — trivial via `UUID.Version()` now).

## Consequences

- `github.com/google/uuid` becomes the **second** third-party dependency in `go.mod`
  (after `alecthomas/kong`); T1 remains in force for all further dependencies.
- `isHexDigit` goes away (replaced by `uuid.Parse`); the behavior of `uuidFactory` stays
  identical (all existing tests green).
- The `version` option follow-up can use `UUID.Version()`.
# 7. IDNA for the `domain` type: `golang.org/x/net/idna` as a T1 exception, IDNA2008 profile

Date: 2026-12-26

## Status

Accepted

## Context

[E15S1](../epics.md) wants internationalized domains (Unicode → Punycode) in the
`domain` type, behind an explicit opt-in (the default stays ASCII, the value is passed
through raw). History: PR #12 (CR3, 2026-12-20) deliberately did **not** adopt
`golang.org/x/net/idna` — the M1 spec did not require IDN, it would be another
third-party dependency (T1), and `ToASCII` normalizes/rewrites values instead of only
validating. Epic E15 exists to add it properly behind the opt-in.

T1 (stdlib-first) forces the question: Go's standard library has **no** IDNA package —
`net/url` and `net/mail` do no IDNA conversion or normalization. A hand-rolled
implementation would need the Unicode IDNA mapping tables and the DIS/STD rules; the
tables are large, versioned, and only maintained in dedicated implementations.
[golang.org/x/net/idna](https://pkg.go.dev/golang.org/x/net/idna) is the canonical Go
implementation (x/ namespace — T1's preferred place for non-stdlib code; BSD-3-Clause).
It carries one indirect dependency (`golang.org/x/text`, part of the same module
boundary).

The story's acceptance asks for a profile decision: **IDNA2003 vs. IDNA2008**.
IDNA2008 (RFC 5890–5895, 2010) is the current IETF standard; every major browser has
standardized on it (complete by 2020). IDNA2003 is frozen on older Unicode tables and
superseded. `x/net/idna` implements IDNA2008 as its default (`Transitional=false`);
the current API offers no IDNA2003 profile.

## Decision

golock adopts `golang.org/x/net/idna` for the `domain` type's IDNA support — an
**explicitly taken exception to T1** (analogous to [ADR 0004](./0004-cli-framework-kong.md)
and [ADR 0006](./0006-uuid-validation.md)). One-line justification: the stdlib has no
IDNA package; `x/net/idna` is the canonical Go implementation with maintained Unicode
tables.

- **Version:** the latest stable `golang.org/x/net` at the E15S1 PR (currently v0.65.0);
  bumped per `go-precommit` conventions like any dependency.
- **Profile: IDNA2008** (the `x/net/idna` default, `Transitional=false`). No IDNA2003 —
  superseded and not offered by the current API.
- **Conversion stays behind E15S1's explicit opt-in:** the default keeps ASCII
  validation and raw pass-through; the opt-in converts Unicode labels to Punycode and
  validates them. A conversion failure is an error, never a silent rewrite.

## Consequences

- `golang.org/x/net` becomes the **third** dependency in `go.mod` (after `alecthomas/kong`
  and `github.com/google/uuid`), with `golang.org/x/text` indirect; T1 remains in force
  for all further dependencies. `govulncheck` now covers `x/net`.
- E15S1 implements Unicode domains without hand-rolling Unicode tables; the profile
  decision recorded here is the one the story must carry into its spec/docs.
- Opt-in users get normalized Punycode values (conversion rewrites — the reason the
  default stays raw); the migration docs and the option's doc comment say so.
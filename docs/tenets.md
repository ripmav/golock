# Tenets — golock

Design principles that override convenience. When a change seems to contradict a
tenet, stop and ask.

---

## T1 — Standard library first; every dependency needs a one-line justification.
User instruction 2026-12-19: "as few dependencies as possible". Per `go-guidelines`:
if the stdlib covers it, it is used; if it does not, `golang.org/x/...` instead of
obscure third-party packages; every new dependency is justified with one line in the
PR. Typical violation: a library for something `flag`, `text/template`, `crypto/*` or
`encoding/json` already do. Exceptions only via ADR. Exceptions so far:
`alecthomas/kong` (CLI framework, [ADR 0004](./adr/0004-cli-framework-kong.md));
`github.com/google/uuid` (UUID validation, [ADR 0006](./adr/0006-uuid-validation.md)).

## T2 — The toolchain always targets the latest stable Go version.
User instruction 2026-12-19 ("Use latest Go version, currently 1.27.5"), implemented in
[ADR 0001](./adr/0001-go-latest-stable.md). `go.mod` targets the latest stable version
(currently `go 1.27.5`); before every commit and release, `go-precommit` checks whether
a newer stable version has appeared, and bumps it. Typical violation: a PR that
introduces an older version than the latest stable at merge time, without justifying it.
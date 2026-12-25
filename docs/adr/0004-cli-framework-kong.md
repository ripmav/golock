# 4. CLI framework: alecthomas/kong

Date: 2026-12-19

## Status

Accepted

## Context

D5 ([decisions-open.md](../decisions-open.md)): the original varlock uses `gunshi` (TS)
with strict flags (unknown flags are rejected). For Go the choices were: stdlib `flag` +
a thin dispatcher (T1 purism) or a dependency (`spf13/cobra` or `alecthomas/kong`).
golock needs a structured subcommand CLI (~20 commands), strict flags, help and shell
completion (E12S2).

User decision 2026-12-19: "b with kong".

## Decision

golock uses [alecthomas/kong](https://github.com/alecthomas/kong) as its CLI framework.
This is an **explicitly taken exception to T1** (stdlib-first); one-line justification:
structured subcommand dispatch, strict flag validation, generated help and completion
generation are exactly what E3S1/E12S2 need — on stdlib `flag` that would be re-inventing
the wheel.

## Consequences

- `alecthomas/kong` becomes the first (and for now only) third-party dependency in
  `go.mod`.
- E3S1 builds the CLI structure with kong; the strict behavior (rejecting unknown flags)
  is kong's default and matches the original.
- E12S2 can use kong's built-in completion generation (bash/zsh/fish/powershell).
  *(Correction 2026-12-25, [WP E12S2](../tasks/E12S2.md): factually wrong — the pinned
  kong v1.17.0 (also the latest release) contains no completion code for any shell.
  The decision above is unaffected; E12S2 hand-rolls the completion generation from
  kong's public grammar model (`Kong.Model` → `Node.Children`/`Node.Flags`), stdlib-only
  per T1.)*
- T1 remains in force for all further dependencies; future dependencies need their own
  justification or ADR.
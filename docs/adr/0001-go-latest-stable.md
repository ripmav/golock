# 1. The toolchain targets the latest stable Go version (currently 1.27.5)

Date: 2026-12-19

## Status

Accepted

## Context

User instruction 2026-12-19: "Important! Use the latest Go version (currently 1.27.5)".
The `go-guidelines` skill likewise always requires the latest stable Go version; the
`go-precommit` skill makes the version check part of the commit-gate checklist. As of
the analysis date, go1.27.5 is the latest stable version (verified via go.dev/dl); the
locally installed toolchain is 1.27.3, and `GOTOOLCHAIN=auto` loads 1.27.5 automatically
as soon as `go.mod` requires it.

## Decision

`go.mod` targets `go 1.27.5` (latest stable at decision time). Before every commit and
before every release we check whether a newer stable version has appeared
(`go-precommit`); when one appears, the `go`/`toolchain` directives and, if needed, the
golang CI image are bumped.

## Consequences

- The newest language/stdlib features are available (e.g. `errors.AsType` from Go 1.26).
- Contributors need Go ≥ 1.27.5 or `GOTOOLCHAIN=auto` (default) for the automatic
  download.
- Version bumps become a routine task (checklist in `go-precommit`).
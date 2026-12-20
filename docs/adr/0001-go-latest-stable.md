# 1. Die Toolchain targetet die latest stable Go-Version (aktuell 1.27.5)

Date: 2026-12-19

## Status

Accepted

## Context

User-Anweisung 2026-12-19: „Wichtig! Nutze latest Go-Version (aktuell 1.27.5)". Das
`go-guidelines`-Skill verlangt ebenfalls immer die latest stable Go-Version; das
`go-precommit`-Skill macht die Versionsprüfung zur Commit-Gate-Checkliste. Am
Analysedatum ist go1.27.5 die latest stable Version (verifiziert via go.dev/dl); die
lokal installierte Toolchain ist 1.27.3, `GOTOOLCHAIN=auto` lädt 1.27.5 automatisch,
sobald `go.mod` sie verlangt.

## Decision

`go.mod` targetet `go 1.27.5` (latest stable zum Entscheidungszeitpunkt). Vor jedem Commit
und vor jedem Release wird geprüft, ob eine neuere stable Version erschienen ist
(`go-precommit`); bei Erscheinen werden `go`/`toolchain`-Direktive und ggf. das
golang-CI-Image gebumpt.

## Consequences

- Neueste Sprach-/Stdlib-Features stehen zur Verfügung (z. B. `errors.AsType` ab Go 1.26).
- Contributors brauchen Go ≥ 1.27.5 oder `GOTOOLCHAIN=auto` (Default) für den
  automatischen Download.
- Versions-Bumps werden zur Routineaufgabe (Checkliste in `go-precommit`).
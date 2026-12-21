# AGENTS.md — golock

`golock` ist die geplante Go-Neuimplementierung des Env-Var-Tools [varlock](https://github.com/dmno-dev/varlock)
(schemadatei-getriebene `.env`-Verwaltung: `.env.schema`, Validierung, Secrets, Multi-Environment).

Stand: Planungsphase — es existiert noch kein Go-Code. Arbeitsgrundlage:

- Funktionsanalyse des Originals: [`docs/varlock-functional-analysis.md`](./docs/varlock-functional-analysis.md)
- Plan (Epics/Stories, Entscheidungen, Tenets): [`docs/epics.md`](./docs/epics.md),
  [`docs/decisions-open.md`](./docs/decisions-open.md), [`docs/tenets.md`](./docs/tenets.md)

## Product docs

Stories, epics, open decisions, ADRs, tenets and architecture in `docs/` follow the `po` skill
(https://github.com/martint17r/po-skill): load it before changing `docs/epics.md`,
`docs/decisions-open.md`, `docs/adr/`, `docs/tenets.md` or `docs/architecture.md`,
review code changes against the tenets, and run its docs-only check before a docs PR.

## Go-Konventionen

Go-Arbeit folgt den Skills `go-guidelines`, `go-testing` und `go-precommit`
(Standard-Library-first, minimal Dependencies, latest stable Go).

**Go-Version: immer die latest stable Version** (User-Anweisung 2026-12-19; aktuell **go1.27.5**).
`go.mod` targetet die latest stable Version; vor Commits nachschauen, ob eine neuere
toolchain verfügbar ist (`go-precommit`).
# AGENTS.md — golock

`golock` is the Go reimplementation of the env-var tool [varlock](https://github.com/dmno-dev/varlock)
(schema-file-driven `.env` management: `.env.schema`, validation, secrets, multi-environment).

Status: Milestone 1 (Core), Milestone 2 (Secrets & Security) and Milestone 3
(Ecosystem, incl. the E11 proxy epic — E11S4 closes it) are implemented; the
stacked PRs are pending merge. Working basis:

- Functional analysis of the original: [`docs/varlock-functional-analysis.md`](./docs/varlock-functional-analysis.md)
- Plan (epics/stories, decisions, tenets): [`docs/epics.md`](./docs/epics.md),
  [`docs/decisions-open.md`](./docs/decisions-open.md), [`docs/tenets.md`](./docs/tenets.md)

## Product docs

Stories, epics, open decisions, ADRs, tenets and architecture in `docs/` follow the `po` skill
(https://github.com/martint17r/po-skill): load it before changing `docs/epics.md`,
`docs/decisions-open.md`, `docs/adr/`, `docs/tenets.md` or `docs/architecture.md`,
review code changes against the tenets, and run its docs-only check before a docs PR.

**Documentation language:** documentation in `docs/` and `README.md` is English. `README.de.md` is
the German pendant of `README.md` and is maintained in lockstep with it — keep both in sync.

## Go conventions

Go work follows the `go-guidelines`, `go-testing` and `go-precommit` skills
(standard-library-first, minimal dependencies, latest stable Go).

**Go version: always the latest stable version** (user instruction 2026-12-19; currently **go1.27.5**).
`go.mod` targets the latest stable version; before commits check whether a newer toolchain is
available (`go-precommit`).
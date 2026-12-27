# WP E10S3-bitwarden — Bitwarden plugin (first-party, REST + CLI)

**Binding task definition** for the Bitwarden plugin slice of E10S3 (dev-cycle tier L).
The handout [`docs/handouts/bitwarden.md`](../handouts/bitwarden.md) is part of the
binding definition (goal, integration, acceptance, tests); this WP carries the
orchestrator decisions that bind on top of it. Where the handout and this WP both
speak, the WP's *Orchestrator decisions* win (they resolve the handout's open
questions and scope calls).

- Worktree `~/projects/golock-e10s3-bitwarden`, branch `feat/e10s3-bitwarden`, base
  `feat/e10s3-pass` @ `489c452` (stack: the activation seam + the pass plugin are in
  the base — PR #77). The seam (`Registry.SetActivation`/`Activation`, one `runLoad`
  call site) EXISTS — do not re-wire the load path; register like the pass plugin.
- Prerequisites in the base: E10S1 contrib model, E10S2 declaration/init lifecycle,
  E10S3 activation seam (PR #77).

## Goal

Resolve Bitwarden references two ways: the secrets-manager REST API with a machine
token (primary, CI-friendly default), and the password-manager / Vaultwarden path
through the `bw` CLI (secondary) — as a compiled-in first-party plugin registered
through the contrib model.

## Orchestrator decisions (binding — do not re-decide)

1. **Names.** Plugin `bitwarden`; init decorator `@initBitwarden(...)`; resolver
   `bitwarden(<ref>)`. (Names verified against the taken set: builtins `cache`,
   `golock`, `exec`; the pass plugin owns `pass`.)
2. **Package.** `internal/plugins/bitwarden`. Follow the pass plugin's shape as the
   template: `Register(reg *plugin.Registry)` doing the three registrations (plugin
   identity + `@initBitwarden` root decorator + resolver), the resolver capturing the
   registry and reading `reg.Activation()` at resolve time (the seam contract — see
   `internal/plugin/activate.go` ItemLookup doc + `internal/plugins/pass/pass.go`).
   ONE registration line in `newBuiltinPlugins` (`internal/cli/commands/load.go`).
   No load-path rewiring, no `internal/plugin` changes.
3. **Reference syntax.** `bitwarden(<cipher>/<field>)` — `<cipher>` is a cipher id or
   a unique item title (exact, then unique case-sensitive match — the pass plugin's
   inference convention); `<field>` is REQUIRED: `password`, `username`, or a custom
   field name. Parse errors (missing field part, empty components) → loud located
   error naming the reference. Both backends resolve the SAME reference syntax.
4. **Backend selection.** Init arg `backend=rest|cli` (default `rest`). The selected
   backend must resolve; the other is optional — when SELECTED but unavailable
   (missing `bw` on PATH, unconfigured bw session), the error is loud and located
   (handout acceptance). `LookPath` at RESOLVE time, not load.
5. **Init arguments.** REST backend: `client_id=$ITEM`, `client_secret=$ITEM`
   (machine-token credentials — `$ITEM` references, NEVER inline literals; the
   `$ITEM` handoff + pre-resolution limitation applies: these resolve through env /
   schema items / builtins, not plugin resolvers). Optional `server=` (base URL
   override for self-hosted / Vaultwarden-compatible deployments). CLI backend: no
   golock-managed credentials — `bw`'s own auth (session/login/API-key config) is the
   backend's business; document what the CLI path expects. `id=` segmentation is the
   E10S2 lifecycle's job. Unknown init args → rejected by the validator (pass-plugin
   precedent).
6. **REST path (primary).** Hand-rolled `net/http`: machine-token → access-token
   exchange (client_credentials), then cipher/item fetch. Verify the exact endpoint /
   grant / scope shape against Bitwarden's PUBLIC API docs (behavioral reference —
   clean-room ADR 0002; the handout's "client id/secret → access token → cipher
   scopes → items" is inspiration, not gospel). The access token is cached in the
   plugin's scoped cache — fetched once per resolve pass, NEVER per value (handout
   acceptance); cipher fetches are bounded (per-item fetch or one listing + filter —
   your call, document it). Timeouts: bounded HTTP client timeouts (house precedent:
   30s exec timeout; pick an equivalent for HTTP). TLS verification stays ON (no
   InsecureSkipVerify — `server=` changes the host, never the verification).
7. **CLI path (secondary).** Exec `bw` — `bw get …` with the reference mapped to
   bw's surface (verify the subcommand/flag shape against `bw`'s own help/docs; bw is
   NOT installed on this host — fixture-pinned behavior, documented limitation, same
   class as the pass plugin's real-`pass` absence). Single argv per argument (no
   shell interpolation); stdin closed (never prompts); bounded invocations for bulk
   (one listing where bw supports it, else bounded per-item gets — document).
8. **Scope: BOTH backends.** The handout goal is binding ("two ways"). Escape hatch
   ONLY on a documented blocker: REST-only + CLI selected-but-unavailable loud +
   the choice + follow-up documented in the PR. Flag the scope decision in the PR
   either way (handout open question).
9. **Errors + secret hygiene.** HTTP non-2xx, bw non-zero exits, parse errors,
   missing CLI → loud located errors naming the reference. NEVER in any error /
   stdout / warning / log line: the resolved secret, the client secret, the access
   token (and treat the client id as sensitive-adjacent — don't echo credentials).
   Response bodies that carry secrets are never quoted in errors (clip like the pass
   plugin's GPG-stderr handling if a backend echoes content).
10. **Dependencies (T1).** Standard library only: `net/http`, `encoding/json`,
    `os/exec`, `crypto/rand`/`time` as needed. No SDK, no new module dependencies.
11. **Tests.** REST: `httptest` server faking the token exchange + cipher/item
    endpoints (happy path, 401/403/5xx, malformed JSON, slow/hang → timeout, token
    cache = one token fetch for N values, per-instance isolation). CLI: fake `bw`
    script fixture on PATH (ETXTBSY-retry pattern — the `runPassWithRetry` helper
    shape from `internal/plugins/pass/pass_test.go`; exec-form scripts; argv
    recording; exit-code knobs). Pipeline tests through the REAL load/resolve path
    (the `passwire_test.go` harness shape). Table-driven; no real Bitwarden /
    Vaultwarden, no network. Secret-hygiene assertions throughout (resolved value,
    client secret, access token never in errors/stdout/warnings).
12. **Docs.** New `docs/plugins/bitwarden.md` (syntax, both backends, init args,
    auth setup, caching, errors, the init-arg pre-resolution limitation — carry the
    pass plugin's wording class). README.md + README.de.md: ADD a bitwarden bullet to
    the existing Plugins section (created by the pass plugin PR — do not recreate the
    section; EN/DE lockstep). `docs/epics.md` NOT touched (batch follow-up PR).
13. **Gates green before every commit** (from the worktree root): `go fix -diff ./...`,
    `gofmt -l .` (empty), `go vet ./...`, `golangci-lint run`, `~/go/bin/govulncheck
    ./...`, `go test -count=1 ./...`. No local `-race` (CI runs it). Go 1.27.5 — no
    toolchain bump.
14. **Commit identity + attribution + history discipline.** Commits as
    `ripmav-bot[bot] <353694380+ripmav-bot[bot]@users.noreply.github.com>` (worktree
    config already set). EVERY commit message = subject + blank line +
    `Assisted-by: <Model> (<Effort>) via <Tool>` — read your own model via
    `env | grep -E '^PI_(MODEL|PROVIDER|REASONING_LEVEL)'`, never assume. PURE-ASCII
    subjects (a prior orchestrator commit's em dash cost two review rounds). **Add
    commits only — never amend, rebase or force-push pushed history** (a prior
    reword dropped a footer; the reviewers caught it).
15. **Known-limitation class (document in the PR, don't fight it):** `bw` is not
    installed on this host — CLI-path behavior is fixture-pinned; verify the surface
    against bw's docs, note the limitation. Same for live Bitwarden/Vaultwarden
    instances: no real-network tests, ever.

## Scope (deliver exactly this, nothing more)

- `internal/plugins/bitwarden/`: plugin registration, `@initBitwarden` validator,
  resolver (`Process` static validation of the `bitwarden(…)` call shape — no value
  access — + `Resolve`), backend selection, REST client (token exchange + cipher
  fetch + caching), CLI exec wrapper, error types, both backends' reference mapping.
- ONE registration line in `newBuiltinPlugins`.
- Tests per decision 11 (unit + httptest + fake-bw + pipeline).
- Docs per decision 12.
- Task-log entries in `docs/tasks/E10S3-bitwarden.log.md`.

**Out of scope:** other plugins; vaultwarden-specific quirks beyond `server=`;
bw auth management (the CLI path uses bw's own auth); OAuth refresh-token flows
beyond the machine-token grant; write operations to Bitwarden; epics.md changes;
a `--no-inference` flag (titles match unique-only, like pass).

## Acceptance criteria

Common (handout `README.md` rules):
- [ ] Registration through the contrib registry (own package + one registration line;
      no core edits; no `init()` magic).
- [ ] `@plugin(bitwarden)` + `@initBitwarden(...)` work through the real activation
      path; E10S2 loud errors preserved.
- [ ] `bitwarden(<cipher>/<field>)` resolves through the real load/resolve path
      (pipeline test, both backends).
- [ ] `$ITEM` handoff for the machine-token credentials (schema holds the reference,
      the instance receives the resolved value; secret never in
      errors/stdout/warnings).
- [ ] Secret hygiene: resolved secret, client secret AND access token never in any
      error/stdout/warning/log line (test-asserted).
- [ ] Fake-only tests (no real Bitwarden/Vaultwarden, no network); gates green.
- [ ] Docs: `docs/plugins/bitwarden.md` + README EN/DE bullet.

Plugin-specific (handout + WP):
- [ ] REST backend: machine-token → access-token exchange + cipher/item fetch work
      against the httptest fake; token fetched once per resolve pass (cache
      assertion — N values, 1 token fetch).
- [ ] CLI backend: `bw` exec resolves the same reference syntax; missing `bw` on PATH
      → loud located error at resolve time; single-argv guarantee (fixture-asserted).
- [ ] Backend selection: `backend=rest|cli` (default rest); selected-but-unavailable
      backend fails loud + located.
- [ ] Parse errors (missing field part, empty components) and backend errors
      (HTTP non-2xx, bw non-zero, malformed JSON) surface as located errors naming
      the reference — never the secret.
- [ ] Bounded bulk: multiple references resolve without per-value token fetches /
      unbounded invocations (assertion-backed).

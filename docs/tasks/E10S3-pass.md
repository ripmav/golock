# WP E10S3-pass — pass plugin (first-party, CLI)

**Binding task definition** for the pass plugin slice of E10S3 (dev-cycle tier L).
The handout [`docs/handouts/pass.md`](../handouts/pass.md) is part of the binding
definition (goal, integration, acceptance, tests); this WP carries the orchestrator
decisions that bind on top of it. Where the handout and this WP both speak, the WP's
*Orchestrator decisions* win (they resolve the handout's open questions).

- Worktree `~/projects/golock-e10s3-pass`, branch `feat/e10s3-pass`, base `main` @ `cdb783c`.
- Prerequisites already in the base: E10S1 contrib model + E10S2 declaration/init
  lifecycle (`internal/plugin`, activation wiring in `internal/cli/commands/load.go`).

## Goal

Resolve references from the standard unix `pass` password store (GPG-encrypted files in
`~/.password-store`), with auto-inference of the entry and bulk reads — as a compiled-in
first-party plugin registered through the contrib model.

## Orchestrator decisions (binding — do not re-decide)

1. **Names.** Plugin `pass`; init decorator `@initPass(...)`; resolver `pass(<entry>)`.
   (The Proton Pass plugin — a separate PR — uses `protonpass(…)`; the bare `pass`
   resolver name belongs to this plugin. Do not register any other resolver name.)
2. **Package.** `internal/plugins/pass` — first-party plugins live under a new
   `internal/plugins/` tree; `internal/plugin` (registry) is not modified for this
   plugin's sake beyond what the wiring needs.
3. **Registration.** Explicit, no `init()` magic: `Registry.Register(Plugin{Name:
   "pass", Version: …})` + `RegisterRootDecorator("pass", "initPass", validator)` +
   `RegisterResolver("pass", …)`, wired into the CLI's `builtinPlugins` in
   `internal/cli/commands/load.go`. The instance-aware resolver uses the activation
   holder pattern demonstrated by `internal/plugin/e10s2_test.go` (resolver registered
   before any activation exists).
4. **Activation wiring (product code).** E10S2 left `Instantiate`'s result unused in
   `runLoad`. This PR wires the `Activation` through to the plugin resolvers (holder
   pattern), keeping abort-on-error semantics: a failed instantiation fails the load.
   The frozen path stays activation-free.
5. **Init arguments.** `store=` (optional; default resolution order: `store=` init arg →
   `PASSWORD_STORE_DIR` env → `~/.password-store`). `id=` segmentation is the E10S2
   lifecycle's job. No other required inputs — GPG keyring is the auth. A store
   passphrase, if ever used, would be a `$ITEM` reference (handout) — no literal.
6. **Reference syntax + auto-inference (open question resolved: DEFAULT ON, varlock
   behavior).** `pass(<entry>)` where `<entry>` is an entry path in the store
   (e.g. `work/email`). Resolution: exact entry match wins; otherwise the entry is
   matched against store entries by prefix/substring — a UNIQUE match resolves;
   multiple matches → loud error listing the candidates (never guess silently);
   zero matches → loud error. Inference is on by default; no opt-out flag in this PR.
7. **Bulk (bounded invocations).** One listing call (`pass ls`, falling back to
   `pass find <prefix>` where that helps inference) feeds inference for many entries —
   the listing is cached in the plugin's scoped cache (E10S1 `Cache`, TTL via
   `cache.ParseTTL` conventions); one `pass show <entry>` per resolved entry. Never one
   inference lookup per value.
8. **CLI execution.** `exec.LookPath("pass")` at RESOLVE time (not load): missing `pass`
   is a loud located error. `exec.Command("pass", "show", entry)` — the entry is a
   single argv entry, never shell-interpolated. Read-only surface: `show`/`ls`/`find`
   only, no `insert` (open question resolved: read-only plugin).
9. **Errors + secret hygiene.** Missing entry / GPG failure / locked store / missing CLI
   surface as located errors naming the reference — never the secret value, never GPG
   key material. A resolved secret never appears in an error, stdout, warning or log.
10. **Dependencies (T1).** Standard library only (`os/exec`, `path/filepath`, …). No new
    module dependencies; no OpenPGP hand-rolling — decryption is `pass`'s job.
11. **Tests.** Fake `pass` script fixture on PATH (the ETXTBSY-retry pattern — see
    `internal/migrate/mediator_test.go` `decryptWithRetry` and the fake-CLI fixtures in
    `internal/migrate/migrate_test.go`): record argv, canned entries, `pass ls` output
    for inference, GPG-failure exits, locked-store behavior. Table-driven. No real
    store, no GPG key, no network. Pipeline tests (envspec → activate → resolve) prove
    the plugin works through the REAL load/resolve path, like
    `internal/plugin/acceptance_test.go` / `e10s2_test.go` do for the test plugins.
12. **Docs.** New `docs/plugins/pass.md` (schema syntax, auth, store dir resolution,
    inference semantics, error behavior). `README.md` gains a short *Plugins* section
    introducing the compiled-in plugins with a `pass` bullet; `README.de.md` mirrors it
    (lockstep, German). `docs/epics.md` is NOT touched (batch-level follow-up PR).
13. **Gates green before every commit** (from the worktree root): `go fix -diff ./...`,
    `gofmt -l .` (empty), `go vet ./...`, `golangci-lint run`, `~/go/bin/govulncheck
    ./...`, `go test -count=1 ./...`. No local `-race` (TSan broken on this arm64
    host; CI runs it). Latest stable Go (go.mod already 1.27.5 — no toolchain bump).
14. **Commit identity + attribution.** Commits as `ripmav-bot[bot]
    <353694380+ripmav-bot[bot]@users.noreply.github.com>` (worktree-local git config
    already set). Footer `Assisted-by: <Model> (<Effort>) via <Tool>` — read your own
    model via `env | grep -E '^PI_(MODEL|PROVIDER|REASONING_LEVEL)'`, never assume.
    ASCII commit subjects.
15. **Wiring refinement (orchestrator steer, 2026-12-27 — refines decision 4).** The
    activation wiring must be GENERIC, not pass-specific: one seam (e.g. a
    registry-level activation sink/hook in `internal/plugin`) so `runLoad` hands the
    `Activation` to every registered plugin that wants it with ONE call site, and a
    future first-party plugin only registers itself (plus its own holder/config inside
    `internal/plugins/<name>/`) without touching the load-path wiring again. Five more
    plugin PRs (bitwarden, 1password, proton-pass, keepass, dashlane) stack on this
    branch and depend on that seam. Abort-on-error semantics and the frozen
    path staying activation-free are unchanged.

## Scope (deliver exactly this, nothing more)

- `internal/plugins/pass/`: plugin registration, `@initPass` validator, resolver
  (`Process` static validation of the `pass(…)` call shape — no value access — +
  `Resolve`), store-entry listing + inference, `pass show` exec wrapper, error types.
- Activation wiring in the load path (decision 4) + `builtinPlugins` registration
  (decision 3).
- Tests per decision 11 (unit + pipeline).
- Docs per decision 12.
- Task-log entries in `docs/tasks/E10S3-pass.log.md`.

**Out of scope:** other plugins; `pass insert`/write operations; store encryption
changes; epics.md status changes; a `--no-infer` flag; multi-store simultaneity
(one store per instance).

## Acceptance criteria

Common (handout `README.md` rules):
- [ ] Registration through the contrib registry (no core edits beyond the wiring seams;
      no `init()` magic).
- [ ] `@plugin(pass)` + `@initPass(...)` declaration/init work through the real
      activation path; unknown plugin name / undeclared owner still error loudly
      (E10S2 behavior preserved).
- [ ] `pass(<entry>)` resolves through the real load/resolve path (pipeline test).
- [ ] `$ITEM` handoff works when an init arg carries a reference (the schema holds the
      reference, the instance receives the resolved value; secret never in
      errors/stdout/warnings).
- [ ] Secret hygiene: no resolved secret in any error/stdout/warning/log line
      (test-asserted).
- [ ] Fake-only tests (no real store, no network); gates green.
- [ ] Docs: `docs/plugins/pass.md` + README EN/DE.

Plugin-specific (handout):
- [ ] Auto-inference: a reference naming a prefix/substring resolves to the unique
      matching entry; ambiguous matches error loudly listing candidates; zero matches
      error.
- [ ] Bulk: multiple entries resolve with bounded `pass` invocations (one cached listing
      + one `show` per entry — test-asserted invocation counts).
- [ ] Missing entry / GPG failure / locked store surface as located errors naming the
      reference, never the secret.
- [ ] Missing `pass` on PATH: loud located error at resolve time.
- [ ] Entry passed as a single argv entry (no shell interpolation — test-asserted via
      the argv-recording fixture).
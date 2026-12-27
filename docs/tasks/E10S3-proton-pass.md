# WP E10S3-proton-pass — Proton Pass plugin (first-party, CLI)


**Binding task definition** for the Proton Pass plugin slice of E10S3 (dev-cycle tier L).
The handout `docs/handouts/proton-pass.md` is part of the binding definition; this WP
carries the orchestrator decisions that bind on top of it.

- Worktree `~/projects/golock-e10s3-proton-pass`, branch `feat/e10s3-proton-pass`, base
  `feat/e10s3-1password` @ `400117a` (stack: seam + pass + bitwarden +
  1password plugins are in the base). Register like the predecessors: own package +
  ONE registration line in `newBuiltinPlugins`; no load-path rewiring.

## Goal

Resolve `pass://vault/item/field` references through the official Proton Pass CLI
(`pass-cli`), authenticated with a PAT (personal/service access token) — non-
interactive, CI-friendly — as a compiled-in first-party plugin.

## Orchestrator decisions (binding — do not re-decide)

1. **Names — the collision decision (handout open question, RESOLVED; FLAG in the PR).**
   The unix-`pass` plugin (PR #77) owns the bare `pass` resolver. This plugin registers
   as: plugin `proton-pass`, init decorator `@initProtonPass(...)`, resolver
   **`protonpass(…)`**. The PR body must flag the naming choice (the handout asks for
   it): distinct resolver names keep the compiled registry unambiguous; varlock's
   `pass(...)` form for Proton Pass is NOT taken.
2. **Package.** `internal/plugins/protonpass` (package identifier `protonpass`; the
   plugin NAME stays `proton-pass`). Seam contract per the predecessors: `Register(reg)`
   (identity + `@initProtonPass` validator + resolver), resolver captures the registry
   and reads `reg.Activation()`.
3. **Reference syntax.** `protonpass(<ref>)` where `<ref>` is `pass://vault/item/field`
   OR the bare `vault/item/field` (both accepted — the scheme prefix is optional sugar;
   strip a leading `pass://` and parse three non-empty components, the 1password
   validateRef shape). Wrong component count / empty parts → loud located error naming
   the reference.
4. **Auth.** `token=$ITEM` init arg (REQUIRED; validator enforces the `$` prefix —
   inline literals + `forEnv(...)` rejected, the bitwarden/1password precedent). The PAT
   is passed to the CLI via its documented env/flag mechanism (verify against Proton's
   public docs — **env, never argv**: argv is world-visible). If the CLI's documented
   mechanism is a flag rather than env, that is a finding to flag in the report (flag
   exposure in process lists is a known CLI-side trade — document it, don't silently
   pick). `id=` segmentation via the E10S2 lifecycle. Unknown args rejected.
5. **CLI surface verification (handout open question).** The official `pass-cli`
   surface (subcommands, flags, PAT mechanism, output shapes) is verified against
   Proton's PUBLIC docs (clean-room; varlock is inspiration only). `pass-cli` is NOT
   installed on this host — fixture-pinned behavior, documented limitation. **If the
   official CLI does not provide the needed commands/mechanism, FLAG it in the report —
   do NOT silently substitute a third-party CLI** (trust + clean-room).
6. **Batch + caching.** Bounded invocations (handout acceptance class): one cached
   invocation per unique resolved thing, never per value — a listing call where the CLI
   offers one (feeding inference/lookup), a get per resolved item; cache in the plugin's
   scoped cache with LENGTH-PREFIXED keys (the bitwarden/1password collision precedent).
   If the CLI offers no batch form, per-unique-ref reads + cache are the accepted shape
   (argue it in the report per the pass decision-7 / 1password Option B precedent).
7. **Errors + hygiene.** Parse errors, unknown vault/item/field, CLI non-zero exits →
   loud located errors naming the reference. NEVER in any error/stdout/warning/log:
   the resolved secret, the PAT, or any env echo (the PAT travels via env — error paths
   must not dump the subprocess env; clip + redact CLI stderr like the 1password
   precedent).
8. **Dependencies (T1).** Standard library only (`os/exec`, `strings`, ...). No SDK,
   no new module dependencies.
9. **Tests.** Fake `pass-cli` script fixture on PATH (the `runPassWithRetry`/`runBW*`
   ETXTBSY shape; exec-form scripts; argv + ENV recording — the PAT must arrive via
   env/flag, NEVER argv; canned items; exit-code knobs; unknown vault/item/field).
   Pipeline tests through the REAL load/resolve path (the passwire/bitwardenwire/
   onepasswordwire harness template). Table-driven; no real Proton Pass, no network.
   Secret-hygiene assertions throughout.
10. **Docs.** New `docs/plugins/proton-pass.md` (syntax incl. the resolver-name choice,
    init args, PAT setup, caching, errors, the init-arg pre-resolution limitation —
    predecessor wording class, known limitations). README.md + README.de.md: ADD a
    proton-pass bullet to the existing Plugins section (EN/DE lockstep; alphabetical
    placement like the predecessors; section not recreated). `docs/epics.md` NOT touched.
11. **Gates green before every commit** (worktree root): `go fix -diff ./...`,
    `gofmt -l .` (empty), `go vet ./...`, `golangci-lint run`, `~/go/bin/govulncheck
    ./...`, `go test -count=1 ./...`. No local `-race`. Go 1.27.5 — no toolchain bump.
12. **Commit identity + attribution + history discipline.** Commits as `ripmav-bot[bot]
    <353694380+ripmav-bot[bot]@users.noreply.github.com>` (worktree config already
    set). EVERY commit message = subject + blank line + `Assisted-by: <Model> (<Effort>)
    via <Tool>` — read your own model via `env | grep -E '^PI_(MODEL|PROVIDER|
    REASONING_LEVEL)'`, never assume. PURE-ASCII subjects. **Add commits only — never
    amend, rebase or force-push pushed history.**
13. **Known-limitation class (document in the PR):** `pass-cli` not installed on this
    host — CLI behavior fixture-pinned; verify the surface against Proton's public docs.

## Scope (deliver exactly this, nothing more)

- `internal/plugins/protonpass/`: plugin registration, `@initProtonPass` validator,
  resolver (Process static validation + addDep; Resolve), ref parsing (scheme-optional
  three-component), PAT handling (env/flag per the verified surface), batch/cache
  mechanism, exec wrapper, errors.
- ONE registration line in `newBuiltinPlugins`.
- Tests per decision 9.
- Docs per decision 10.
- Task-log entries in `docs/tasks/E10S3-proton-pass.log.md`.

**Out of scope:** other plugins; Proton Pass write operations; vault/item creation;
epics.md changes; inference beyond unique-match (the handout does not require
auto-inference for this plugin — exact vault/item/field, loud on unknown).

## Acceptance criteria

Common (handout README rules): registration through the contrib registry (own package +
one line, no init() magic); `@plugin(proton-pass)` + `@initProtonPass(...)` through the
real activation path; resolution through the real load/resolve path (pipeline test);
`$ITEM` handoff for the PAT (schema holds the reference, instance receives the value);
secret hygiene (test-asserted); fake-only tests; gates; docs EN/DE.

Plugin-specific (handout + WP):
- [ ] `pass://vault/item/field` (and bare `vault/item/field`) resolves through the CLI
      with the PAT (env/flag — never argv, fixture-asserted).
- [ ] Parse errors, unknown vault/item/field, and CLI non-zero exits surface as located
      errors naming the reference — never the secret, never the PAT.
- [ ] Bounded invocations (assertion-backed; the batch/cache argument in the report).
- [ ] Missing CLI on PATH: loud located error at resolve time; single-argv exec.
- [ ] The resolver-name choice (`protonpass`, not `pass`) flagged in the PR.

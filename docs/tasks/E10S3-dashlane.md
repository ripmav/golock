# WP E10S3-dashlane — Dashlane plugin (first-party, CLI)


**Binding task definition** for the Dashlane plugin slice of E10S3 (dev-cycle tier L).
The handout `docs/handouts/dashlane.md` is part of the binding definition; this WP
carries the orchestrator decisions that bind on top of it.

- Worktree `~/projects/golock-e10s3-dashlane`, branch `feat/e10s3-dashlane`, base
  `feat/e10s3-keepass` @ `d7c35b3` (stack: seam + pass + bitwarden +
  1password + proton-pass + keepass plugins are in the base). Register like the
  predecessors: own package + ONE registration line in `newBuiltinPlugins`; no
  load-path rewiring.

## Goal

Resolve `dl://` references through the official Dashlane CLI (`dcli`), with service
device keys for CI (non-interactive) — as a compiled-in first-party plugin.

## Orchestrator decisions (binding — do not re-decide)

1. **Names.** Plugin `dashlane`; init decorator `@initDashlane(...)` (the E10S2
   `init<Plugin>` grammar); resolver `dl(<ref>)`.
2. **Package.** `internal/plugins/dashlane` (identifier `dashlane` — valid Go
   identifier). Seam contract per the predecessors: `Register(reg)` (identity +
   `@initDashlane` validator + resolver), resolver captures the registry and reads
   `reg.Activation()`.
3. **Reference syntax — binding primary form + verification obligation.** Primary
   binding: `dl://<item>/<field>` — TWO non-empty components (the item, then the field;
   field required per the house precedent — no implicit password default). The exact
   component shape is under-specified in the binding sources (the handout ellipses it:
   `dl://…`; the functional analysis has no detail) — the implementer MUST verify the
   addressing against `dcli`'s official docs/--help (handout open question). **If the
   documented surface requires a different shape (e.g. a vault component, item IDs, or
   a different field addressing), FLAG it in the report with the doc source and
   implement the verified shape** (the proton-pass login/session + keepass CLI-surface
   pattern: verify → flag → implement, never silently substitute). Wrong/missing/empty
   components → loud located errors naming the reference.
4. **Surface existence verification (prominent obligation).** `dcli` is NOT installed
   on this host — fixture-pinned behavior, documented limitation. Verify the CLI's
   EXISTENCE + official-ness + subcommand/flag shape against Dashlane's official docs.
   **If the official `dcli` does not exist or its documented surface cannot deliver the
   handout's goal, FLAG it prominently in the report — do NOT substitute a
   third-party CLI** (trust + clean-room; the proton-pass/keepass precedent). The
   service-device-key CI path + the interactive path both bind to the official CLI.
5. **Auth (init args).** Service device key for CI (handout goal): `device-key=$ITEM`
   + `device-id=$ITEM` (both `$`-prefix enforced — inline literals + `forEnv(...)`
   rejected with dedicated messages, the predecessor precedent; the handout's "service
   device key / device id" + "data type for the device key if typed"). Delivery via the
   CLI's documented mechanism — **never argv** (argv is world-visible; fixture-asserted).
   Interactive login path: documented; stdin closed on every invocation (degrades to a
   prompt that fails loudly, never hangs — the 1password app-path precedent); headless
   CI uses the device-key path. `id=` segmentation via the E10S2 lifecycle. Unknown args
   rejected. If the verified CLI surface has a different auth shape (e.g. env-based
   device auth), FLAG + adapt per decision 3/4.
6. **Batch + caching.** Bounded invocations (handout acceptance class): one cached
   invocation per unique resolved thing, never per value — per-unique-ref reads + cache
   unless the verified CLI surface offers a batch/listing form (argue per the
   predecessors' precedent; cache keys LENGTH-PREFIXED — the collision precedent).
   The device-key/session lifecycle per the verified surface (if `dcli` establishes a
   session like pass-cli, the scoped-session-dir pattern applies — verify + flag).
7. **Errors + hygiene.** `dl://` parse errors, unknown item/field, `dcli` non-zero
   exits → loud located errors naming the reference. NEVER in any error/stdout/warning/
   log: the resolved secret, the device key, any env echo. Clip CLI stderr; REDACT-
   BEFORE-CLIP on any secret material in diagnostics (the 1password/proton-pass lesson).
8. **Dependencies (T1).** Standard library only (`os/exec`, `strings`, ...). No SDK,
   no new module dependencies (the handout: exec `dcli`, no SDK).
9. **Tests.** Fake `dcli` script fixture on PATH (the `runPassWithRetry`/`runBW*`/
   `runOp`/`runPass` ETXTBSY shape; exec-form scripts; argv + ENV recording — the device
   key must arrive via the documented mechanism, NEVER argv; canned secrets; non-zero
   exits; unknown item/field). Pipeline tests through the REAL load/resolve path (the
   predecessor wire-harness template). Table-driven; no real Dashlane, no network.
   Secret-hygiene assertions throughout.
10. **Docs.** New `docs/plugins/dashlane.md` (syntax per the verified shape, init args,
    both auth paths, caching, errors, the init-arg pre-resolution limitation —
    predecessor wording class, known limitations incl. the service-device-key
    lifecycle out-of-scope note the handout requires). README.md + README.de.md: ADD a
    dashlane bullet to the existing Plugins section (EN/DE lockstep; alphabetical
    placement; section not recreated). `docs/epics.md` NOT touched.
11. **Gates green before every commit** (worktree root): `go fix -diff ./...`,
    `gofmt -l .` (empty), `go vet ./...`, `golangci-lint run`, `~/go/bin/govulncheck
    ./...`, `go test -count=1 ./...`. No local `-race`. Go 1.27.5 — no toolchain bump.
12. **Commit identity + attribution + history discipline.** Commits as `ripmav-bot[bot]
    <353694380+ripmav-bot[bot]@users.noreply.github.com>` (worktree config already
    set). EVERY commit message = subject + blank line + `Assisted-by: <Model> (<Effort>)
    via <Tool>` — read your own model via `env | grep -E '^PI_(MODEL|PROVIDER|
    REASONING_LEVEL)'`, never assume. PURE-ASCII subjects. **Add commits only — never
    amend, rebase or force-push pushed history.**
13. **Known-limitation class (document in the PR):** `dcli` not installed on this host
    — CLI behavior fixture-pinned; surface verified against Dashlane's official docs;
    the service-device-key lifecycle (rotation/revocation) is OUT OF SCOPE for E10S3
    (handout requirement — document it).

## Scope (deliver exactly this, nothing more)

- `internal/plugins/dashlane/`: plugin registration, `@initDashlane` validator
  (device-key/device-id + the auth paths), resolver (Process static validation + addDep;
  Resolve), ref parsing (verified shape), device-key delivery (documented mechanism,
  never argv), batch/cache mechanism, exec wrapper, errors.
- ONE registration line in `newBuiltinPlugins`.
- Tests per decision 9.
- Docs per decision 10.
- Task-log entries in `docs/tasks/E10S3-dashlane.log.md`.

**Out of scope:** other plugins; Dashlane write operations; item/vault creation; the
service-device-key lifecycle (rotation/revocation — decision 13); epics.md changes;
auto-inference (exact item/field, loud on unknown — the handout does not require
inference).

## Acceptance criteria

Common (handout README rules): registration through the contrib registry (own package +
one line, no init() magic); `@plugin(dashlane)` + `@initDashlane(...)` through the real
activation path; resolution through the real load/resolve path (pipeline test);
`$ITEM` handoff for the device key (schema holds the reference, instance receives the
value); secret hygiene (test-asserted); fake-only tests; gates; docs EN/DE.

Plugin-specific (handout + WP):
- [ ] Service-device-key (CI) path resolves non-interactively; the interactive path is
      documented and degrades to a prompt, never a hang.
- [ ] `dl://` parse errors and `dcli` non-zero exits surface as located errors naming
      the reference — never the secret, never the device key.
- [ ] The device key travels via the documented mechanism, never argv (fixture-asserted).
- [ ] Missing CLI on PATH: loud located error at resolve time; single-argv exec.
- [ ] Bounded invocations (assertion-backed; the batch argument in the report).

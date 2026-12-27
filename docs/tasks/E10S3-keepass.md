# WP E10S3-keepass — KeePass plugin (first-party, CLI)


**Binding task definition** for the KeePass plugin slice of E10S3 (dev-cycle tier L).
The handout `docs/handouts/keepass.md` is part of the binding definition; this WP
carries the orchestrator decisions that bind on top of it.

- Worktree `~/projects/golock-e10s3-keepass`, branch `feat/e10s3-keepass`, base
  `feat/e10s3-proton-pass` @ `7f5ad68` (stack: seam + pass + bitwarden +
  1password + proton-pass plugins are in the base). Register like the predecessors: own
  package + ONE registration line in `newBuiltinPlugins`; no load-path rewiring.

## Goal

Resolve KeePass references from a KDBX database through `keepassxc-cli`, with
password/keyfile auth and bulk reads — as a compiled-in first-party plugin.

## Orchestrator decisions (binding — do not re-decide)

1. **Names.** Plugin `keepass`; init decorator `@initKeepass(...)` (the E10S2
   `init<Plugin>` grammar); resolver `keepass(<ref>)`.
2. **Package.** `internal/plugins/keepass` (identifier `keepass` — valid Go identifier).
   Seam contract per the predecessors: `Register(reg)` (identity + `@initKeepass`
   validator + resolver), resolver captures the registry and reads `reg.Activation()`.
3. **Interface: `keepassxc-cli` exec ONLY** (handout default: "suffices"; direct
   KDBX-4.0 parsing is a large binary-format effort — KDBX3 + HMAC block + inner header
   + compressed XML + Argon2/AES/KDF — OUT OF SCOPE for E10S3, no strong reason in
   this session; the handout says so explicitly). No crypto/KDF dependencies (T1).
4. **Reference syntax.** `keepass(<entry-path>/<field>)` — the LAST slash-separated
   component is the entry field (attribute name, e.g. `password`, `username`, or a
   custom attribute); everything before it is the entry path (group chain + entry name,
   e.g. `Email/Google/google@example.com`). Field required (the bitwarden precedent —
   no implicit password default). Wrong/missing components → loud located errors naming
   the reference. Multiple slashes in the entry path are the group hierarchy (keepassxc's
   model).
5. **Auth (init args).** `db=` (database path, REQUIRED — explicit, no implicit
   discovery); `password=$ITEM` (the database password VALUE via an `$ITEM` reference —
   validator enforces the `$` prefix, never inline); `keyfile=$ITEM` (the KEYFILE PATH
   via an `$ITEM` reference — same enforcement). At least one of password/keyfile
   REQUIRED at declaration (loud otherwise — the handout's auth matrix). Unknown args
   rejected; `id=` segmentation via the E10S2 lifecycle.
6. **CLI auth delivery (verify against keepassxc's PUBLIC docs — the CLI is NOT
   installed on this host; fixture-pinned, documented limitation; handout open
   question resolved here).** Password via the CLI's stdin mechanism (NEVER argv —
   argv is world-visible; `--key-file-file` for the keyfile path is fine — a path is
   not the secret). If keepassxc's documented surface differs (e.g. a different stdin
   flag or an env mechanism), FLAG it in the report with the doc source — do NOT
   silently substitute.
7. **Auth matrix (handout acceptance).** Password-only, keyfile-only, and
   password+keyfile all work through the CLI — three separate pipeline tests.
8. **Bulk (handout acceptance: "without re-prompting / re-opening per value where the
   CLI allows").** keepassxc-cli has no persistent-session/bulk-value mode — each
   invocation re-opens the DB (CLI nature; document it). Bounded shape per the
   predecessors' precedent: one cached invocation per UNIQUE entry path (N unique
   entries = N invocations, duplicates deduped — assertion-backed); the password rides
   via stdin per invocation (no re-prompting). Argue the "where the CLI allows"
   condition in the report (the pass decision-7 / 1password Option B precedent).
9. **Errors + hygiene.** Wrong password / missing keyfile / missing entry / DB not
   found / CLI non-zero exits → loud located errors naming the reference. NEVER in any
   error/stdout/warning/log: the database password, the keyfile contents, or any env
   echo. Clip CLI stderr; REDACT-BEFORE-CLIP on any secret material in diagnostics (the
   1password lesson — redaction runs BEFORE clipping so a secret split across the clip
   boundary cannot leak a prefix; keepassxc should not echo the password, but the
   defense is structural).
10. **Dependencies (T1).** Standard library only (`os/exec`, `strings`, ...). No
    crypto/KDF (no direct KDBX), no new module dependencies.
11. **Tests.** Fake `keepassxc-cli` script fixture on PATH (the `runPassWithRetry`/
    `runBW*`/`runOp` ETXTBSY shape; exec-form scripts; argv + ENV recording — the
    password must arrive via stdin, NEVER argv; canned entries; auth-failure knobs;
    missing-entry/missing-keyfile/missing-DB knobs). Pipeline tests through the REAL
    load/resolve path (the predecessor wire-harness template). Table-driven; no real
    database, no network. Secret-hygiene assertions throughout.
12. **Docs.** New `docs/plugins/keepass.md` (syntax, init args incl. the auth matrix,
    CLI auth delivery, caching, errors, the init-arg pre-resolution limitation —
    predecessor wording class, known limitations). README.md + README.de.md: ADD a
    keepass bullet to the existing Plugins section (EN/DE lockstep; alphabetical
    placement; section not recreated). `docs/epics.md` NOT touched.
13. **Gates green before every commit** (worktree root): `go fix -diff ./...`,
    `gofmt -l .` (empty), `go vet ./...`, `golangci-lint run`, `~/go/bin/govulncheck
    ./...`, `go test -count=1 ./...`. No local `-race`. Go 1.27.5 — no toolchain bump.
14. **Commit identity + attribution + history discipline.** Commits as `ripmav-bot[bot]
    <353694380+ripmav-bot[bot]@users.noreply.github.com>` (worktree config already
    set). EVERY commit message = subject + blank line + `Assisted-by: <Model> (<Effort>)
    via <Tool>` — read your own model via `env | grep -E '^PI_(MODEL|PROVIDER|
    REASONING_LEVEL)'`, never assume. PURE-ASCII subjects. **Add commits only — never
    amend, rebase or force-push pushed history.**
15. **Known-limitation class (document in the PR):** `keepassxc-cli` not installed on
    this host — CLI behavior fixture-pinned; verify the surface against keepassxc's
    public docs; the DB re-opens per invocation (CLI nature; the cache dedupes).

## Scope (deliver exactly this, nothing more)

- `internal/plugins/keepass/`: plugin registration, `@initKeepass` validator (db/
  password/keyfile + the auth matrix), resolver (Process static validation + addDep;
  Resolve), ref parsing (entry-path/field), CLI auth delivery (stdin password,
  keyfile flag), batch/cache mechanism, exec wrapper, errors.
- ONE registration line in `newBuiltinPlugins`.
- Tests per decision 11 (incl. the three-way auth matrix).
- Docs per decision 12.
- Task-log entries in `docs/tasks/E10S3-keepass.log.md`.

**Out of scope:** other plugins; direct KDBX-4.0 parsing (decision 3); KeePass write
operations; vault creation; epics.md changes; auto-inference (exact entry-path/field,
loud on unknown — the handout does not require inference).

## Acceptance criteria

Common (handout README rules): registration through the contrib registry (own package +
one line, no init() magic); `@plugin(keepass)` + `@initKeepass(...)` through the real
activation path; resolution through the real load/resolve path (pipeline test);
`$ITEM` handoff for password + keyfile (schema holds the references, instance receives
the values); secret hygiene (test-asserted); fake-only tests; gates; docs EN/DE.

Plugin-specific (handout + WP):
- [ ] Password-only, keyfile-only, and password+keyfile auth all work through the CLI
      (three pipeline tests).
- [ ] Bulk: multiple references resolve without re-prompting / re-opening per value
      where the CLI allows (cache-dedup assertion + the "where the CLI allows"
      argument in the report).
- [ ] Wrong-password / missing-keyfile / missing-entry surface as located errors —
      never the secret, never the keyfile contents.
- [ ] The database password travels via stdin, never argv (fixture-asserted).
- [ ] Missing CLI on PATH: loud located error at resolve time; single-argv exec.

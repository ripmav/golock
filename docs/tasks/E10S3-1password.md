# WP E10S3-1password — 1Password plugin (first-party, CLI)


**Binding task definition** for the 1Password plugin slice of E10S3 (dev-cycle tier L).
The handout `docs/handouts/1password.md` is part of the binding definition; this WP
carries the orchestrator decisions that bind on top of it.

- Worktree `~/projects/golock-e10s3-1password`, branch `feat/e10s3-1password`, base
  `feat/e10s3-bitwarden` @ `880643c` (stack: the activation seam, pass
  plugin, bitwarden plugin are in the base). Register like the pass/bitwarden plugins:
  own package + ONE registration line in `newBuiltinPlugins`; no load-path rewiring.

## Goal

Resolve `op(op://vault/item/field)` references from the 1Password CLI (`op`),
supporting both the local app (biometric unlock) and a service account (`op inject`
batch) for CI — as a compiled-in first-party plugin.

## Orchestrator decisions (binding — do not re-decide)

1. **Names.** Plugin `1password`; init decorator `@init1password(...)` (the E10S2
   `init<Plugin>` grammar over the plugin name); resolver `op(op://vault/item/field)`.
2. **Package.** `internal/plugins/onepassword` (package identifier `onepassword` — a
   valid Go identifier; the plugin NAME stays `1password` per the handout). Follow the
   pass/bitwarden template: `Register(reg)` (identity + `@init1password` validator +
   resolver), resolver captures the registry and reads `reg.Activation()`.
3. **Reference syntax.** `op(op://vault/item/field)` — scheme `op://` + vault/item/
   field components. Malformed refs (missing components, wrong scheme, empty parts) →
   loud located error naming the reference.
4. **Auth paths (handout: both resolve; the active path selected by init config; loud
   when neither is available).** Init arg `auth=app|service-account` (default `app`):
   - `service-account`: requires `token=$ITEM` (the `OP_SERVICE_ACCOUNT_TOKEN` value
     via an `$ITEM` reference — NEVER an inline literal; the validator enforces the
     `$` prefix like the bitwarden credentials). Golock passes the token to the op
     subprocess via the `OP_SERVICE_ACCOUNT_TOKEN` ENV (the documented mechanism —
     never in argv: argv is world-visible in the process list).
   - `app`: no token; op uses the desktop-app integration (biometrics). Inherently
     interactive — document it; stdin closed on every op invocation (a stdin prompt
     fails loudly, never hangs; the handout's "degrades to a prompt, never a hang"
     holds via closed stdin + the desktop app's own prompt surface).
   - Selected path unavailable (missing `op` on PATH at resolve time; service-account
     without a token at declaration/resolve) → loud located error.
5. **Batch (handout acceptance: bounded invocations — "do not spawn one process per
   value when a batch call exists").** `op` has batch forms (`op inject` template-on-
   stdin, `op run`). Implementation approach is the implementer's choice, verified
   against the op CLI's PUBLIC docs (op is NOT installed on this host — fixture-pinned,
   documented limitation):
   - Option A: one `op inject` invocation carrying all collected `op://` refs (collected
     statically in Process / before first resolve), output parsed with unique markers.
   - Option B: `op read` per UNIQUE reference + cache (bounded: N unique refs = N
     invocations, duplicates deduped) — with the handout's "when a batch call exists"
     condition argued in the PR (e.g. inject's template model does not map to
     schema-embedded refs). A documented Option B is an accepted deviation (the pass
     decision-7 precedent); an UNargued per-value spawn is not.
   - Invocation counts asserted in tests either way.
6. **Errors + hygiene.** op non-zero exits (missing item/field, locked vault, auth
   required) → loud located errors naming the reference. NEVER in any error/stdout/
   warning/log: the resolved secret, the service token, or any env echo (the token
   travels via env — error paths must not dump the subprocess env).
7. **Dependencies (T1).** Standard library only (`os/exec`, `strings`, ...). No SDK,
   no new module dependencies.
8. **Tests.** Fake `op` script fixture on PATH (the `runPassWithRetry`/`runBWWithRetry`
   ETXTBSY shape; exec-form scripts; argv + ENV recording — assert the token arrives
   via env, NOT argv; canned secrets; non-zero exits; missing fields; batch-count
   assertions). Pipeline tests through the REAL load/resolve path (the passwire/
   bitwardenwire harness template). Table-driven; no real 1Password, no network.
   Secret-hygiene assertions throughout.
9. **Docs.** New `docs/plugins/onepassword.md` (syntax, both auth paths, init args,
   batch behavior, errors, the init-arg pre-resolution limitation — pass-plugin wording
   class, known limitations). README.md + README.de.md: ADD a 1password bullet to the
   existing Plugins section (EN/DE lockstep). `docs/epics.md` NOT touched.
10. **Gates green before every commit** (worktree root): `go fix -diff ./...`,
    `gofmt -l .` (empty), `go vet ./...`, `golangci-lint run`, `~/go/bin/govulncheck
    ./...`, `go test -count=1 ./...`. No local `-race`. Go 1.27.5 — no toolchain bump.
11. **Commit identity + attribution + history discipline.** Commits as `ripmav-bot[bot]
    <353694380+ripmav-bot[bot]@users.noreply.github.com>` (worktree config already
    set). EVERY commit message = subject + blank line + `Assisted-by: <Model> (<Effort>)
    via <Tool>` — read your own model via `env | grep -E '^PI_(MODEL|PROVIDER|
    REASONING_LEVEL)'`, never assume. PURE-ASCII subjects. **Add commits only — never
    amend, rebase or force-push pushed history.**
12. **Known-limitation class (document in the PR):** `op` not installed on this host —
    CLI behavior fixture-pinned; verify the surface against op's public docs; the local
    app path is inherently interactive (the service account is the CI story).

## Scope (deliver exactly this, nothing more)

- `internal/plugins/onepassword/`: plugin registration, `@init1password` validator,
  resolver (Process static validation + addDep; Resolve), ref parsing, auth-path
  selection, batch mechanism (Option A or B per decision 5), exec wrapper, errors.
- ONE registration line in `newBuiltinPlugins`.
- Tests per decision 8.
- Docs per decision 9.
- Task-log entries in `docs/tasks/E10S3-1password.log.md`.

**Out of scope:** other plugins; `op item create/edit` (read-only); SSH agent /
connect integrations; biometric prompt handling (desktop app's surface); epics.md.

## Acceptance criteria

Common (handout README rules): registration through the contrib registry (own package +
one line, no init() magic); `@plugin(1password)` + `@init1password(...)` through the
real activation path; resolution through the real load/resolve path (pipeline test);
`$ITEM` handoff for the service token (schema holds the reference, instance receives
the value); secret hygiene (test-asserted); fake-only tests; gates; docs EN/DE.

Plugin-specific (handout + WP):
- [ ] Local-app path and service-account path both resolve; the active path selected
      by the init config; loud when neither is available.
- [ ] Batch: multiple `op(...)` values resolve with a bounded number of `op`
      invocations (assertion-backed; Option B argues the handout condition in the PR).
- [ ] `op://vault/item/field` parse errors and op non-zero exits surface as located
      errors naming the reference — never the secret.
- [ ] The service token travels via env, never argv (fixture-asserted) and never
      appears in errors/stdout/warnings/logs.
- [ ] Missing `op` on PATH: loud located error at resolve time; single-argv exec
      (refs as one argv entry).

# Task log — E10S3-pass (pass plugin, first-party CLI)

Cycle state lives here (dev-cycle). Tier L. Worktree `~/projects/golock-e10s3-pass`,
branch `feat/e10s3-pass` (base `main` @ `cdb783c`; contrib stack #74+#75 merged).
Binding definition: `docs/tasks/E10S3-pass.md` + `docs/handouts/pass.md`.
Cross-story state: `docs/tasks/E10S3-orchestration.md` (main worktree, untracked).

- L1 (2026-12-27, orchestrator): WP written — `docs/tasks/E10S3-pass.md` (binding).
  Handout open questions resolved in the WP: auto-inference DEFAULT ON (varlock
  behavior); read-only surface (show/ls/find, no insert); store dir via `store=` init
  arg → `PASSWORD_STORE_DIR` → `~/.password-store`; resolver name `pass` owned by this
  plugin (proton-pass gets `protonpass` — see orchestration state decision 1);
  `internal/plugins/pass` package layout; epics.md deferred to a batch follow-up PR.
  Worktree + branch created; launch path A (native subagent tool), profiles worker /
  review.
- L2 (2026-12-27, implementer, cycle round 1): launched — Path A, profile `worker`
  (implementation), run id `86284b29-71cd-4de3-afa7-94541640aaf6@1`, cwd = worktree.
  Brief: WP + handouts binding; implementer pushes the branch, orchestrator opens the
  PR after review.
- L2b (2026-12-27, orchestrator): steer sent mid-run — WP decision 4 refined (new WP
  decision 15): the activation wiring must be GENERIC (one seam in internal/plugin +
  one runLoad call site serving every plugin), because five more plugin PRs stack on
  this branch. Structural consequence recorded in the orchestration state: the plugin
  PRs form a STACK (pass = root from main; later plugins branch from the previous
  plugin's final branch) in one new GitHub stack object; parallel from-main PRs would
  duplicate the seam six ways. Note: orchestrator edited the WP (decision 15) while the
  implementer runs — verify worktree state before opening the PR and commit the WP if
  it ended up uncommitted.
  Next: completeness review on the implementer's final report.
- L3 (2026-12-27, implementer, cycle round 1): implementation complete — all local
  gates green, branch pushed. Decision 15 (generic activation wiring) implemented as
  specified: the seam is registry-level in internal/plugin (`Registry.SetActivation` /
  `Registry.Activation`) — runLoad hands the Activation to every instance-aware resolver
  contribution with ONE call site; a future plugin only registers itself (its own
  package under internal/plugins/<name>/, capturing its registry) and reads the
  activation through that registry — no load.go change. Abort-on-error kept (a failed
  instantiation fails the load before any activation is recorded); the frozen path
  stays activation-free.
  Shipped: internal/plugins/pass (registration, @initPass validator — store=/id= only;
  resolver Process call-shape + addDep for argument refs, Resolve; store-entry listing +
  inference — exact → unique case-sensitive substring, ambiguous/zero loud; cached
  `pass ls` + cached `pass show`; single-argv exec, PASSWORD_STORE_DIR export, stdin
  closed, LookPath at resolve time; located errors with clipped GPG stderr — never the
  secret); commands/load.go wiring (Instantiate BEFORE Resolve via preResolveItemLookup
  — env first, then the referenced item's schema graph through a base-resolver engine;
  SetActivation; builtinPlugins registers pass explicitly, no init() magic).
  Judgment call (within decision 7's conditional wording): listing is `pass ls` only —
  the full listing feeds substring inference for any prefix, so a `pass find` fallback
  adds a second code path with no behavioral gain; recorded here for the reviewers.
  Judgment call 2: the $-reference walker is duplicated locally (commands + pass
  package) instead of exporting one from internal/resolve — the wiring-seam rule keeps
  core untouched.
  Tests: unit (internal/plugins/pass — registration/collisions, validator, call shape,
  addDep, inference, store resolution, no-activation + instance lifecycle) and pipeline
  (internal/cli/commands/passwire_test.go — fake pass CLI fixture with argv recording:
  exact/bulk invocation counts, inference unique/ambiguous/zero, $ITEM handoff with
  resolved-store assertion, GPG failure/locked store, missing CLI, single argv, store
  resolution fallbacks, instance selection by id/default/ambiguous, builtinPlugins
  end-to-end; secret-hygiene assertions throughout). E10S2 wiring tests stay green.
  Docs: docs/plugins/pass.md + README EN/DE Plugins sections (lockstep).
  Note: the pass CLI is not installed on this host — the handout's "verify against the
  installed pass --help" open question could not be exercised here; the semantics are
  pinned by the WP decisions and the fixture.
  Next: completeness review on the implementer's final report.
- L4 (2026-12-27, orchestrator): implementer report received — 3 commits, pushed
  (origin/feat/e10s3-pass @ 65044a6), tree clean. Independent gate verification from
  the worktree root: go fix -diff clean, gofmt empty, go vet clean, golangci-lint "No
  issues found", govulncheck "No vulnerabilities found", go test -count=1 ./... = 2950
  passed in 25 packages. Implementer-flagged items for the reviewers: (a) Instantiate
  moved before Resolve with preResolveItemLookup (semantics change, risk 3), (b)
  decision 7 partial deviation — pass ls only, no pass find fallback (justified, no
  behavioral gain), (c) duplicated expr-ref walkers (risk 4), (d) real pass CLI not
  installed on this host — output shapes pinned by fixtures only. Next: L5 completeness
  review (fresh review-profile run).
- L5 (2026-12-27, orchestrator): completeness review round 1 launched — Path A,
  profile `review` (read-only, no shell: static review; mechanical evidence provided as
  files /tmp/e10s3-pass-r1.diff + /tmp/e10s3-pass-commits.txt + this log's L3/L4).
  First attempt (4894b2aa…@1) cancelled: the review profile has no bash and the brief
  assumed it could run tests/git — relaunched fresh with a static brief. Also: the L4
  log commit was amended to add the missing Assisted-by footer (f54a1da → da9c938,
  force-with-lease; no consumers yet). Run id `4dd17f77-4f1e-454e-bf2a-44f448b06493@1`.

- L6 (2026-12-27, orchestrator): completeness round 1 verdict INCOMPLETE — single gap:
  the L4 task-log commit (da9c938, orchestrator's own) had a non-ASCII em dash in its
  subject (decision 14 violation). All other scope/decisions/acceptance delivered.
  Fix: message-only reword of the orchestrator's own commit (no tree change, no code —
  a fixer subagent adds no verification value for a one-word reword of an orchestrator
  bookkeeping commit; documented here instead of silently skipped). Closure gets an
  independent fresh re-review (round 2, gap-focused) per the cycle's re-reviewer rule.
  Reviewer's "observed, not scored" items carried to the bug-review phase:
  (1) preResolveItemLookup semantics (init refs into plugin-resolved items fail
  loudly), (2) duplicated $-ref walkers (load.go collectExprRefs / pass.go
  addExprRefs — drift risk), (3) show-cache key naive concatenation "show:"+store+":"+
  entry (pass.go:337 — theoretical cross-store collision on ':'-bearing paths; the
  plugin cache is shared across instances).
- L7 (2026-12-27, orchestrator): completeness round 2 verdict — round-1 gap CLOSED
  (all subjects ASCII-verified, reword confirmed tree-neutral via blob-hash comparison),
  but the reword introduced a regression: `git commit --amend -m` had replaced the whole
  message and dropped the Assisted-by footer from the L4 commit (decision 14, second
  half). Fixed by rebuilding the two log commits (detached amend + cherry-pick): L4
  afb81f9 → c2f41ae (footer restored, message = subject + blank line + trailer), L6
  78ae824 → d6bb53c. Tree verified byte-identical to the pre-rewrite tip (empty diff);
  all 5 subjects ASCII; all 5 carry the Assisted-by trailer (self-checked with the same
  evidence pipeline the reviewer reads). SHA-churn note: log-only commits' SHAs shift
  with every metadata rewrite (f54a1da → da9c938 → afb81f9 → c2f41ae; 78ae824 →
  d6bb53c) — the tree content is stable; L5/L6 entries above reference the then-current
  SHAs. Round 3 gap-focused re-review launching on this head.
- L8 (2026-12-27, orchestrator): completeness phase CLOSED — round 3 verdict COMPLETE
  (all 6 commits: non-empty Assisted-by trailers, pure-ASCII subjects character-verified,
  bot identity; blob-hash comparison proves no regression — only the log file changed).
  Cycle tally: implementer r1 → completeness r1 INCOMPLETE (1 gap, orchestrator's
  em-dash subject) → r2 INCOMPLETE (footer dropped by the reword) → r3 COMPLETE.
  Next: L9 bug review (fresh review-profile run, static; delta = whole PR; probes =
  the three completeness "observed, not scored" items + orchestrator probes).
- L9 (2026-12-27, orchestrator): bug review verdict — 3 bugs (all traced to lines,
  static review): (1) HIGH preResolveItemLookup nil-pointer panic on transitive init-refs
  to non-item keys (env-only/GOLOCK_*/dotted/unknown/filtered refs — realistic trigger
  `@initPass(store=$STORE_PATH)` with env-var ref); (2) MED show-cache key ambiguity
  across instances (':'-boundary collision → possible wrong-secret delivery); (3) LOW
  ItemLookup doc comment contradicts the new pre-resolution wiring. Orchestrator
  triage: fix all 3; ADOPT questions (a) 30s exec timeout (house precedent: engine
  execResolver DefaultExecTimeout), (b) scrub Instantiate errors like Resolve errors
  (hygiene rule absolute), (c) document the pre-resolve init-arg limitation (plugin-
  resolved/golock()/cache() unavailable) in docs/plugins/pass.md + seam comment;
  remaining questions (real pass ls shape unverified — pass not installed on host,
  empty-id edge, stale-activation-on-shared-registry) → PR-body known limitations.
  Next: L10 fix round (fresh worker run, verdict verbatim).
- L10 (2026-12-27, implementer, fix round 1): all three L9 bugs CONFIRMED against
  the code and fixed; adopted items (a)-(c) implemented. New commits on top of
  b5e9c7e — no rebase/amend/force-push. Per finding:
  Bug 1 (HIGH, preResolveItemLookup nil-pointer panic) CONFIRMED — the walker
  indexed cfg.Items[key] without an existence check and Config.Set dereferences
  item.Key; reproduced the panic against the pre-fix tree (unit test panics;
  wire tests surface `command "load" panicked` verbatim). Fix (load.go): the
  walker skips non-item keys — the base engine's lookup layers (env → values →
  GOLOCK_* builtins → located UnknownRefError) resolve or fail them; the base
  engine now also resolves env through the injected lookup (WithEnvLookup), so
  the top-level and transitive layers share one env source. Tests:
  TestPreResolveItemLookupTransitiveRefs (unit: env-only transitive, multi-level
  chain, builtin, unknown, dotted, env-only init target, unknown init target),
  TestPassWireInitReferenceEnvOnlyTransitive, TestPassWireInitReferenceUnknown-
  TransitiveFails, TestPassWireInitReferenceFilteredTransitiveFails.
  Bug 2 (MED, show-cache key ambiguity) CONFIRMED — Registry.Cache keys one
  *Cache per plugin name and Instantiate hands it to every instance; revert
  check with the old key served the dev store's secret to the prod instance
  (B=s3cr3t-dev-key, second show missing). Fix (pass.go): showKey —
  length-prefixed components (injective). Test: TestPassWireShowCacheKeyNo-
  Collision (stores "/s" + "/s:a", entries "a:b" + "b"; each instance resolves
  its OWN secret, four invocations).
  Bug 3 (LOW, ItemLookup contract comment) CONFIRMED — the doc still described
  E10S2's resolved-config lookup; reworded to the pre-resolution contract
  (base resolvers only; plugin resolvers/golock()/cache() unavailable; error
  fails the instantiation) — same contract as the pass.md addition.
  Adopted (a) exec timeout IMPLEMENTED — runPass bounds every pass CLI
  invocation via passExecTimeout (resolve.DefaultExecTimeout, the engine
  execResolver precedent; unexported var, no new public config surface);
  the timeout error is located (the engine wraps resolver errors per item),
  secret-free (no stderr on the timeout path), names the operation and the
  store, and wraps context.DeadlineExceeded. Test: TestRunPassTimeout
  (stalled fake CLI; sequential — it lowers the package var; parallel tests
  in the package pause until all sequential tests finish, per the testing
  package contract).
  Adopted (b) Instantiate scrubbing IMPLEMENTED — runLoad scrubs
  Instantiate errors with scrubbedError like the Resolve route (the
  pre-resolve lookup can quote exec command text + clipped stderr); revert
  check: the marker leaked verbatim pre-fix. Test: TestPassWireInitReference-
  ErrorScrubbed (marker in failing stderr never surfaces; *** placeholder;
  error stays located).
  Adopted (c) documentation IMPLEMENTED — docs/plugins/pass.md: the init-arg
  $ITEM limitation (pre-resolution, base resolvers only; plugin resolvers,
  golock(), cache() unavailable; unknown/filtered refs fail loud + located).
  README EN/DE Plugins summaries unchanged — no lockstep edit needed.
  NOT-in-scope items untouched (real pass ls shape, empty-id fallback,
  stale-activation-on-shared-registry stay PR-body known limitations).
  Gates from the worktree root: go fix -diff clean · gofmt -l . empty ·
  go vet ./... clean · golangci-lint run "0 issues" · govulncheck "No
  vulnerabilities found" · go test -count=1 ./... = 2964 passed in 25
  packages (E10S2 + wire tests green; +14 vs L4's 2950 = the 7 new tests
  incl. subtests). Regression tests revert-checked individually (bug 1
  panic, bug 2 wrong-secret, scrub marker leak all reproduce pre-fix).
  Next: fresh bug re-review on the fix-round delta.
- L11 (2026-12-27, orchestrator): fix round 1 report received — all 6 findings
  confirmed + fixed (none rejected), revert-checked regression tests (+14: 2964 passed
  in 25 packages), 6 new commits b5e9c7e..cc59fc2 (no rewrites, ASCII subjects,
  footers verified against PI_* env). Independent gate verification from the worktree
  root at cc59fc2: go fix -diff clean, gofmt empty, go vet clean, golangci-lint 0
  issues, govulncheck clean, go test -count=1 ./... = 2964 passed. Tree clean.
  Next: L12 bug re-review (fresh review-profile run; delta = the fix commits; probes
  per fix + regression/scope-creep checks).
- L12 (2026-12-27, orchestrator): bug re-review r1 verdict — all 6 fixes verified
  correct (walker trigger shapes traced, showKey injectivity proved, docs truthful,
  timeout branch robust + strictly better than precedent, scrubbing verified
  end-to-end, no scope creep/weakened tests, commit metadata clean). 1 NEW LOW bug:
  TestRunPassTimeout execs a freshly written fake CLI without the ETXTBSY retry the
  repo documents twice (test-flake only). Orchestrator triage: fix round 2 (bug round
  2 of max 2) — ETXTBSY retry for the timeout test (package-local helper, migrate
  precedent), `exec sleep` form in the fake script (determinism), verify/narrow any
  comment overstating the hang guarantee (WaitDelay residual). ADOPTED question:
  WithEnvLookup doc hint "(testing)" in internal/resolve/resolve.go is stale —
  production wiring uses it (load.go:217); one-word comment fix (the seam's five
  stacked plugin PRs read it). NOT in scope (PR known limitations): WaitDelay on
  runPass + engine execResolver (pre-existing house pattern, dedicated core
  follow-up), ScrubErr chain flattening (shared with Resolve route), unscrubbed
  Declare/ApplyResolvers routes (pre-existing E10S2 surface). Next: fixer #2, then
  fresh bug re-review r2; if clean -> PR #1 + stack.
- L13 (2026-12-27, implementer, fix round 2): L12 re-review findings —
  1 bug + 3 adopted items. New commits on top of 251a825 — no
  rebase/amend/force-push. Per finding:
  Bug 1 (LOW, TestRunPassTimeout execs a freshly written fake CLI
  without the ETXTBSY retry) CONFIRMED — pass_test.go writes root/pass
  and immediately calls runPass; on ETXTBSY the exec fails to start as
  a *fs.PathError (not *exec.ExitError; ctx.Err() nil) → runPass's
  generic branch → the test's errors.Is(err, context.DeadlineExceeded)
  fails with a confusing "text file busy" message (load-induced flake
  only; the sibling wire harness runPassWireLoadDir and the migrate
  decryptWithRetry precedent both defend against exactly this).
  Fix (pass_test.go): package-local runPassWithRetry — retries only
  errors.Is(err, syscall.ETXTBSY), 20 attempts x 50ms (the wire
  harness's budget shape), every other error passes through; the wire
  harness's loop stays as-is (different package — sharing would need a
  cross-package testutil, rejected per the brief).
  Adopted 1 (WithEnvLookup doc hint) IMPLEMENTED — resolve.go: the
  stale "(testing)" usage hint removed (production wiring uses the
  option: cli/commands load.go + scan.go). Comment-only; nothing else
  in internal/resolve touched.
  Adopted 2 (comment verification/narrowing) IMPLEMENTED — overstated
  claims found and narrowed: pass.go passExecTimeout comment "must not
  hang the load" and the runPass doc "the invocation is bounded by
  passExecTimeout", plus the timeout test's "it never hangs the load".
  Narrowed to the kill fact: the deadline kills the process; without
  WaitDelay a pipe-holding grandchild can extend Output's Wait (the
  engine execResolver carries the same residual — pre-existing house
  pattern, dedicated core follow-up per L12, untouched).
  docs/plugins/pass.md error section: no timeout/hang claim exists —
  no-op there (verified).
  Adopted 3 (test determinism) IMPLEMENTED — the fake CLI script now
  execs its sleep ("exec sleep 30"): the killed process leaves no
  pipe-holding child. Measured: the test took 30.4 s wall pre-change
  (a plain sleep fork blocks Output's Wait until sleep exits; the test
  still passed) — 0.8 s post-change.
  NOT-in-scope items untouched (WaitDelay on runPass + engine
  execResolver, ScrubErr chain flattening, unscrubbed
  Declare/ApplyResolvers — PR known limitations).
  Gates from the worktree root: go fix -diff clean · gofmt -l . empty ·
  go vet ./... clean · golangci-lint run "No issues found" ·
  govulncheck "No vulnerabilities found" · go test -count=1 ./... =
  2964 passed in 25 packages (count parity with L11: test-hardening
  round, no new test functions). Touched-package re-run: -count=5 on
  pass + commands + resolve = 4455 passed. No new module dependencies.
  Next: fresh bug re-review r2.
- L14 (2026-12-27, orchestrator): fix round 2 report received — LOW bug fixed
  (package-local runPassWithRetry, ETXTBSY-only, 20x50ms), WithEnvLookup doc hint
  removed, 3 overstated timeout claims narrowed (pass.md verified no-op), fake CLI
  exec-form sleep (test 30.4s -> 0.8s). Commits 94e5519/c5ed15c/6e069a6 on 251a825,
  fast-forward, no rewrites. Independent gate verification at 6e069a6: all gates
  clean, go test -count=1 ./... = 2964 passed in 25 packages; fixer's extra flake
  re-check (-count=5 on pass+commands+resolve = 4455) + GOOS=windows vet noted.
  Next: L15 bug re-review r2 (fresh review-profile run; delta = the 3 fix commits;
  LAST fix round — cap reached; a further finding would be an accept-residual/
  escalate decision, logged).
- L15 (2026-12-27, orchestrator): CYCLE COMPLETE — final bug re-review r2 verdict
  CLEAN (retry helper errno-based + budget sane + used only by the timeout test;
  exec-form script verified; 3 comment narrowings truthful + compact-comments
  compliant + no cross-doc contradiction; resolve.go comment-only; no scope creep;
  commit metadata clean). Re-review question "migrate decryptWithRetry precedent"
  settled by the orchestrator: the symbol exists (internal/migrate/mediator_test.go:42,
  etxtbsyDecryptor :60) — the comment citation is accurate. PR #77 opened against
  main (body: what/why, scope->acceptance mapping, all review verdicts as evidence,
  known limitations, stack note): https://github.com/ripmav/golock/pull/77. Stack
  registration batched (GitHub requires >=2 PRs per stack object): will create the
  E10S3 CLI-batch stack with [77, 78] once the bitwarden PR exists, then add each
  subsequent PR (stacked-prs skill: batching allowed, stack must exist at phase end).
  CI on #77: checking. Next story: bitwarden (worktree from this branch's final tip).

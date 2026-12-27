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

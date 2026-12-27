# Task log — E10S3-proton-pass (Proton Pass plugin, first-party CLI)

Cycle state lives here (dev-cycle). Tier L. Worktree `~/projects/golock-e10s3-proton-pass`,
branch `feat/e10s3-proton-pass` (base `feat/e10s3-1password` @ `400117a` — stack: PR #77
seam + pass plugin, PR #78 bitwarden, PR #80 1password are in the base; stack 79
[77, 78, 80]). Binding definition: `docs/tasks/E10S3-proton-pass.md` +
`docs/handouts/proton-pass.md`. Cross-story state:
`docs/tasks/E10S3-orchestration.md` (main worktree, untracked).

- L1 (2026-12-27, orchestrator): WP written (from the pre-drafted staging copy, base
  SHA filled) — `docs/tasks/E10S3-proton-pass.md` (binding). Handout open questions
  resolved in the WP: resolver-name collision decision BOUND — `protonpass(…)` (the
  unix-pass plugin owns bare `pass`; FLAG the choice in the PR per the handout);
  ref syntax `pass://vault/item/field` OR bare `vault/item/field` (scheme optional
  sugar, three non-empty components); PAT via `token=$ITEM` ($ prefix enforced),
  passed via the CLI's documented env mechanism — never argv; official `pass-cli`
  surface verified against Proton's PUBLIC docs (NOT installed here — fixture-pinned;
  if the official CLI lacks the needed commands, FLAG — no third-party substitution);
  batch = bounded cached invocations (per-unique-ref reads + cache unless the CLI
  offers a listing form — argued in the report); no auto-inference (exact
  vault/item/field, loud on unknown). Worktree + branch created from the 1password
  tip; bot identity set. Launch path A (native subagent tool), profiles worker /
  review. Next: L2 implementer launch.
- L2 (2026-12-27, implementer): implementation round complete — gates green
  before the commits. Package internal/plugins/protonpass (protonpass.go +
  protonpass_test.go): registration (plugin "proton-pass", @initProtonPass
  validator — token=$ITEM required, literal + forEnv rejected, unknown args
  rejected; resolver "protonpass" per the decision-1 naming), ref parsing
  (scheme-optional three non-empty components, canonicalized to pass://),
  exec wrapper (single argv, stdin closed, timeout, redact-before-clip
  stderr), length-prefixed cache keys (session/login/read). ONE registration
  line in newBuiltinPlugins (load.go) + the builtinPlugins comment updated.
  Tests: internal/cli/commands/protonpasswire_test.go — fake pass-cli fixture
  (argv + env recording: PAT and session dir per invocation; login/view
  exit-code knobs; partial-stdout-on-failure; stdin probe; base64 value
  fixtures reproducing the CLI's value-plus-one-newline output shape;
  TMPDIR containment so the plugin's scoped session dirs are reclaimed with
  the test) + 20 pipeline tests through the real load path; 46 package test
  cases (validator/Process/parseRef/cache-key/passEnv tables).
  Surface verification (decision 5) — official sources checked: the official
  docs at protonpass.github.io/pass-cli (login: PAT env
  PROTON_PASS_PERSONAL_ACCESS_TOKEN recommended over the
  --personal-access-token flag; configuration: PROTON_PASS_SESSION_DIR
  session-dir override + key-provider backends; item view; the pass://
  secret-reference syntax) and the official CLI's public source
  github.com/protonpass/pass-cli (pinned what the docs leave open: the PAT
  env is consumed by `login` alone — reads require the established session;
  `login` bails "Already authenticated" against any pre-existing session;
  `item view <uri>` prints the field value plus exactly one newline;
  PROTON_PASS_SESSION_DIR relocates the session store; no batch read form —
  `run`/`inject` resolve refs into a child env / template file and return no
  values). FINDINGS FOR THE PR BODY: (1) the PAT model is login/session-
  based, not a per-command token like OP_SERVICE_ACCOUNT_TOKEN — the plugin
  runs one cached login per instance per load + a scoped
  PROTON_PASS_SESSION_DIR per instance; without the scoped dir the second
  load would bail "Already authenticated" (its own first run's session) and
  the PAT session would persist in the user's default session store;
  (2) the docs list a `read` alias for `item view` the source does not carry
  (source: get/show — the plugin uses the canonical `view`);
  (3) the docs contradict themselves on field-name case sensitivity
  (custom-fields "case-insensitive" vs the rules "case-sensitive" — the
  plugin passes field names through unchanged);
  (4) the scoped session dir is not removed at load end (the activation seam
  has no teardown hook; OS temp cleanup reclaims it; the material is
  encrypted by the CLI's key model);
  (5) headless/container hosts need pass-cli's documented
  PROTON_PASS_KEY_PROVIDER=fs (Proton configuration docs) — the plugin does
  not select a key provider. Batch argument (decision 6): the CLI offers no
  batch read form, so per-unique-ref reads + cache are the accepted shape —
  N unique refs = N `item view` + one cached login per instance, duplicates
  deduped (asserted in the wire tests).
  Gates from the worktree root: go fix -diff (clean), gofmt -l (empty), go
  vet (clean), golangci-lint run (0 issues), govulncheck (no
  vulnerabilities), go test -count=1 ./... (all 27 packages ok — the
  pass/bitwarden/1password tests untouched and green). Docs:
  docs/plugins/proton-pass.md + a proton-pass bullet in README.md/README.de.md
  (EN/DE lockstep, alphabetical placement, section not recreated). No new
  module dependencies (T1). Next: commits on feat/e10s3-proton-pass + push;
  then the completeness review.
- L3 (2026-12-27, implementer): docs commit. Commit b124ae1 (feat: the
  plugin + tests + the ONE registration line + the WP + this log through L2);
  docs/plugins/proton-pass.md + the proton-pass bullet in README.md /
  README.de.md (EN/DE lockstep, alphabetical placement after pass, section
  not recreated) ride in the follow-up docs commit. Gates were re-run green
  from the worktree root at b124ae1 (go fix -diff, gofmt -l empty, go vet,
  golangci-lint 0 issues, govulncheck clean, go test -count=1 ./... — 27
  packages ok). Next: push feat/e10s3-proton-pass; completeness review.
- L4 (2026-12-27, orchestrator): implementer report received - 2 commits pushed
  (b124ae1 feat, 1df61e8 docs) on base 400117a, tree clean, no PR. Independent gate
  verification at 1df61e8: go fix/gofmt/vet/lint/vuln clean, go test -count=1 ./... =
  3221 passed in 28 packages (+72 vs base; new protonpass package). SURFACE
  VERIFICATION: official docs (protonpass.github.io/pass-cli) + public source
  (github.com/protonpass/pass-cli main) - PAT env consumed by `login` alone (main.rs);
  login bails "Already authenticated" against a pre-existing session (authenticator.rs);
  `item view` prints value + exactly one newline (item/view.rs); PROTON_PASS_SESSION_DIR
  relocates the session store (utils.rs); docs/source discrepancy (`read` alias not in
  source - off our path). ORCHESTRATOR RULINGS on the flagged items: (1) resolver-name
  choice `protonpass` - bound (decision 1), FLAG in PR (handout requirement); (2)
  login/session model + scoped per-instance PROTON_PASS_SESSION_DIR ACCEPTED - verified
  CLI surface, resolves within decisions 4 (env never argv) + 6 (bounded), flagged not
  silently substituted; (3) docs/source discrepancies - PR note (fixture-pinned class);
  (4) session-dir lifecycle (no teardown seam; outlives load under system temp dir;
  encrypted material; OS temp cleanup) ACCEPTED with documentation - seam contract
  forbids load-path changes; (5) PROTON_PASS_KEY_PROVIDER=fs for headless - PR
  documentation item (plugin does not select a key provider); (6) no third-party
  substitution - confirmed. Batch argument (no batch read form in pass-cli; per-unique-
  (instance,ref) view + per-instance login, assertion-backed) ACCEPTED per decision 6.
  Value-contract edge (secret-only-newline indistinguishable from empty) + 2h PAT
  session lifetime (loud mid-load failure, no silent re-auth) - PR known-limitations.
  Next: L5 completeness review (fresh review-profile run, static, evidence files).
- L5 (2026-12-27, orchestrator): completeness round 1 verdict COMPLETE - zero gaps
  (all decisions 1-13 + rulings 1-6 + acceptance criteria delivered with located
  code/test evidence; diff = exactly 9 in-scope files; no scope creep; redact-before-
  clip order verified IN CODE :486; the handout's "default vault" arg intentionally
  not implemented - WP decision 4 binds the arg policy, test pins vault= rejection -
  WP overrides the handout, noted for the record). Cosmetic fixes in this commit:
  trailing newlines added to docs/plugins/proton-pass.md + the WP. Observed-not-scored
  items carried to bug review: (1) no exec-timeout test (ppExecTimeout comment
  aspirational; house precedent - 1password opExecTimeout likewise untested; timeout
  implemented); (2) log count discrepancy L2/L3 "27 packages" vs L4 "28" - implementer
  stale miscount, L4 authoritative, log is historical record (no rewrite); (3) value-
  contract edge (secret-only-newline) - PR-body known-limitation item; (4) session-dir
  lifecycle probes (MkdirTemp permissions, leak-on-login-failure, cross-load isolation)
  for the bug reviewer. Next: L6 bug review (fresh review-profile run, static, delta =
  400117a...HEAD).
- L6 (2026-12-27, orchestrator): CYCLE COMPLETE - bug review verdict CLEAN (first
  story with zero fix rounds; no probe traced to a failing line - everything resolved
  to correct code, accepted rulings, or documented house precedents). Verified clean:
  validator/PAT (empty token pre-exec, 0 invocations; PAT env-only on login; ambient
  strip exact-name+`=`; the fixture's argv record is the CHILD's own "$@" capture -
  never-argv proof is the child's view), parseRef (canonical form consistent; static/
  resolve-time consistency), login/session mechanics (MkdirTemp 0700 TMPDIR-contained;
  fresh dir per load; caches consistent; GetOrSet no-error-cache), batch/cache (lp
  injective; cross-instance isolation pinned; dedup N-unique->N+1), exec hygiene
  (stdout discarded on EVERY error branch; value contract TrimSuffix-one byte-exact),
  redaction (redact-before-clip independently re-verified :486; clip-boundary test
  fails pre-fix; only stderr-bearing path is login), hygiene sweep, seam compliance.
  Questions (non-findings, PR-body/recorded): (1) session-dir leak on FAILED loads
  (dir created before login; empty-token loads exempt) - same accepted no-teardown
  mechanism; PR wording to cover the failure path; (2) untested timeout + acknowledged
  mislabel race (house-identical to runOp; recorded gap); (3) cross-load cache
  contamination excluded by the one-load-per-process assumption (predecessor-identical);
  (4) empty-evaluated id= falls back to default-instance (house-identical to
  onepassword); (5) dynamic-ref dedup unpinned (regression would double invocations -
  efficiency-only, recorded); (6) whitespace-only components reach the CLI, which is
  the authority (no wrong-secret risk). Cycle tally: implementer r1 -> completeness
  COMPLETE r1 (zero gaps) -> bug review CLEAN (0 fix rounds). Next: PR #81 (base
  feat/e10s3-1password) + stack 79 add + CI check, then the keepass story.

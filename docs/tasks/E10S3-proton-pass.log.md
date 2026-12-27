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

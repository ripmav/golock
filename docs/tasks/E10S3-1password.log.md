# Task log — E10S3-1password (1Password plugin, first-party CLI)

Cycle state lives here (dev-cycle). Tier L. Worktree `~/projects/golock-e10s3-1password`,
branch `feat/e10s3-1password` (base `feat/e10s3-bitwarden` @ `880643c` — stack: PR #77
seam + pass plugin, PR #78 bitwarden plugin are in the base; stack 79). Binding
definition: `docs/tasks/E10S3-1password.md` + `docs/handouts/1password.md`.
Cross-story state: `docs/tasks/E10S3-orchestration.md` (main worktree, untracked).

- L1 (2026-12-27, orchestrator): WP written (from the pre-drafted staging copy, base
  SHA filled) — `docs/tasks/E10S3-1password.md` (binding). Handout open questions
  resolved in the WP: auth paths via `auth=app|service-account` init arg (default app;
  service-account requires `token=$ITEM`, passed to op via the OP_SERVICE_ACCOUNT_TOKEN
  ENV — never argv); batch boundedness with the implementer's choice between op-inject
  template batching and per-unique-ref op-read+cache (Option B must argue the handout's
  "when a batch call exists" condition in the PR — pass decision-7 precedent); op not
  installed on this host → fixture-pinned limitation documented in the PR; local-app
  path inherently interactive (service account = CI story), stdin closed (fail, never
  hang). Worktree + branch created from the bitwarden tip; bot identity set. Launch
  path A (native subagent tool), profiles worker / review. Next: L2 implementer launch.
- L2 (2026-12-27, implementer, cycle round 1): implementation complete — all local
  gates green (`go fix -diff`, `gofmt -l`, `go vet`, `golangci-lint run`,
  `govulncheck`, `go test -count=1 ./...` — 3147 passed), branch pushed.
  Shipped: internal/plugins/onepassword (package `onepassword`, plugin name
  `1password`): Register (identity + @init1password validator + `op` resolver),
  Process (call shape + literal `op://vault/item/field` validation + addDep),
  Resolve (activation → instance → auth path → token → ref eval → cached read),
  auth= selection (app default / service-account; unknown values loud;
  auth=forEnv(...) rejected like the bitwarden backend= precedent), token=$ITEM
  validator ($-prefix enforced; empty resolution loud at resolve time), token to
  the op child via the OP_SERVICE_ACCOUNT_TOKEN ENV never argv, ambient auth env
  stripped (OP_SERVICE_ACCOUNT_TOKEN + OP_CONNECT_HOST/OP_CONNECT_TOKEN — op
  documents the Connect precedence; the selected path must be the path op uses),
  stdin closed, single-argv reference, `op read --no-newline` (byte-exact
  secrets — no trimming), exec timeout + clipped stderr with token redaction.
  ONE registration line in newBuiltinPlugins (load.go); no load-path rewiring.
  Batch decision (WP decision 5): **Option B** — per-unique-ref cached `op read`
  (N unique refs = N invocations, duplicates deduped; counts asserted). The
  "when a batch call exists" condition argued (pass decision-7 precedent): op
  inject is template-TEXT substitution (its own --strict flag documents that a
  secret value can change the output structure; multi-line secrets routine),
  cannot carry resolve-time-evaluated refs (`op($REF)`), and fails every item
  sharing the template at once (mislocated errors); op run injects env into a
  child command and returns no values. External surface verified against
  1Password's public docs (op not installed on this host — fixture-pinned,
  decision 12): `op read <reference>` + `--no-newline`; OP_SERVICE_ACCOUNT_TOKEN
  (CLI >= 2.18.0); Connect vars take precedence; service accounts support
  op read/inject/run; desktop-app integration = Touch ID/Windows Hello/Linux
  system auth. Syntax note: strict three-component refs per decision 3 — op's
  optional section component (op://vault/item/section/field) rejected loudly
  (documented limitation; error names it). Tests: unit (validator table, Process
  shape + addDep, validateRef, cache-key collision) + pipeline
  (onepasswordwire_test.go: both auth paths through the real load path, bounded
  bulk 4 values/3 invocations, token env-not-argv fixture assertion, ambient
  stripping, instance-scoped auth, parse errors, op failure, token redaction,
  missing CLI, missing/empty token, unknown auth via reference, single argv with
  whitespace, stdin closed, byte-exact trailing-newline value, builtin registry
  production path). Docs: docs/plugins/onepassword.md + README EN/DE bullets.
  Next: completeness review on this report.

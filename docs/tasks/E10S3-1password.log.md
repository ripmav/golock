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
- L3 (2026-12-27, orchestrator): implementer report received - 2 commits pushed
  (b8cc2c8 feat, 7e525a0 docs) on base 880643c, tree clean, no PR. Independent gate
  verification at 7e525a0: go fix/gofmt/vet/lint/vuln clean, go test -count=1 ./... =
  3147 passed in 27 packages (+68 vs base). ORCHESTRATOR RULINGS on the flagged items:
  (1) Connect-var stripping (OP_SERVICE_ACCOUNT_TOKEN + OP_CONNECT_HOST/TOKEN stripped
  from the child env) ACCEPTED - evidence-based (op documents Connect precedence;
  ambient override = wrong-source delivery), flagged not silently substituted;
  (2) strict three-component parse KEPT (WP decision 3) - section refs
  (op://vault/item/section/field) rejected loudly = known limitation + future
  one-line extension, not implemented now; (3) hasAuth validator refinement ACCEPTED
  (necessary correction of the bitwarden template - "absent" vs "indirect" conflation
  would wrongly demand a token for the default app path); (4) --no-newline byte-
  exactness ACCEPTED (safer trade for newline-ending secrets; fixture-pinned limitation
  class); (5) Option B batch mechanism (per-unique-ref op read + cache) ACCEPTED - the
  four-point argument is sound (template substitution vs value fetch + op's own --strict
  docs; dynamic refs unbatchable; error-location integrity; op run semantics), bounded
  invocations asserted. External surface verified against 1Password's live public docs.
  Next: L4 completeness review (fresh review-profile run, static, evidence files).
- L4 (2026-12-27, orchestrator): completeness round 1 verdict COMPLETE - zero gaps
  (all decisions 1-12 + acceptance criteria delivered and test-backed; the 5 accepted
  rulings verified as described; no scope creep; commit metadata clean). Cosmetic
  fixes in this commit: trailing newlines added to docs/plugins/onepassword.md +
  docs/tasks/E10S3-1password.md. Observed-not-scored items carried to bug review:
  (1) runOp error desc joins argv with spaces - whitespace-bearing refs render with
  ambiguous boundaries (cosmetic, TestOpWireSingleArgv pins the recorded string);
  (2) token=forEnv rejection message classifies the forEnv form as an inline literal
  (wording only, rejection correct + pinned); (3) fake-op unknown-ref fallback not
  exercised end-to-end (read_exit knob drives the same plugin path). ORCHESTRATOR
  RULING: docs/architecture.md "Compiled-in plugins: none shipped yet" staleness is
  PRE-EXISTING in the base (pass/bitwarden did not update it; no plugin WP's doc list
  includes it) - deferred to the batch-level follow-up docs PR together with epics.md
  (orchestration state decision 4), not this delta. Next: L5 bug review (fresh
  review-profile run, static, delta = 880643c...HEAD).
- L5 (2026-12-27, orchestrator): bug review verdict - 1 bug (MED, traced): token
  redaction runs AFTER clipping (runOp:470 redactToken(clipStderr(...))) - a service
  token straddling the 200-byte clip boundary survives as a prefix in the error
  channel; downstream scrubbedError cannot backstop (exact-match; env-resolved tokens
  are never registered by collectSecrets) - redactToken's order is the only defense.
  Clean areas confirmed: validator no bypasses (indirect auth demands token),
  validateRef same on both paths, opEnv exact-name stripping, cache injective
  (length-prefixed, per-plugin + id in key), bounded dedup (dynamic refs dedup by
  RESOLVED ref), exec hygiene (stdin closed, resolve-time LookPath, byte-exact PEM
  survival), stdout discarded on every error branch, seam compliance.
  Orchestrator triage: fix round 1 - (1) MED bug: redact BEFORE clip (reviewer's
  one-line fix) + boundary wire test (token straddling byte 200 -> "[redacted]", no
  prefix); ADOPTED: forEnv rejection wording (misclassifies the form as a literal) +
  stdout-on-error-discard wire test (hygiene-critical invariant, currently no
  regression protection - fixture needs a partial-stdout+non-zero-exit mode).
  RECORDED, no action: empty-indirect-auth falls back to app path (house parity with
  bitwarden backendOf; bounded failure - headless CI fails loud, local succeeds on the
  same vault; keep + PR known-limitation); OP_SESSION_* ambient surface (PR re-verify
  checklist); desc argv-space join (diagnostic formatting only); unknown-ref fallback
  test (read_exit knob covers the same ExitError path); timeout-branch + nil-activation
  tests (traced correct; house pattern). Next: fixer, then bug re-review r1.
- L6 (2026-12-27, fixer, bug round 1): all three findings CONFIRMED against the code, all
  fixed; each fix pinned by a test that FAILS on the pre-fix order/code (verified by
  running the new tests before the fix). (1) MED redact-after-clip (onepassword.go:470):
  CONFIRMED — runOp built the error as redactToken(clipStderr(ee.Stderr), token): clip
  first (cut at 200 bytes), then full-token ReplaceAll; a token straddling byte 200 left
  its pre-cut prefix in the clipped string that the full-token match no longer found, and
  the downstream scrubbedError could not backstop (exact-string match; an env-resolved
  token=$OP_SA_TOKEN is never a schema-item value, so collectSecrets never registers it).
  FIX: reorder to redact-before-clip — clipStderr([]byte(redactToken(string(ee.Stderr),
  token))) — with a one-line reason comment; runOp/redactToken doc comments updated to
  state the redact-then-clip order. Test TestOpWireTokenRedactedAcrossClipBoundary: a
  20-byte token placed to straddle the 200-byte cut (190 filler bytes) — asserts
  "[redacted]" present and neither the full token nor its 10-byte pre-cut prefix in any
  channel. PRE-FIX: the clipped stderr carried the "op-sa-wire" prefix (verified).
  (2) ADOPTED forEnv wording (onepassword.go:190): CONFIRMED — token=forEnv(dev) was
  rejected (correct) but the message called it "an inline literal" (misclassification).
  FIX: message now names both rejected forms — "pass a $ITEM reference, not an inline
  literal or forEnv(...)"; validator doc comment updated. Pinned assertion updated:
  TestValidateInitDecorator/forEnv_token_rejected now wants "forEnv(...)" (was
  "sensitive", which both the literal and forEnv forms matched).
  (3) ADOPTED stdout-on-error discard regression protection: CONFIRMED — runOp's error
  branches never reference `out` (traced correct) but the fake-op fixture could not
  express "partial stdout + non-zero exit", so a regression would pass all tests. FIX:
  new fixture knob read_stdout_partial (emit partial stdout, then fall through to
  read_exit/read_msg) + TestOpWireStdoutDiscardedOnFailure: partial stdout (a distinct
  marker) + a resolved secret never surface in stdout/stderr on a failing read. This is
  regression protection — it passes on the current (correct) code by construction.
  Docs: docs/plugins/onepassword.md redaction guarantee reworded to match the code's
  actual redact-then-clip order (the guarantee is now TRUE, not aspirational); the
  fixture-knob list updated. Gates green: go fix -diff, gofmt -l (empty), go vet,
  golangci-lint run, govulncheck, go test -count=1 ./... all clean. No new module deps
  (T1). Next: bug re-review r1.
- L7 (2026-12-27, orchestrator): fix round 1 report received - all 3 items confirmed +
  fixed: (1) MED redact-after-clip: reordered to redact-then-clip (signatures
  adapted, reason comment, runOp/redactToken doc comments corrected); boundary wire
  test TestOpWireTokenRedactedAcrossClipBoundary (20-byte token after 190 filler
  straddles the cut) - PRE-FIX FAILURE REPRODUCED (stderr ending with a 10-byte token
  prefix); (a) forEnv wording fixed (names both rejected forms; test pins "forEnv(...)"
  instead of the ambiguous "sensitive"); (b) stdout-discard regression protection added
  (fixture knob read_stdout_partial + TestOpWireStdoutDiscardedOnFailure - partial
  stdout + resolved secret never surface on a failing read). Docs: redaction guarantee
  reworded to the code's actual order ("the guarantee is now true, not aspirational").
  2 commits 7744301..ebcda94 (61dd58c fix, ebcda94 docs), no rewrites. Independent gate
  verification at ebcda94: all gates clean, go test -count=1 ./... = 3149 passed in 27
  packages (+2). CROSS-BRANCH NOTE (fixer-flagged): bitwarden carries the identical
  forEnv misclassification wording (bitwarden.go:149) - ORCHESTRATOR RULING: DEFER
  (a post-review commit on PR #78 would invalidate its review evidence for a cosmetic
  string; recorded as a follow-up for a future bitwarden touch / batch docs pass).
  Next: L8 bug re-review r1 (fresh review-profile run; delta = the 2 fix commits).
- L8 (2026-12-27, orchestrator): CYCLE COMPLETE - bug re-review r1 verdict CLEAN (no
  behavioral, security, scope or test-integrity defect in 7744301...ebcda94). Reorder
  verified genuine (redaction precedes clipping on every stderr-bearing path; exactly
  one redact/clip call site in the package); boundary geometry traced exactly (token
  bytes 190-209 straddling the 200-byte cut; pre-fix trace matches the reproduction
  claim; post-fix pins exactly the security properties); forEnv wording pin
  distinguishes the forms; stdout-discard protection sound (fixture knob scoped, prime
  call unaffected). Trailer KEY verified directly by the orchestrator (read-only
  reviewer could not): "Assisted-by: Qwen4.0 35B (Solheim) (high) via pi" on all 8
  delta commits. Questions (non-findings): boundary-test geometry sensitive to the
  pinned constants (documented; future tweaks must revisit both); read_stdout_partial
  misuse is test-only (no realistic trigger); bitwarden forEnv wording DEFER per L7
  ruling; docs knob-list line wrap consistent with house style. Cycle tally:
  implementer r1 -> completeness COMPLETE r1 (zero gaps) -> bug review (1 MED
  redact-after-clip + 2 adopted) -> fix round 1 (all fixed, fail-without-fix verified)
  -> re-review r1 CLEAN. Next: PR #79 (base feat/e10s3-bitwarden) + stack 79 add + CI
  check, then the proton-pass story.

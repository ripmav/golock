# Task log — E10S3-bitwarden (Bitwarden plugin, first-party REST + CLI)

Cycle state lives here (dev-cycle). Tier L. Worktree `~/projects/golock-e10s3-bitwarden`,
branch `feat/e10s3-bitwarden` (base `feat/e10s3-pass` @ `489c452` — stack: PR #77's
activation seam + pass plugin are in the base). Binding definition:
`docs/tasks/E10S3-bitwarden.md` + `docs/handouts/bitwarden.md`. Cross-story state:
`docs/tasks/E10S3-orchestration.md` (main worktree, untracked).

- L1 (2026-12-27, orchestrator): WP written — `docs/tasks/E10S3-bitwarden.md`
  (binding). Handout open questions resolved in the WP: BOTH backends in scope
  (handout goal binding; escape hatch only on a documented blocker, PR-flagged);
  reference syntax `bitwarden(<cipher>/<field>)` (field required, id-or-unique-title
  cipher); `backend=rest|cli` init arg (default rest); REST = hand-rolled net/http
  machine-token flow verified against Bitwarden's public docs (clean-room), CLI = bw
  exec with bw's own auth; TLS verification never disabled; bw not installed on this
  host → fixture-pinned limitation documented in the PR. Seam contract inherited from
  PR #77: own package + one registration line, no load-path rewiring. Worktree +
  branch created from the pass tip; bot identity set. Launch path A (native subagent
  tool), profiles worker / review. Next: L2 implementer launch.
- L2 (2026-12-27, implementer, cycle round 1): launched — Path A, profile `worker`
  (implementation), run id `79f9ff0d-058a-4d0c-b362-38ba6bc0262a@1`, cwd = worktree.
  Brief: WP + handouts binding; pass plugin = template; implementer pushes the branch,
  orchestrator opens the PR after review.
- L3 (2026-12-27, implementer, cycle round 1): implementation complete — all local
  gates green (go fix -diff clean, gofmt empty, go vet, golangci-lint 0 issues,
  govulncheck clean, go test -count=1 ./... — 3069 passed in 26 packages), branch
  pushed. BOTH backends shipped (WP decision 8 — no escape hatch needed): REST
  machine-token (primary, the default) + bw CLI (secondary).
  Shipped: internal/plugins/bitwarden (registration; @initBitwarden validator —
  client_id/client_secret as $ITEM references, required unless backend=cli, never
  inline literals (the e10s2 sensitive-argument policy), backend=rest|cli (default
  rest), server= base-URL override, organization=, id=; unknown arguments rejected);
  resolver Process call-shape + literal reference-shape check + addDep, Resolve; REST
  flow (machine-token exchange at /identity/connect/token — the access token cached
  once per resolve pass per instance, never per value; organization listing cached +
  per-cipher fetch cached per cipher; without organization= the reference is fetched
  directly as a cipher id and a 404 points at organization=); CLI flow (one cached
  bw list items per instance — --organizationid when organization= — plus one cached
  bw get item per resolved item; single argv, stdin closed, LookPath at resolve
  time); inference (exact id → exact title → unique case-sensitive title substring —
  the pass convention); located errors naming the reference (Resolve wraps every
  backend error with the reference); HTTP response bodies never quoted (status
  only), bw stderr clipped (the GPG-stderr precedent); TLS verification always on.
  ONE registration line in newBuiltinPlugins; no load-path rewiring, no
  internal/plugin changes.
  Flagged deviation (reported with evidence, not silently substituted): an
  organization= init argument beyond decision 5's list — decision 3's title
  matching needs the organization-scoped cipher listing (Bitwarden's public API
  has no org-less listing); it is optional (without it: direct id fetch), used by
  the REST title inference and the CLI --organizationid, documented in
  docs/plugins/bitwarden.md and flagged for the PR.
  Tests: unit (internal/plugins/bitwarden — registration/collisions, validator
  incl. the sensitive-reference policy, call shape + reference splitting,
  inference, httptest REST fake — happy/401/403/5xx/malformed/hang-timeout/
  token-cache (N values, 1 exchange)/per-instance isolation/credential echo bodies
  never quoted, fake-bw CLI — resolution/organization argv/missing CLI/non-zero
  exit/timeout/stdin closed/malformed/no-match, resolver lifecycle) and pipeline
  (internal/cli/commands/bitwardenwire_test.go — through the real load/resolve
  path: both backends, token-cache + bounded-bulk counts, default backend,
  selected-but-unavailable loud (missing bw, unconfigured session, missing
  credentials at declaration), parse errors, $ITEM handoff, error-body hygiene
  with an unscrubbable marker, instance selection, single argv, builtinPlugins
  end-to-end; secret-hygiene assertions throughout — resolved secret, client
  secret and access token never in an error/warning channel). The pass plugin's
  tests stay green (its wire harness is reused unmodified).
  Docs: docs/plugins/bitwarden.md + README EN/DE Plugins bullets (lockstep).
  Note (decision 15): bw is not installed on this host and no live
  Bitwarden/Vaultwarden instance is reachable — the CLI surface is fixture-pinned
  (fake bw script) and the REST surface modelled on Bitwarden's public API docs
  (fixture-pinned httptest fakes); re-verify the endpoint/grant/scope shape and
  the bw subcommand surface against the live docs before production reliance.
  Next: completeness review on the implementer's final report.
- L4 (2026-12-27, orchestrator): implementer report received — 3 commits pushed
  (fe7fa93, 8fc2ae9, 5dbe8aa on base 489c452), tree clean, no PR. Independent gate
  verification at 5dbe8aa: go fix -diff clean, gofmt empty, go vet clean,
  golangci-lint 0 issues, govulncheck clean, go test -count=1 ./... = 3069 passed in
  26 packages (+105 vs base). ORCHESTRATOR ACCEPTS the flagged deviation: the optional
  `organization=` init arg (decision 5 list extended) — justified: Bitwarden's
  documented secrets-manager surface exposes cipher listings only organization-scoped,
  so decision 3's title matching requires an org-id source; the arg is optional,
  documented, degrades to direct-id fetch with a 404 pointer, and was flagged rather
  than silently substituted — exactly the right behavior. Scope decision: BOTH
  backends shipped (handout goal binding; no escape hatch). Implementer risks noted
  (fixture-pinned REST/bw surfaces, bw JSON assumption, per-process token TTL).
  Next: L5 completeness review (fresh review-profile run, static, evidence files).
- L5 (2026-12-27, orchestrator): completeness round 1 verdict COMPLETE - zero gaps
  (all decisions 1-15 + acceptance criteria delivered with evidence; no scope creep;
  organization= deviation verified optional/documented/graceful). Reviewer spot-check
  request fulfilled: commit identity verified directly (all 4 commits on the delta are
  ripmav-bot[bot] <353694380+ripmav-bot[bot]@users.noreply.github.com> - the evidence
  file had simply omitted the author line). Cosmetic fixes in this commit: log L1/L2
  run-together newline restored; trailing newlines added to docs/plugins/bitwarden.md
  + docs/tasks/E10S3-bitwarden.md. Observed-not-scored items carried to bug review:
  (1) restServer accepts http:// (no TLS) vs the docs' "TLS verification never
  disabled" claim - warn/reject/accept decision, (2) pagination + bare-array listing
  branches untested (bound exists; truncation-at-cap behavior unprobed), (3) cachedBWGet
  double-parse (harmless), (4) PR-body follow-ups (scope flag + known limitations).
  Next: L6 bug review (fresh review-profile run, static, delta = 489c452...HEAD).
- L6 (2026-12-27, orchestrator): bug review verdict - 2 bugs (all traced to lines,
  static review): (1) HIGH findCipher duplicate exact titles resolve SILENTLY to the
  first cipher (wrong-secret delivery; substring branch catches the same multiplicity -
  inconsistent; both backends affected; no test); (2) LOW restServer silently accepts
  http:// (cleartext credentials + token, no warning; reviewer decision: WARN or
  document, do not reject - localhost-http + httptest fakes are legitimate). Clean
  areas confirmed: cache-key injectivity (lp() length-prefix - the pass MED class is
  absent), pagination cap LOUD, no validator bypass, seam compliance, concurrency
  safe, hygiene sweep clean. Orchestrator triage: fix both bugs; ADOPT questions:
  (a) forEnv(backend=...) reject at declaration (validator) + doc note (gated-off
  silent rest-fallback is too loose for a non-boolean arg), (b) maxResponseB
  truncation misattribution - read maxResponseB+1 and report the size limit distinctly
  from malformed JSON. NOT in scope (recorded): cachedBWGet double-parse (harmless,
  confirmed), runBW timeout mislabel race (house pattern, acknowledged), empty-id
  default-instance fallback (house pattern), fixture-pinned bw stderr (accepted
  limitation), wire-level list/cipher echo test (unit fake covers the identical
  status-only code path). Next: L7 fix round (fresh worker run, verdict verbatim).
- L7 (2026-12-27, fixer, bug round 1): all 4 findings verified against the code,
  all confirmed, all fixed (4 commits on d7ad0eb: 35500f6, dd68141, ee395c7,
  8907cac; no rebase/amend).
  (1) CONFIRMED + FIXED (HIGH, findCipher duplicate exact titles): verified at
  bitwarden.go:375-379 - the exact-title loop returned the FIRST match; titles
  are not unique; both backends affected (rest.go organization listing,
  cli.go bw listing). Fix: dropped the exact-title loop (the verdict's
  "equivalently" alternative - unique exact titles resolve identically via the
  substring branch, duplicates error): exact id wins, then every title
  containing the ref is a candidate - unique resolves, several = the loud
  sorted-candidate error, zero = error. This also closes the adjacent silent
  case ("Gmail" against ["Gmail","Gmail2"]: exact-title + substring multiplicity
  - the verdict endorsed the substring branch's loud handling there; the
  count-exact-matches variant would have left it silent). findCipher doc
  comment + package doc + docs/plugins/bitwarden.md inference wording updated
  (code/docs agree; the WP's "exact, then unique case-sensitive match" wording
  stays accurate - it never specified the duplicate case, which was the bug).
  Tests: TestFindCipherDuplicateTitles (unit: two identical titles -> loud
  ambiguity error, no id on error, id disambiguates, unique title still
  resolves) + TestBitwardenWireRESTDuplicateTitle (wire REST: load aborts,
  stderr names the ambiguity, neither duplicate's secret surfaces; both tests
  verified to FAIL without the fix - the wire one delivered
  s3cr3t-wire-gmail-1 with exit 0). CLI wire not added (task minimum: one
  backend's wire test + the unit case; cli.go:51 shares findCipher).
  (2) CONFIRMED, fixed via the verdict's doc-note option (LOW, restServer
  http://): verified at rest.go:100. Decision: doc note + acceptance pin, NOT
  a runtime stderr warning - the plugin has no warning channel from resolver to
  the load's stderr (cfg.Warnings/StandardVarWarnings are load-time, pre-
  resolution; Scope/Engine expose nothing to contributions), and wiring one is
  load-path rewiring across internal/plugin + internal/resolve + the command -
  out of this story's seam contract ("one registration line, no load-path
  rewiring", L2/L3) and of the "no scope beyond findings" rule; a swappable
  package-level writer would race the parallel unit suite, a direct os.Stderr
  write would pollute every httptest-based test run (all fakes are http://).
  The verdict offered the note explicitly; the orchestrator triaged "WARN or
  document". Changed: server= table row + security-surface TLS bullet disclose
  the cleartext acceptance (localhost/Vaultwarden legitimate; https:// beyond).
  Test: TestRESTServerAcceptsHTTP pins the accepted behavior (a future
  hardening rejecting http:// fails loudly against the recorded decision).
  FOLLOW-UP recorded (not done): a runtime warning needs a warning-channel seam
  (registry/activation or engine option wired from the command's stderr) -
  candidate for a later story/PR follow-up.
  (a) CONFIRMED + FIXED (forEnv(backend=...)): verified - validator accepted it
  (bitwarden.go:150 backendLiteral=false), Instantiate sets the gated value to
  "true" (activate.go gatedFlagValue) -> backendOf rejects "true" loudly when
  gated ON, silently falls back to rest when gated OFF (or the gated instance
  drops out of DefaultInstance). Fix: validator rejects backend=forEnv(...) at
  declaration (naming the allowed forms); $ITEM-indirect backend= stays
  supported; validator doc comment + docs table row/credentials paragraph
  updated (the "indirect backend= ... forEnv(...)" wording that implied support
  is gone). Tests: 2x TestValidateInitDecorator cases (with/without
  credentials) + TestBitwardenWireForEnvBackendRejected (wire: declaration
  failure, zero requests; gating ON via --env=dev makes the pre-fix failure
  concrete - verified: without the fix the load reaches backendOf with "true"
  and dies with the confusing resolve-time error).
  (b) CONFIRMED + FIXED (maxResponseB truncation misattribution): verified at
  fetchToken + getAPI (io.LimitReader truncates silently -> unmarshal fails ->
  "malformed JSON", wrong cause). Fix: readBounded reads limit+1 and reports
  "the <op> response exceeds the <N>-byte size limit" when len > limit; both
  bounded-read sites share it; bodies still never quoted. Test:
  TestRESTResponseSizeLimit (oversized token/cipher -> size error, never the
  malformed-JSON error; body exactly at the limit -> valid, resolves - the +1
  read separates the two; verified to FAIL without the fix).
  Gates at push (worktree root): go fix -diff clean, gofmt -l empty, go vet
  clean, golangci-lint 0 issues, govulncheck clean, go test -count=1 ./...
  green (full suite; pass plugin + E10S2 suites untouched and green). No new
  module dependencies (T1). Known items from L6 NOT touched (per triage).
  Next: L8 bug re-review (fresh run, delta = d7ad0eb..HEAD).
- L8 (2026-12-27, orchestrator): fix round 1 report received - all 4 items confirmed +
  fixed: (1) HIGH duplicate-title hole closed by DROPPING the exact-title loop (the
  verdict's "equivalently" alternative; also closes the adjacent exact+substring
  multiplicity case; fail-without-fix verified at unit + wire level - the wire test
  reproduced the exact wrong-secret delivery); (2) LOW http:// via doc note +
  acceptance pin (no runtime warning channel exists resolver->stderr; wiring one =
  load-path rewiring outside the seam contract; follow-up recorded: warning-channel
  seam story); (a) forEnv(backend=) rejected at declaration (wire-verified, zero
  requests); (b) readBounded limit+1 with a distinct size-limit error (boundary
  exactly-at-limit resolves). 5 commits d7ad0eb..17dcc22, no rewrites, metadata clean.
  Independent gate verification at 17dcc22: all gates clean, go test -count=1 ./... =
  3079 passed in 26 packages (+10). Implementer-flagged for re-review: the drop-loop
  vs count-exact semantics choice (differ on ["Gmail","Gmail2"]: error vs silent exact
  resolve - fixer chose error, matching the substring branch + never-guess-silently).
  Next: L9 bug re-review (fresh review-profile run; delta = the 5 fix commits).
- L9 (2026-12-27, orchestrator): bug re-review r1 verdict - 1 LOW bug: the findCipher
  ambiguity error's remedy clause ("; use the cipher id or the full title",
  bitwarden.go:405) is a dead end for exact duplicates (the full title IS the typed
  ref - deterministic same-error retry; only the cipher id disambiguates). Pre-existing
  string, but the round-1 fix routes exact duplicates into it for the first time.
  Drop-loop semantics choice JUDGED CORRECT by the re-reviewer (count-exact would
  silently pick between two plausible secrets; pass's exact precedence is unsound for
  non-unique titles). All 4 fixes verified correct; no bugs introduced by the fixes;
  delta confined to scope; tests purely additive; commit metadata clean.
  Orchestrator triage: fix round 2 (of max 2) - LOW bug (drop/qualify the clause,
  e.g. "; use the cipher id (titles may repeat)") + ADOPTED question: qualify the
  forEnv-rejection doc sentence to name the id= path (on the default path a gated-off
  instance drops out of DefaultInstance loudly, not silently - the doc overstates).
  NOT in scope (recorded): userinfo echo in restServer's rejection error (pre-existing,
  outside the delta - future hygiene pass); WP decision-3 wording superseded by the L6
  verdict (no action); L7 log citation drift cli.go:51 vs :47 (claim holds, log is
  historical record). Next: fixer #2, then bug re-review r2; if clean -> PR #78 +
  stack [77, 78].
- L10 (2026-12-27, fixer #2): bug round 2 - re-review r1 verdict handled.
  Bug 1 (LOW, ambiguity-error dead-end remedy): CONFIRMED + FIXED. Traced the
  duplicate path: findCipher("Gmail") on ["Gmail","Gmail"] - no exact id, two
  substring candidates, ambiguity error; "the full title" IS the typed ref, so
  that half of the advice reproduces the identical error (deterministic). The
  substring-ambiguity shapes were checked too (near-duplicate titles, e.g.
  "Gmail"/"Gmail account" where the first candidate's full title re-matches
  both): the full-title clause is not a reliable remedy there either. Fix: the
  clause becomes "; use the cipher id (titles may repeat)" (bitwarden.go:405) -
  the cipher id is the only always-valid remedy (exact-id match wins first,
  ids unique), matching docs/plugins/bitwarden.md:84-85 ("the cipher id is the
  disambiguation"). No test pinned the old text; TestFindCipherDuplicateTitles
  extended to pin "cipher id" and forbid "full title" (verified: fails on the
  pre-fix string, green after). ADOPTED doc-precision (no behavior change):
  forEnv-rejection rationale qualified in docs/plugins/bitwarden.md credentials
  paragraph + validateInitDecorator doc comment - the silent fallback is the
  explicit id= path only (Instance has no env gating, activate.go:572; a
  gated-off argument is absent from config, activate.go:498-501, so backendOf("")
  resolves rest); the default-instance path drops the gated-off instance out of
  DefaultInstance loudly (activate.go:584-608). Known items NOT touched (per L9
  triage): userinfo echo rest.go:102; WP decision-3 wording; L7 citation drift;
  stale TestFindCipher "exact title" case name. Gates at push (worktree root):
  go fix -diff clean, gofmt -l empty, go vet clean, golangci-lint 0 issues,
  govulncheck clean, go test -count=1 ./... green (3079 passed in 26 packages).
  No new module dependencies (T1). Next: bug re-review r2 (delta = the fix
  commits); if clean -> PR #78 + stack [77, 78].
- L11 (2026-12-27, orchestrator): fix round 2 report received - LOW bug fixed (error
  clause now "; use the cipher id (titles may repeat)" - always valid for every shape
  reaching the branch, including the near-duplicate substring shape the brief warned
  about; TestFindCipherDuplicateTitles extended to pin "cipher id" + forbid "full
  title", fail-on-pre-fix-string verified) + ADOPTED doc precision applied (id= path
  scoping, no behavior change). 3 commits 63b66c7..7663b1b (d70401f fix, b0d09e6 docs,
  7663b1b log), fast-forward, no rewrites. Independent gate verification at 7663b1b:
  go fix/gofmt/vet/lint/vuln clean, go test -count=1 ./... = 3079 passed in 26
  packages. Next: L12 bug re-review r2 (fresh review-profile run; delta = the 3 fix
  commits; LAST re-review - fix-round cap reached; a further finding would be an
  accept-residual/escalate decision).
- L12 (2026-12-27, orchestrator): CYCLE COMPLETE - final bug re-review r2 verdict
  CLEAN. New error wording verified unconditionally valid for every shape reaching the
  branch (exact duplicates + near-duplicate substring ambiguity; the id advice resolves
  both; only duplicate ids would break it - server-enforced UUIDs, impossible); no
  residual "full title" advice in code/docs/tests; test forbid-clause is the
  load-bearing half (pin alone passes pre-fix - noted for future rewords); id=-scoped
  doc precision accurate. Questions (non-findings): ambiguity error lists titles not
  ids (future polish - title+id pairs bloat the message); L10 citation drift :405 vs
  :406 (historical record). Cycle tally: implementer r1 -> completeness COMPLETE r1
  (zero gaps) -> bug review (HIGH dup-title wrong-secret + LOW http:// silent + 2
  adopted) -> fix round 1 (drop-loop semantics, judged correct) -> re-review r1 (1 LOW
  dead-end remedy) -> fix round 2 -> re-review r2 CLEAN. Fix-round cap (2) used.
  Next: PR #78 (base feat/e10s3-pass) + create the GitHub stack [77, 78] + CI check,
  then the 1password story.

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

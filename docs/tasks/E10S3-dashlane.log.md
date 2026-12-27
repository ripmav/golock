# Task log — E10S3-dashlane (Dashlane plugin, first-party CLI)

Cycle state lives here (dev-cycle). Tier L. Worktree `~/projects/golock-e10s3-dashlane`,
branch `feat/e10s3-dashlane` (base `feat/e10s3-keepass` @ `d7c35b3` — stack: PR #77
seam + pass, PR #78 bitwarden, PR #80 1password, PR #81 proton-pass, PR #82 keepass
are in the base; stack 79 [77, 78, 80, 81, 82]). Binding definition:
`docs/tasks/E10S3-dashlane.md` + `docs/handouts/dashlane.md`. Cross-story state:
`docs/tasks/E10S3-orchestration.md` (main worktree, untracked).

- L1 (2026-12-27, orchestrator): WP written (from the pre-drafted staging copy, base
  SHA filled) — `docs/tasks/E10S3-dashlane.md` (binding). Handout open questions
  resolved in the WP: reference syntax under-specified in the binding sources (the
  handout ellipses `dl://…`; the functional analysis has no detail) — primary binding
  `dl://<item>/<field>` (two non-empty components, field required) with a VERIFY+FLAG
  obligation: the implementer must verify the addressing against `dcli`'s official
  docs/--help and implement the verified shape if it differs (flag, never silently
  substitute); SURFACE EXISTENCE verification prominent: `dcli` is NOT installed here —
  verify the official Dashlane CLI's existence + official-ness + subcommand/flag shape
  against Dashlane's official docs; if it does not exist or cannot deliver the handout's
  goal, FLAG prominently — no third-party substitution (trust + clean-room); auth =
  service device key for CI (`device-key=$ITEM` + `device-id=$ITEM`, `$` prefix
  enforced) via the documented mechanism — never argv; interactive path documented,
  stdin closed (degrades to a prompt that fails loudly, never hangs); batch = bounded
  cached invocations (argued per the predecessors' precedent); redact-before-clip
  stderr; service-device-key lifecycle (rotation/revocation) OUT OF SCOPE — document.
  Worktree + branch created from the keepass tip; bot identity set. Launch path A
  (native subagent tool), profiles worker / review. Next: L2 implementer launch.
- L2 (2026-12-27, implementer): surface verification DONE + plugin implemented +
  tests + docs. SURFACE VERIFICATION (WP decisions 3-4): the official `dcli`
  EXISTS — `Dashlane/dashlane-cli` (official Dashlane GitHub org, Apache-2.0,
  bin `dcli` per package.json, homepage cli.dashlane.com, v6.2652.0 pushed
  2026-12-23, actively maintained). Verified against the official docs
  (documentation/pages: personal/secrets/read.mdx, personal/authentication.mdx,
  personal/devices.mdx, business/index.mdx, install.mdx) AND the CLI's public
  source (src/index.ts — bin name + env creds read at startup;
  src/utils/secretPath.ts parsePath — the dl:// grammar; src/utils/
  deviceCredentials.ts — the DASHLANE_SERVICE_DEVICE_KEYS `dls_...` blob;
  src/modules/crypto/keychainManager.ts — the non-interactive device-credential
  path; src/command-handlers/read.ts + src/modules/database/vaultContent.ts +
  src/logger.ts — read output = value + one newline (winston console), not-found
  diagnostics; src/commands/index.ts — `dcli read <path>`); the official
  Dashlane/load-secrets-action confirms the CI usage (devices register ->
  DASHLANE_SERVICE_DEVICE_KEYS env -> dl:// reads). THREE DEVIATIONS FLAGGED
  (verify -> flag -> implement, never silently substituted): (1) reference
  shape — the verified grammar is `dl://<identifier>[/<field>][?<transformer>]`:
  identifier = secret ID (UUID) or title (NO vault component, NO item path),
  field OPTIONAL (whole secret as JSON — relaxes the house field-required
  precedent; WP decision 3's verified-shape clause), optional transformer
  query rides through (CLI owns the grammar); implemented as verified, empty
  components still loud (WP decision 3). (2) auth shape — there is NO
  device-id input anywhere in the verified surface: the `dls_...` blob carries
  the device identity (access key + base64 payload with login/deviceSecretKey/
  masterPassword); WP decision 5's `device-id=$ITEM` is inert — implemented
  `device_key=$ITEM` alone via the documented DASHLANE_SERVICE_DEVICE_KEYS env
  mechanism (decision 5's own env-based-auth adaptation clause). (3) init
  argument name — the WP's `device-key=` is NOT implementable: the E10S2
  init-argument grammar ([a-zA-Z][a-zA-Z0-9_]*, envspec.ValidateDecoratorName /
  isDecoratorNameChar excludes '-') rejects hyphens in parseInitArgs BEFORE the
  instance exists; implemented `device_key=` (the bitwarden client_id
  snake_case precedent); the validator points the hyphenated form at
  device_key= with a dedicated message. IMPLEMENTED: internal/plugins/dashlane
  (Register: identity `dashlane`, @initDashlane validator — device_key=
  OPTIONAL + $-enforced (literal/forEnv rejected with dedicated messages),
  id=, unknown args rejected; resolver dl(dl://<identifier>[/<field>]) —
  parseRef: dl:// scheme required, <=2 non-empty components, field optional,
  transformer passthrough; device_key delivery via DASHLANE_SERVICE_DEVICE_KEYS
  env on EVERY invocation — never argv, ambient stripped; stdin closed (prompt
  fails loudly); interactive path = the CLI's local credential store (no
  device_key=); per-unique-reference cached invocations (length-prefixed keys;
  dcli has no batch value form — read takes one path, exec/inject return no
  values, password/note/secret/id are interactive viewers); located
  secret-free errors, device key redacted BEFORE clipping. ONE registration
  line in newBuiltinPlugins (after keepass — chronological). TESTS:
  internal/plugins/dashlane (51: register, validator table, Process shape,
  parseRef table, cache-key collision, dcliEnv, redaction) +
  internal/cli/commands/dashlanewire_test.go (29 pipeline tests through the
  REAL load/resolve path with the fake-dcli fixture: resolution, whole-secret
  + transformer forms, device-key env-not-argv (fixture-asserted), ambient
  stripping, interactive path, bounded bulk, byte-exact values, parse errors,
  unknown item, stdout-discard, redaction incl. clip boundary, missing CLI,
  literal/forEnv/hyphenated/unknown/empty-arg rejections, no-init-decorator,
  single argv (spaced title), stdin closed, instance selection, builtin
  registry). DOCS: docs/plugins/dashlane.md + README.md/README.de.md dashlane
  bullet (alphabetical, between bitwarden and keepass). GATES green at this
  point: go fix -diff/gofmt/vet/golangci-lint/govulncheck clean, go test
  -count=1 ./... = 3375 passed in 30 packages. KNOWN LIMITATIONS documented:
  dcli fixture-pinned (not installed on this host); the CLI's stdout is not
  value-pure in every configuration (winston logs to stdout — e.g. the hourly
  auto-sync success line during read); service-device-key lifecycle
  (rotation/revocation) OUT OF SCOPE for E10S3 (handout requirement). Next:
  L3 completeness review.
- L3 (2026-12-27, orchestrator): implementer report received - 2 commits pushed
  (c5a5a3b feat, d8e081d docs) on base d7c35b3, tree clean, no PR. Independent gate
  verification at d8e081d: go fix/gofmt/vet/lint/vuln clean, go test -count=1 ./... =
  3375 passed in 30 packages (+80 vs base; new dashlane package); implementer also ran
  -shuffle=on on the two touched packages. SURFACE-EXISTENCE VERDICT: the official
  `dcli` EXISTS - Dashlane/dashlane-cli (official Dashlane org, same org as the official
  load-secrets-action; Apache-2.0; bin "dcli"; homepage cli.dashlane.com; v6.2652.0
  actively maintained). Verified shape (official docs + src): `dcli read <path>`;
  grammar `dl://<identifier>[/<field>][?<transformer>]` - identifier = secret ID
  (uppercase UUID) or title, field OPTIONAL (whole-secret JSON), transformers
  ?otp/?otp+expiry/?otp_uri/?otp_uri+expiry/?json=<path>, >2 slash-chunks error; output
  value + exactly one newline; CI auth DASHLANE_SERVICE_DEVICE_KEYS env = dls_<accessKey>
  _<base64 payload> via `dcli devices register` (one-time, 2FA), consumed at CLI startup
  (no login step, no session dir - simpler than proton-pass); interactive = `dcli sync`.
  ORCHESTRATOR RULINGS on the three flagged deviations (all follow the WP's own
  verify->flag->implement clause): (1) VERIFIED REFERENCE SHAPE ACCEPTED - field
  optional + whole-secret JSON + identifier-by-ID-or-title + transformer query is the
  documented grammar; the WP decision 3's field-required house rule yields to the
  verified surface (enforcing it would diverge from the CLI gratuitously); empty
  components still fail loudly (decision 3's own rule kept). (2) device_key= ALONE
  ACCEPTED (no device-id) - the dls_ blob carries the device identity (access key +
  login + secret + master password); a separate device-id input would be inert dead
  config; decision 5's "different auth shape -> FLAG + adapt" clause covers it.
  (3) device_key= SNAKE_CASE ACCEPTED - the E10S2 init-arg grammar excludes hyphens
  (envspec isDecoratorNameChar [a-zA-Z0-9_]; parseInitArgs rejects device-key before
  any instance exists - file:line evidence given); the bitwarden client_id precedent;
  the validator's hyphen-hint message pointing at device_key= is the right UX.
  Batch argument (no batch/listing value form in dcli; per-unique-ref cached read;
  device key rides the child env on every invocation - no login/session lifecycle)
  ACCEPTED per decision 6. Risks (fixture-pinned surface + re-verify; stdout-purity
  caveat - winston console transport could emit extra stdout lines in some configs,
  documented; transformer pass-through - CLI owns the grammar) - PR known-limitations.
  Service-device-key lifecycle rotation/revocation OUT OF SCOPE documented per the
  handout. Next: L4 completeness review (fresh review-profile run, static, evidence
  files; the three rulings above are part of the standard).
- L4 (2026-12-27, orchestrator): completeness round 1 verdict COMPLETE - zero gaps
  (all decisions 1-13 + rulings 1-3 + acceptance criteria delivered with test-backed
  evidence; reviewer independently counted the tests - 51 package + 29 wire = +80,
  matching L3; diff = 9 files, no scope creep; ruling-3 mechanics verified directly -
  plugin validator runs BEFORE parseInitArgs so the hyphen hint fires first, envspec
  grammar is the backstop). Cosmetic fixes in this commit: trailing newlines added to
  docs/plugins/dashlane.md + the WP. Observed-not-scored items carried to bug review:
  (1) validateInitDecorator naive comma SplitSeq vs base nesting-aware splitTopLevel -
  today's arg forms contain no commas (views cannot diverge yet); future value form
  with a comma inside () would; predecessor pattern - judge record-vs-hazard;
  (2) handout's "data type for the device key if typed" - conditional phrasing, plugin
  registers no data type (opaque $ITEM blob via env), WP scope list does not include
  one - RECORDED, satisfied; (3) dcliEnv capacity hint len(os.Environ())+1 hair off for
  strip-then-set (cosmetic?) + errors.AsType[*exec.ExitError] "unusual-looking API but
  compiles green" - trace both in the bug phase. Next: L5 bug review (fresh
  review-profile run, static, delta = d7c35b3...HEAD).
- L6 (2026-12-27, orchestrator): CYCLE COMPLETE - bug review verdict CLEAN (third
  story of the batch with zero fix rounds; every suspicion resolved to correct code, a
  documented boundary, or inherited house pattern). Verified clean: validator/device-
  key (ordering traced - hyphen hint before E10S2 grammar backstop; empty-key guard
  before exec, zero invocations), parseRef (first-? cut matches the CLI's own parsePath
  by construction; field-optional path pinned), device-key delivery (exact-name ambient
  strip; never argv - the fixture's argv+envrec recording genuinely proves it; wrap
  chain ref-only), redaction (redact-before-clip independently verified; boundary
  geometry re-derived - 43-byte key at offset 190 straddles the 200 cut, pre-fix leaves
  a 10-byte prefix, test fails pre-fix passes on code; empty-key guard tested), cache
  (injective length-prefixed keys; instance isolation via inst.ID; stampede-safe;
  errors not cached), exec hygiene (stdout returned only on success - all four error
  branches return "", verified branch-by-branch; stdin probe fails loudly never blocks;
  ETXTBSY priming correct), errors.AsType[*exec.ExitError] verified REAL Go 1.27.5
  stdlib API + house idiom (resolve execResolver, keepass runKeepassXC, envspec/
  literal.go all use it; tree-traversal semantics like errors.As), dcliEnv capacity
  hint purely a hint (cannot affect correctness), instance selection, seam compliance,
  comma-splitting (all divergence directions traced safe; no today's divergence),
  test-coverage (whole-secret JSON + clip-boundary + stdin-probe + stdout-discard +
  ambient-strip + env-not-argv all pinned). Questions (non-findings, recorded):
  (1) empty-evaluated id= -> DefaultInstance fallback (byte-identical house code to
  keepass base - base-level note, not a dashlane fix); (2) timeout branch untested +
  dead shrink seam (keepass identical - batch-level record); (3) comma SplitSeq
  (batch-level hazard, consistent with keepass L4/L6 rulings); (4) ambient
  DASHLANE_MASTER_PASSWORD neither set nor stripped (documented boundary - CLI's own
  behavior, disclaimed in docs); (5) one-load-per-process cache assumption (base
  invariant, documented at SetActivation); (6) test-coverage notes (base/precedent
  suites cover the unpinned behaviors). Cycle tally: implementer r1 -> completeness
  COMPLETE r1 (zero gaps) -> bug review CLEAN (0 fix rounds). THE E10S3 CLI BATCH IS
  IMPLEMENT+REVIEW COMPLETE: pass (#77), bitwarden (#78), 1password (#80), proton-pass
  (#81), keepass (#82), dashlane (#83). Next: PR #83 (base feat/e10s3-keepass) + stack
  79 add + CI check, then the batch-level epics/docs follow-up PR.

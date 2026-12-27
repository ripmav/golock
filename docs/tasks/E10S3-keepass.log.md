# Task log — E10S3-keepass (KeePass plugin, first-party CLI)

Cycle state lives here (dev-cycle). Tier L. Worktree `~/projects/golock-e10s3-keepass`,
branch `feat/e10s3-keepass` (base `feat/e10s3-proton-pass` @ `7f5ad68` — stack: PR #77
seam + pass, PR #78 bitwarden, PR #80 1password, PR #81 proton-pass are in the base;
stack 79 [77, 78, 80, 81]). Binding definition: `docs/tasks/E10S3-keepass.md` +
`docs/handouts/keepass.md`. Cross-story state:
`docs/tasks/E10S3-orchestration.md` (main worktree, untracked).

- L1 (2026-12-27, orchestrator): WP written (from the pre-drafted staging copy, base
  SHA filled) — `docs/tasks/E10S3-keepass.md` (binding). Handout open questions
  resolved in the WP: interface = keepassxc-cli exec ONLY (direct KDBX-4.0 parsing out
  of scope — handout default "suffices"; large binary-format effort, no strong reason
  this session); ref syntax `keepass(<entry-path>/<field>)` (last component = field,
  before = group chain + entry name; field required); auth = `db=` (required) +
  `password=$ITEM` + `keyfile=$ITEM` ($ prefix enforced; at least one credential
  required at declaration); CLI auth delivery verified against keepassxc's PUBLIC docs
  (NOT installed here — fixture-pinned; password via stdin NEVER argv, keyfile path via
  the documented flag); auth matrix (password-only / keyfile-only / password+keyfile —
  three pipeline tests); batch = per-unique-entry cached invocations (keepassxc-cli has
  no session/bulk mode — argued per the predecessors' precedent); no auto-inference
  (exact entry-path/field, loud on unknown); redact-before-clip stderr (the
  1password/proton-pass lesson). Worktree + branch created from the proton-pass tip;
  bot identity set. Launch path A (native subagent tool), profiles worker / review.
  Next: L2 implementer launch.

- L2 (2026-12-27, implementer): plugin implemented + tests + docs.
  `internal/plugins/keepass/` (Register: identity `keepass`, `@initKeepass`
  validator — db= required, password=/keyfile= $-enforced + at least one
  credential, unknown args rejected; resolver keepass(<entry-path>/<field>) —
  last slash-component = field, bitwarden-shaped splitRef; dbAuth: password
  presence-based (empty password = legitimate empty-password DB), empty
  keyfile path loud; `keepassxc-cli show --attributes <field> [--key-file
  <path>] [--no-password] <db> <entry>` — password via stdin NEVER argv,
  --no-password when no password configured (CompositeKey::rawKey hashes
  every key — an extra password key would corrupt key-file-only auth;
  verified in upstream src/keys/CompositeKey.cpp); per-unique-reference
  cached invocations (length-prefixed keys); located secret-free errors,
  password redacted BEFORE clipping; env untouched (keepassxc-cli has no
  auth env mechanism — the only password env read is AFL-build-only). ONE
  registration line in newBuiltinPlugins. keepassxc-cli surface verified
  against the official sources (keepassxreboot/keepassxc develop: Show.cpp,
  Command.cpp, DatabaseCommand.cpp, Utils.cpp, TestCli.cpp, Group.cpp;
  Arch/Debian man pages; Qt qcommandlineparser.cpp — the parser skips
  args[0], consuming the command-name token). Divergences FLAGGED (not
  substituted): the handout's `--key-file-file` guess — the actual flag is
  `--key-file` (`-k`); no `locate` subcommand exists (search is `search`;
  unused by the plugin). Tests: 43 package unit tests + 31 pipeline wire
  tests (three-way auth matrix; bounded bulk + same-entry-per-field;
  stdin-not-argv fixture assertion; redact-before-clip incl. boundary;
  wrong-password/missing-keyfile/missing-entry/missing-DB; declaration +
  empty-resolution errors; instance selection; single argv; builtin
  registry). Gates green: go fix -diff, gofmt -l (empty), go vet,
  golangci-lint (0 issues), govulncheck (clean), go test -count=1 ./...
  (3295 passed). Docs: docs/plugins/keepass.md + README EN/DE bullets
  (alphabetical, lockstep). Next: L3 completeness review.
- L3 (2026-12-27, orchestrator): implementer report received - 2 commits pushed
  (820c1f4 feat, 359c909 docs) on base 7f5ad68, tree clean, no PR. Independent gate
  verification at 359c909: go fix/gofmt/vet/lint/vuln clean, go test -count=1 ./... =
  3295 passed in 29 packages (+74 vs base; new keepass package). SURFACE VERIFICATION
  (official sources): man pages + upstream keepassxreboot/keepassxc@develop source -
  password prompt to stderr + exactly one line from STDIN (Utils.cpp; no password flag/
  env in the shipped CLI; KEEPASSXC_AFL_PASSWORD is AFL-gated); --key-file <path>
  (Command.cpp); --no-password MANDATORY for key-file-only auth (CompositeKey.cpp
  rawKey() hashes every key an extra empty PasswordKey would change the derived master
  key - source-verified design fact); show -a value-only + one newline, protected
  attributes in clear when explicitly requested (Show.cpp + TestCli.cpp); error texts +
  exit 1; Group.cpp findEntryByPath anchoring; Qt qcommandlineparser skips args[0].
  ORCHESTRATOR RULINGS on the flagged items: (1) --key-file (not the handout's
  --key-file-file guess) ACCEPTED - source + man-page verified, implemented as
  documented; (2) locate subcommand does not exist (search is the search command; not
  needed - exact-path show only, no inference per WP) ACCEPTED; (3) WP DECISION 8
  REFINEMENT ACCEPTED - cache unit is the REFERENCE (entry path + field), not the entry
  path: per-entry-path caching cannot serve field-differentiated references
  (.../password vs .../username on one entry need different values) and a combined
  multi-attribute read would corrupt line-split reads for multi-line values - the
  refinement matches the predecessors' precedent verbatim and fixes a latent
  wrong-value bug; documented in docs/plugins/keepass.md + asserted by
  TestKeePassWireSameEntryDifferentFields; the committed WP file stays as the historical
  binding document, this log entry is the ruling of record; (4) keepassxreboot GitHub
  org (not keepassxc - the handoff's link target 404s) ACCEPTED - verification adapted;
  (5) --no-password for key-file-only ACCEPTED (source-verified). Batch argument
  (no session/bulk mode; every show re-opens the DB - CLI nature; per-unique-reference
  cached show + stdin password per invocation = maximal bounding the CLI permits)
  ACCEPTED per decision 8. Risks 1-4 (fixture drift; single-line passwords - loud
  wrong-password never silent; item-name/env collision - engine behavior; leading-dash
  entry paths - inherited CLI usage error) - PR known-limitations. Next: L4 completeness
  review (fresh review-profile run, static, evidence files; decision-8 ruling above is
  part of the standard).
- L4 (2026-12-27, orchestrator): completeness round 1 verdict COMPLETE - zero gaps
  (all decisions 1-15 + rulings 1-5 + acceptance criteria delivered with located
  evidence; test counts reconciled: 43 unit + 31 wire = 74; diff = 9 files mapping 1:1
  to binding items; no scope creep; redact-before-clip verified IN CODE at :488).
  Cosmetic fixes in this commit: trailing newlines added to docs/plugins/keepass.md +
  the WP. Observed-not-scored items + rulings: (1) leading-dash entry paths +
  item-name/env-collision risks land in the PR #82 body (decision 15 "document in the
  PR"); (2) decision 11's literal "ENV recording" - the fixture records argv + stdin,
  not env: DOCUMENTED DIVERGENCE ACCEPTED (keepassxc-cli has no auth env mechanism -
  AFL-build-only env read; the plugin never sets cmd.Env; env recording would prove
  nothing; the password-carrier criterion stays pinned via stdin-positive + argv-scan +
  leak-scans); (3) inherited comma-splitting shape in validateInitDecorator (identical
  across all 5 plugins - a comma inside an init-arg value fragments the arg; malformed
  forms owned by the generic parser) - RECORDED as a batch-level observation (a fix
  would be a base/batch change across all plugins, not a keepass-only one); (4) head
  L3 commit trailer - the evidence file predates it (pattern of prior stories; the
  trailer is present - verified in prior rounds). Next: L5 bug review (fresh
  review-profile run, static, delta = 7f5ad68...HEAD).
- L6 (2026-12-27, orchestrator): CYCLE COMPLETE - bug review verdict CLEAN (second
  story of the batch with zero fix rounds; every suspicious shape traced to an
  inherited house pattern byte-identical in the proton-pass base, a documented
  limitation, or an accepted ruling). Verified clean: validator/auth args (empty
  password legitimacy PINNED - stdin:"" + no --no-password, distinguished from missing
  credential and keyfile-only), splitRef (same function static + resolve-time), auth
  delivery (argv order per matrix cell; password never argv; stdin exactly
  password+"\n"), cache (injective length-prefixed keys - collision test pins the RIGHT
  triples; per-instance isolation; dedup + per-field unit), exec hygiene (stdout
  discarded on EVERY error branch verified branch-by-branch; ETXTBSY retries only
  ETXTBSY), redaction (redact-before-clip independently verified :488-489; boundary
  geometry re-derived - FAILS under clip-then-redact, genuinely pins the order;
  keyfile contents physically unreadable - no "os" import), hygiene sweep (all error
  paths secret-free; cmd.Env untouched deliberate), auth matrix (exact-argv pins),
  instance selection, seam compliance, comma-splitting (all reachable outcomes loud
  located rejections). Questions (non-findings, recorded/PR-body): (1) timeout
  mislabel race + DEAD SHRINK SEAM (keepassExecTimeout untested - batch-level: fixing
  keepass alone diverges the five copies); (2) multi-line password truncation (documented
  - loud wrong-password never silent; resolve-time '\n' check = future improvement, not
  defect); (3) empty call-level id= -> DefaultInstance fallback (inherited house
  pattern); (4) assertNoKeePassLeaks wired into 8/28 wire tests (robustness gap, not a
  leak - unwired paths fixed-text/self-checked/success); (5) comma-splitting RECORDED
  (agreed with L4 - batch-level); (6) leading-dash entry paths (PR-body known
  limitation); (7) dead fixture stdin:<eof> branch (harmless). Cycle tally: implementer
  r1 -> completeness COMPLETE r1 (zero gaps) -> bug review CLEAN (0 fix rounds).
  Next: PR #82 (base feat/e10s3-proton-pass) + stack 79 add + CI check, then DASHLANE
  - the final story of the batch.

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

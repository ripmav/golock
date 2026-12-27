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

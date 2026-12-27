# Architecture — golock

`golock` is a single static binary ([`cmd/golock`](https://github.com/ripmav/golock/tree/main/cmd/golock));
all logic runs locally through the CLI, with one local exception: the loopback-only proxy daemon
(E11S2, below; optionally `--expose`d to remote sandboxes via an authenticated WebSocket tunnel,
E11S4) that brokers credentials for child processes. Design-guiding:
**T1** ([stdlib-first](./tenets.md); the only dependencies are [kong](./adr/0004-cli-framework-kong.md)
+ [google/uuid](./adr/0006-uuid-validation.md) + [golang.org/x/net](./adr/0007-idna-domain-type.md))
and **T2** ([latest stable Go](./adr/0001-go-latest-stable.md)).
The `.env.schema` format is clean-room ([ADR 0002](./adr/0002-clean-room-formate.md)); decisions
are documented in [`adr/`](./adr/).

## Core flow: Load → Resolve → Run

| Step | Package | Task |
|---|---|---|
| Parser | [`internal/envspec`](https://github.com/ripmav/golock/tree/main/internal/envspec) | `.env.schema` → AST (items, comments, decorator lines, dividers). |
| Load | [`internal/load`](https://github.com/ripmav/golock/tree/main/internal/load) | File detection, precedence, imports, `@currentEnv` merging. |
| Resolve | [`internal/resolve`](https://github.com/ripmav/golock/tree/main/internal/resolve) | Expansion (`$VAR`, `${VAR:-default}`, `$(cmd)`), references, calls; `golock()` resolver; `GOLOCK_*` builtin references (E12S3). |
| Platform | [`internal/platform`](https://github.com/ripmav/golock/tree/main/internal/platform) | CI/deploy platform detection (the §4.9 matrix, E2S3 canonical names), the `GOLOCK_ENV` priority chain and the `GOLOCK_*` builtin values — the single detection home for load (`@currentEnv=$GOLOCK_ENV`) and resolve (E12S3). |
| Validation | [`internal/typeconv`](https://github.com/ripmav/golock/tree/main/internal/typeconv) | Type conversion + validation; errors as SchemaErrors. |
| Filter | [`internal/filter`](https://github.com/ripmav/golock/tree/main/internal/filter) | Key selectors (globs, negation, decorators) for `--filter`. |
| Errors | [`internal/errs`](https://github.com/ripmav/golock/tree/main/internal/errs) | SchemaErrors + secret scrubbing (`***`) in error routes. |
| CLI | [`internal/cli`](https://github.com/ripmav/golock/tree/main/internal/cli) | `load`/`run`/`printenv`/`explain`/`proxy`/`complete`/… (kong); injection into child processes. |

## Secrets & Encryption

- **Sensitivity/Redaction** — [`internal/sensitivity`](https://github.com/ripmav/golock/tree/main/internal/sensitivity)
  (values sensitive by default, ▒-mask) + [`internal/streamredact`](https://github.com/ripmav/golock/tree/main/internal/streamredact)
  (stream scrubbing on `run`).
- **At rest** — `golock("local:…")` values in the `GLEN` envelope, dispatched by
  backend byte: the pure-Go **file backend** (ECIES — P-256 ECDH + HKDF +
  AES-256-GCM; key store mode 0600) and the auto-detected **hardware backend**
  (varlock native helpers: TPM / Secure Enclave), per [ADR 0005](./adr/0005-encryption-backend.md);
  [`internal/encryption`](https://github.com/ripmav/golock/tree/main/internal/encryption) — see
  [Encryption backends](#encryption-backends-hybrid-e14s1) below.
- **Blob** — frozen file + `__GOLOCK_ENV` blob: AES-256-GCM, symmetric key from `_GOLOCK_ENV_KEY`,
  envelope `golock:blob:v1:`, [`internal/blobcrypto`](https://github.com/ripmav/golock/tree/main/internal/blobcrypto).

### Encryption backends (hybrid, E14S1)

Two backends share the `GLEN` envelope; the parser branches on the backend byte, so
hybridization broke no format (acceptance 1, [ADR 0005](./adr/0005-encryption-backend.md)):

| Backend id | Backend | Crypto | Key material |
|---|---|---|---|
| `0x01` | file backend | ECIES in Go (stdlib only, T1) | P-256 key pairs, JSON mode 0600 under `$XDG_CONFIG_HOME/golock/keys` |
| `0x02` | hardware backend | varlock native helper (black box) | TPM (Linux/Windows) / Secure Enclave (macOS), resident in the helper |

One shared id (`0x02`) covers all helper backends: the helper's ciphertext is a single
opaque payload format (ADR 0005), so which helper produced it is a detection-time fact,
not an envelope fact. Envelope layouts (both documented in the `internal/encryption`
package doc):

```
file (0x01):     "GLEN" | ver 0x01 | 0x01 | ephemeralPub(65) | nonce(12) | ciphertext | tag(16)
                 — magic‖version‖backend‖ephemeralPub is the GCM AAD (tamper-evident)
hardware (0x02): "GLEN" | ver 0x01 | 0x02 | payloadLen(uint32 BE) | payload(n) — opaque,
                 never parsed by golock (clean-room, ADR 0002); the length must match exactly
```

**Auto-detect (D10 option b).** Helpers are user-installed — golock never bundles or
downloads them. Detection is a cheap LookPath-style stat probe (never execs the
helper), cached per process: PATH first, then the helper's documented install
locations (`${XDG_CONFIG_HOME:-~/.config}/varlock/bin`, legacy `~/.varlock/bin`,
Homebrew `libexec`; macOS also checks the `VarlockEnclave.app` bundle). Platform
mapping: macOS → `VarlockEnclave` (Swift, Secure Enclave), Linux/Windows →
`varlock-local-encrypt` (Rust, TPM2/Secret Service / NCrypt TPM + DPAPI fallback);
other platforms have no helper and stay on the file backend. Any probe miss → file
backend with today's behavior (acceptance 3); a helper that is present but fails at
crypto time degrades the encrypt paths to the file backend with a loud-once warning.
A **hardware-encrypted value without the helper at decrypt time fails loudly** with a
setup pointer (`ErrNoHardwareBackend`) — never a silent wrong-key file retry.

**Helper invocation** (recorded in `internal/encryption/helper.go`; the helpers are
black boxes — only the JSON CLI below is golock's knowledge, behavioral reference per
ADR 0002):

```
<binary> encrypt --data-stdin --key-id varlock-default   stdin: base64(plaintext) → {"ok":true,"ciphertext":"<b64>"}
<binary> decrypt --data-stdin --key-id varlock-default [--via-daemon on Windows]
                                                         stdin: base64(payload)  → {"ok":true,"plaintext":"<utf-8>"}
```

Errors are `{"error":…}` + exit 1; the helper's stderr passes through live (biometric
prompts and hints surface, acceptance 4) and is clipped into error messages. The
helper requires UTF-8 plaintext (its decrypt rejects anything else), so the hardware
backend validates UTF-8 up front instead of writing an undecryptable value.

**Keys.** Hardware keys live in the helper (TPM/SE-resident); the file key store is
untouched. E14S1 pins the helper's default key id (`varlock-default` — the varlock
convention documented in the helper CLIs); golock's `--key` flag stays a file-backend
selector and conflicts loudly with an active hardware backend. The helper CLIs
document key management of their own (`generate-key`/`delete-key`/`list-keys`/
`key-exists`/`--key-id`) — managing helper keys beyond the default is the helper's
own surface, not golock's (multi-key values would need key-id framing in the envelope;
a later story if ever needed).

**Biometric flows.**

- *macOS (Secure Enclave):* every decrypt requires user presence (Touch ID or
  password) — there is no unattended decrypt; golock's one-shot invocation lets the
  helper prompt natively, and the prompt passes through (golock never prompts on the
  user's behalf and never caches biometric state).
- *Linux (TPM2/Secret Service):* keys unseal to the host — decrypt is unattended by
  default; with the optional polkit/PAM presence gate (`varlock-local-encrypt setup
  --linux-biometrics`, varlock's tooling) the helper prompts on decrypt, and golock
  surfaces it.
- *Windows (NCrypt TPM / DPAPI fallback):* decrypt routes through the helper's
  `--via-daemon` mode (Windows Hello gating + session caching; the helper manages the
  daemon lifecycle itself).
- *`golock lock`:* biometric sessions live only in the helper daemon, so lock probes
  the daemon's IPC socket (4-byte LE length-prefixed JSON, `{"action":
  "invalidate-session"}`; socket under the varlock user dir `local-encrypt/daemon.sock`
  — the helper's runtime interface, not golock config) and invalidates the cache.
  No daemon → "nothing to invalidate" + exit 0 (the file backend is one-shot and holds
  no session; documented §3.4 behavior). A daemon that answers with an error fails
  loudly (exit 1) — lock never reports success while a session might be alive.

**Known limits / integration points** (research + host constraints recorded in
[`docs/tasks/E14S1.log.md`](./tasks/E14S1.log.md)): the real helper binaries are not
testable on the development host — the client is interface-driven, tested against
hand-written fakes and fake helper scripts, and the documented invocations are pinned
by tests; decrypt session caching (varlock's daemon-cached decrypt) is not ported —
golock decrypts one-shot (re-prompting on biometric backends), daemon usage is limited
to `lock` invalidation; the Windows named-pipe daemon client is not implemented
(E14S1 — `lock` on Windows fails loudly instead of pretending); WSL2↔Windows helper
interop and npm-only helper installs (helper inside `node_modules`, not probed) are
out of scope; Windows behavior is untested (no Windows host).

## Frozen env & blob transport

[`internal/freeze`](https://github.com/ripmav/golock/tree/main/internal/freeze): build-time resolution →
`.golock-frozen-env` (mode 0600); runtime without CLI/`.env`/resolver credentials. Activation via
`--frozen` / `_GOLOCK_USE_FROZEN_ENV` (hard error, no fallback); `__GOLOCK_ENV` blob for serverless
+ nested `run` calls with drift check.

## Migration from varlock

[`internal/migrate`](https://github.com/ripmav/golock/tree/main/internal/migrate) (WP E13S1): the one-time
in-place converter from a varlock project (`.env.schema` + `.env.*`) to the golock format —
`golock migrate [--dry-run] [dir]`. The varlock side is read-only and clean-room (ADR 0002): the golock
grammar (`internal/envspec`) is tried first with a dedicated varlock reader inside the package as the
fallback — the golock parser is never loosened. Encrypted `varlock("local:…")` values are re-encrypted
via varlock-CLI mediation (`varlock printenv <KEY> --path <DIR>`, runtime-only, behind an interface with
a hand-written fake in tests) through the E5 key store, or marked for re-entry (empty value +
`# TODO(golock-migrate)` comment); `VARLOCK_*/_VARLOCK_*` builtin references are renamed to
`GOLOCK_*/_GOLOCK_*` (D9). Conversion is verified in memory against the load+resolve pipeline
(`golock load` semantics, with the recorded criterion-3 tolerance for marked/placeholder items)
before an atomic per-file commit (temp + rename); any failure leaves the originals untouched.
Docs: [docs/migration-from-varlock.md](./migration-from-varlock.md).

## Proxy (credential broker)

[`internal/proxy`](https://github.com/ripmav/golock/tree/main/internal/proxy) (WP E11S1): MITM
credential broker for untrusted child processes (`golock proxy run -- <cmd>`). Children receive
**placeholders** instead of secrets; real values are injected only at the network boundary into
**verified public TLS hosts** (private/reserved/localhost/link-local refused). Per run an ephemeral
**in-memory CA** is generated and **per-host certificates** (3 days, auto re-minted, SNI selection)
are minted from it; MITM is **HTTP/1.1 only**. Rules come from `@proxy` decorators (attached/detached;
`domain`/`path`/`method` globs, `block` always wins) and `@proxyConfig` (egress `permissive`/
`strict`); substitution targets are header/path/query/body with one substitution per target (otherwise
403) and a never-substitute header list (`cookie`, `host`, `x-forwarded-*`, …). Small response bodies
are scrubbed (secret → placeholder) as defense in depth. Child wiring: `HTTP(S)_PROXY`, `NO_PROXY`,
`GOLOCK_PROXY_CA_PEM`. Secrets and the CA private key stay in memory only.

**E11S2 (sessions, audit, approvals, reload):** every run (inline or daemon) records a durable
**session** (`session.json`: ID, fingerprint, child-visible placeholder surface — never values) in a
per-directory state directory (`$GOLOCK_PROXY_STATE_DIR`, else `$XDG_STATE_HOME/golock/proxy`).
`proxy start` runs a **loopback-only daemon** per directory (liveness = status probe + session-ID
match, never a PID trust; stale records are invalidated); `proxy run` **attaches** to a live daemon
(daemon URL + published CA certificate 0600 + the daemon's placeholder surface). A per-session
**audit log** (NDJSON, rotated) records host/method/path/body hash/rule IDs/decision/key names —
structurally never values (leak-tested). Rules with `approval={each,maxDuration}` gate requests
through an **ApprovalRequest** bound to the exact request (method + verified host + path + body hash
+ nonce + expiresAt); lifetimes `once`/`session`/`duration`; the approval **provider is fail-closed**
(the daemon runs without one — approvals come from **standing grants**, `grantKey` = ruleId +
granularity host/endpoint/request, persisted, `maxDuration`-capped). **Hot reload** (`proxy reload`,
SIGHUP) requires an unchanged **schema fingerprint** + `reload="manual"/"auto"` and a **human
terminal** — agent reloads are refused and logged; the runtime swap is atomic (run-suffix reuse keeps
child placeholders stable). Decisions: [`docs/tasks/E11S2.log.md`](./tasks/E11S2.log.md).

**E11S3 (transforms):** rules can carry `transform={scheme=…}` — the transform credential is
**consumed at the network boundary**: the child only ever holds the placeholder, and the MITM
boundary (after approval and substitution, before forwarding) authenticates the **final outbound
request** with the item's secret (or, for a detached rule, its first key) — the child can never
reproduce a valid signed request. Built-in schemes: `hmac-sha256`/`hmac-sha512` (HMAC over the
canonical request `METHOD\nURI\nHOST\nBODY_SHA256` into `X-Golock-Signature: <algo>=<hex>`) and
`http-basic` (boundary-owned `Authorization: Basic` from a `user:password` credential); custom
schemes plug in via `RegisterProxyTransformScheme` (registry keyed by scheme name; an unregistered
scheme is a policy-compile error). aws-sigv4 is a plugin-shaped BACKLOG item (a SigV4-shaped test
scheme proves the registry + consumption path; aws-sigv4 itself is not shipped). Fail-closed: an
unset credential, an oversized body (the signature covers the WHOLE body) or a scheme failure
refuses the request (502 + a value-free `transform-denied` audit entry). The plain-HTTP leg never
transforms (credential-derived headers never travel in the clear); `proxy schemes` lists the
registry. Decisions: [`docs/tasks/E11S3.log.md`](./tasks/E11S3.log.md).

**E11S4 (sandboxing + tunnel):** `--sandbox=auto|sandbox-exec|docker|podman` runs the child under
an OS-level jail — the macOS **sandbox-exec** jail (generated Seatbelt profile: deny-default,
**loopback-only egress**, denied golock state dir/keychain/config paths placed after the allows)
or the child in a **docker/podman container** on an `--internal` network (the child env enters the
container REDUCED to the proxy wiring + placeholder surface — the ambient environment never
does). **Availability is REPORTED, never assumed:** every backend is probed (PATH + version;
sandbox-exec is macOS-only) and a missing backend is a clear error with the full report — never
a silent unsandboxed run. `--expose[=ADDR]` serves the **WebSocket tunnel** (hand-rolled minimal
RFC 6455 on the stdlib — no new dependencies) on its own listener: a **data-plane token**
(`proxy token issue|show`; 256 bit, 0600, constant-time validation) gates the upgrade BEFORE any
proxy contact, and each WS connection bridges one stream to the daemon's OWN loopback proxy
listener — the tunnel is transport, never a bypass. The sandbox side runs `proxy tunnel` (a local
listener; the token comes from `GOLOCK_PROXY_TUNNEL_TOKEN` or stdin, never a command line; the
token never appears in status, coordinates or any child env — leak-tested; an ambient tunnel token
is stripped from the child env). `--persist-ca` persists the CA (PKCS#8 key + certificate bundle,
0600, per state root) for stable trust across runs — the documented security trade-off vs the
ephemeral default (a persisted signing key on disk; warned at use). Decisions:
[`docs/tasks/E11S4.log.md`](./tasks/E11S4.log.md).

## Plugins — contrib model (E10S1)

[`internal/plugin`](https://github.com/ripmav/golock/tree/main/internal/plugin): the
in-process registry through which compiled contributions extend golock — root/item
decorators, data types, resolver functions, codegen generators, proxy transform schemes.
Direction (a) of [ADR 0003](./adr/0003-plugin-strategie.md) (in-binary registry); no
third-party loading, no subprocess protocol (E10S4); the `@plugin()` declaration +
init lifecycle arrived with E10S2 (next section).

- **Registration model:** explicit exported API only (no `init()` magic); a plugin is a
  `name` + `version` identity registered before its contributions. **Collision errors,
  never shadowing** (the `typeconv.Registry` precedent): the name space is scoped per
  contrib type, built-in names cannot be shadowed (case-insensitively where the consumers
  match that way), and the error names the conflict. Decorator positions (root vs item)
  are separate name spaces; the codegen `generate` prefix family is reserved in the root
  position.
- **Dependency direction (no import cycles):** `internal/plugin` imports the subsystems
  for their existing types (`typeconv.Factory`, `resolve.ContribResolver`,
  `codegen.Emitter`, `proxy.TransformSchemeApply`, `envspec.Decorator`) — the subsystems
  never import plugin. Contributions reach the subsystem lookup points through seams:
  `ApplyTypes`/`ApplyResolvers`/`ApplyEmitters` drain into the subsystem registries; proxy
  transforms delegate immediately to `proxy.RegisterProxyTransformScheme` (the
  process-global registry *is* the proxy lookup point); decorators are validated against
  parsed documents via `ValidateDecorators`; E10S2's activation consumes the `@init*`
  family of declared plugins (next section).
- **Two-phase resolver lifecycle** (functional analysis §7.5, clean-room per ADR 0002):
  a resolver contribution implements `Process` (static schema validation — no value
  resolution; declares item dependencies via `addDep`) and `Resolve` (value resolution).
  The resolve engine runs the process phase before building the dependency graph; the
  declared dependencies join the `collectRefs` edges of the topological order (call
  arguments are opaque to the walk — a resolver consuming refs inside its arguments
  declares them). `Scope.Eval`/`Scope.Lookup` are the contribution seams into the
  resolution state.
- **Scoped plugin cache:** `Cache.GetOrSet(key, ttl, producer)` — in-memory, keys prefixed
  `plugin:<name>:`, stampede-safe (one producer per key; concurrent callers share its
  result), TTL specs parsed by `cache.ParseTTL` (no second parser).
- **`standardVars`:** a plugin declares expected environment variables;
  `StandardVarWarnings` surfaces one `errs.Warning` (E2S6 channel) per unwired variable.
  The active-plugin scoping (the `active` set — nil keeps the unscoped every-registered
  view) arrived with E10S2.

No product behavior changes without contributions: the registry only changes product
behavior once first-party plugins are registered — the E10S3 CLI batch registers six
(pass, bitwarden, 1password, proton-pass, keepass, dashlane; see the compiled-in
plugins bullet below) — and every subsystem keeps its built-in behavior exactly,
plugins being additive.

## Plugins — declaration + init lifecycle (E10S2)

`@plugin(<name>)` makes compiled-in plugins usable from schemas: the root decorator
activates a plugin from the E10S1 registry — project-global (one declaration anywhere in
the project's schema files suffices; duplicates are idempotent; an unknown name fails
loudly, naming the plugin and the registered names). `@init<Plugin>(key=value, ...)`
init decorators create instances; instances are selected by id; sensitive inputs are
handed over as item references, never inline. There is no version argument on
`@plugin()`: the compiled registry holds exactly one version per plugin (ADR 0003
direction (a)), so duplicate declarations are always same-version.

- **Declaration** (`plugin.Declare`): scans the loaded `load.Config`'s root decorators
  (file-processing order, source order — the `@currentEnv` scan precedent), in two
  passes: the `@plugin(<name>)` declarations first (a call with exactly one bare
  positional token — the `domain(idna)` convention; no quotes, no whitespace), then the
  init decorators, so an init decorator may precede its `@plugin()` in file order. The
  `init` prefix family in the root position belongs to init decorators — unlike the
  reserved `generate` family, contributions own it (a plugin registers its init
  decorator through the E10S1 root-decorator API; the builtin shadowing set refuses the
  `plugin` decorator name itself). An `@init<Plugin>` decorator resolves through its
  registered owner plugin, which must be declared (the error names the `@plugin()` fix);
  the owner's registered init-decorator validator runs — plugin-side policy (the E10S2
  test plugin rejects inline literals for its sensitive `token` argument: the reference
  is the path; plugin-side sensitive-argument declaration generalizes in E10S3).
- **Init arguments:** `id=<instance>` (optional — the default instance id is `default`;
  a duplicate `(plugin, id)` with identical arguments is idempotent, conflicting
  arguments are a loud error naming both positions), the `forEnv(<env>)` value form and
  `$ITEM` references; argument names follow the decorator-name grammar, values are raw
  text up to the next top-level comma (nesting-aware). The `forEnv(<env>)` form segments
  the argument per environment: a gated argument is set (to `true`) only when the load's
  resolved current environment (`Config.CurrentEnv` — `@currentEnv` > `--env`) equals
  `<env>`; an empty environment activates no gated argument. Different environments
  therefore produce different instance configurations (least-privilege segmentation).
- **Instance model:** instances per plugin keyed by `id`. `Activation.Instance(plugin,
  id)` selects by id (missing → an error naming the id and the known ids);
  `Activation.DefaultInstance` is the deterministic default: an instance matches the
  current environment when it carries no `forEnv(...)` argument or one gated for it —
  exactly one match is the default, zero (missing) or several (ambiguous) are loud
  errors. Instance state lives on the instance; its cache is the plugin's E10S1 scoped
  cache (`Instance.Cache`).
- **Reference handoff:** init arguments accept `$ITEM` references to schema items; at
  instantiation the referenced item's *resolved* value is handed to the instance (the
  wiring looks references up in the resolve result — process.env overrides included).
  The schema holds the reference, not the secret. Instantiation runs after resolution:
  a reference to a `golock()` placeholder item resolves in the same pass (no second
  prompt), and an unknown reference fails the load loudly.
- **Activation wiring (load path):** `golock load` activates after parse and before
  resolve: `Declare` (abort-on-error — a failed declaration fails the load, no partial
  activation) → `standardVars` warnings scoped to the declared plugins (a plugin
  declared twice warns once — the active set is a set) → the declared resolvers applied
  through the E10S1 `ApplyResolvers` seam, pre-checked so a collision aborts the whole
  apply (nothing half-wired — the E10S1 bug-review constraint) → resolve →
  `Instantiate`. The frozen path stays activation-free (plugins are a
  runtime-resolution feature); the other resolve-consuming commands adopt the same seam
  as first-party plugins arrive (E10S3). On the resolve side, `Engine.Register` refuses
  a name that carries a two-phase contribution — replacing it would desync the
  contribution's phases (the E10S1 bug-review guard) — and `HasResolver` is the wiring
  pre-check probe.
- **Compiled-in plugins:** the E10S3 CLI batch ships six first-party plugins —
  [pass](plugins/pass.md), [bitwarden](plugins/bitwarden.md),
  [1password](plugins/onepassword.md), [proton-pass](plugins/proton-pass.md),
  [keepass](plugins/keepass.md), [dashlane](plugins/dashlane.md) — each registered in
  the CLI builtin registry (`builtinPlugins`) through the contrib model: its own package
  plus ONE explicit registration line, no `init()` magic, no load-path rewiring. The
  product seam for plugin resolvers is the activation seam: a resolver captures the
  registry and reads the active declaration at resolve time (`SetActivation` /
  `Activation`), so a new plugin needs only its own package + one registration line.
  Every `@plugin(<name>)` declaration resolves against the registered names; an unknown
  name fails loudly with the registered-names list.

## Cross-cutting

- **Config:** `.env.schema` decorators (`@sensitive`, `@public`, `@type`, `@required`, `@currentEnv`,
  `@internal`, `@proxy`, `@proxyConfig`, `@placeholder`, …); env vars `_GOLOCK_ENV_KEY`, `_GOLOCK_USE_FROZEN_ENV`,
  `_GOLOCK_USE_INJECTED_ENV`, `__GOLOCK_ENV`, `_GOLOCK_REDACT_STDOUT`, `_GOLOCK_FILTER`, `GOLOCK_PROXY_CA_PEM`, `GOLOCK_PROXY_STATE_DIR`, `GOLOCK_PROXY_TUNNEL_TOKEN`.
- **Secrets:** never in the repo, logs or artifacts — redaction (▒-mask) + error scrubbing (`***`);
  encryption at rest + blob encryption (see above).
- **Observability:** no telemetry (D7); status/error messages on stderr, data on stdout.
- **Build/CI:** PR checks in [.github/workflows/test.yml](https://github.com/ripmav/golock/blob/main/.github/workflows/test.yml):
  `go fix -diff`, `gofmt -l`, `go vet`, `golangci-lint`, `govulncheck`, `go test -race -count=1`.
- **Release:** [.github/workflows/release.yml](https://github.com/ripmav/golock/blob/main/.github/workflows/release.yml)
  + [.goreleaser.yaml](https://github.com/ripmav/golock/blob/main/.goreleaser.yaml) (WP E12S4, replacing the
  hand-rolled E12S1 pipeline): a `v*` tag push runs pinned goreleaser (v2.20.7; the CI download is verified
  against goreleaser's own published `checksums.txt`), which builds six static targets
  (linux/darwin/windows × amd64/arm64; `CGO_ENABLED=0`, `-trimpath`, version injected via
  `-ldflags -X ...cli.Version={{ .Version }}` — tag `v0.1.0` renders as `0.1.0`) and publishes
  tar.gz/zip archives (`golock_<version>_<os>_<arch>`) + `checksums.txt` + an auto-changelog from
  Conventional Commits as a GitHub Release; `workflow_dispatch` runs `goreleaser release --snapshot`
  (nothing published; workflow artifacts only) — the pre-first-tag verification path.
- **Install & completion:** [install.sh](https://github.com/ripmav/golock/blob/main/install.sh) (WP E12S2; POSIX sh,
  curl-pipe): resolves the latest release via GitHub's `releases/latest` redirect (no API token), downloads the
  per-platform goreleaser archive, verifies it against the release `checksums.txt` (WP E12S4), extracts the
  binary and installs atomically and idempotently (bindir: `/usr/local/bin` when writable, else `$HOME/.local/bin`,
  `INSTALL_DIR` override); `golock complete <shell>` generates zsh/bash/fish/powershell completion scripts from the
  kong grammar model — hand-rolled, stdlib-only (kong v1.17.0 has no built-in completion; [ADR 0004](./adr/0004-cli-framework-kong.md)
  correction) — as pure functions in [internal/complete](https://github.com/ripmav/golock/tree/main/internal/complete),
  smoke-tested in CI (test.yml `completion` job).
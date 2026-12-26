# Architecture — golock

`golock` is a single static binary ([`cmd/golock`](https://github.com/ripmav/golock/tree/main/cmd/golock));
all logic runs locally through the CLI, with one local exception: the loopback-only proxy daemon
(E11S2, below; optionally `--expose`d to remote sandboxes via an authenticated WebSocket tunnel,
E11S4) that brokers credentials for child processes. Design-guiding:
**T1** ([stdlib-first](./tenets.md); the only dependencies are [kong](./adr/0004-cli-framework-kong.md)
+ [google/uuid](./adr/0006-uuid-validation.md)) and **T2** ([latest stable Go](./adr/0001-go-latest-stable.md)).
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
- **At rest** — `golock("local:…")` values: ECIES (P-256 ECDH + HKDF + AES-256-GCM, envelope `GLEN`),
  [`internal/encryption`](https://github.com/ripmav/golock/tree/main/internal/encryption) + key store
  (file backend, mode 0600) per [ADR 0005](./adr/0005-encryption-backend.md).
- **Blob** — frozen file + `__GOLOCK_ENV` blob: AES-256-GCM, symmetric key from `_GOLOCK_ENV_KEY`,
  envelope `golock:blob:v1:`, [`internal/blobcrypto`](https://github.com/ripmav/golock/tree/main/internal/blobcrypto).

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
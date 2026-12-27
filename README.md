# golock

_Also available in [Deutsch](README.de.md)._

Schema-file-driven `.env` management — validation, secrets and
multi-environment configuration in a single declarative `.env.schema`.

`golock` is a clean-room reimplementation in [Go](https://go.dev) of the
env-var tool [varlock](https://github.com/dmno-dev/varlock). Inspired by
varlock's feature set, but **without wire/format compatibility**: its own
schema format, its own envelopes, its own namespace (`GOLOCK_*`).

[![CI](https://github.com/ripmav/golock/actions/workflows/test.yml/badge.svg)](https://github.com/ripmav/golock/actions/workflows/test.yml)
[![Go](https://img.shields.io/badge/go-1.27.5-00ADD8?logo=go\&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

## Features

- **Declarative schema** — `.env.schema` with types, required/optional policy,
  defaults and decorators (`@sensitive`, `@public`, `@type`, `@required`, `@docs`, …).
- **Internationalized domains** — `@type=domain(idna)` (opt-in) converts
  Unicode labels to Punycode (IDNA2008, ADR 0007); the canonical value is the
  converted ASCII form. Plain `@type=domain` stays ASCII, value passed through
  raw.
- **Value resolution** — references (`$VAR`, `${VAR:-default}`), command expansion
  (`$(cmd)`) and the `golock()` resolver for secrets.
- **Sensitivity & redaction** — values are sensitive by default; redaction
  (▒ mask) in `--agent`, `explain` and `run`.
- **Secrets at rest** — `golock("…")` prompts interactively, encrypts and writes
  the value atomically back into the schema file: ECIES (P-256) in the file
  backend, or hardware-backed (TPM / Secure Enclave) through auto-detected
  varlock native helpers — no envelope format break.
- **Multi-environment** — `@currentEnv` + merging of multiple env sources;
  `GOLOCK_*` builtins from CI platform detection (`GOLOCK_ENV`, `GOLOCK_BRANCH`, …).
- **Frozen env** — build-time resolution as an encrypted `.golock-frozen-env`
  artifact; runtime without CLI, `.env` or resolver credentials.
- **Blob transport** — `__GOLOCK_ENV` blob (AES-256-GCM) for serverless and
  nested `run` invocations, with drift check.
- **Migration from varlock** — `golock migrate` converts an existing varlock
  project (`.env.schema` + `.env.*`) in place: encrypted values are
  re-encrypted via varlock-CLI mediation or marked for re-entry, `--dry-run`
  previews every change, and the result passes `golock load`.
- **Stdlib-first** — deliberately minimal: only `alecthomas/kong` (CLI),
  `google/uuid` (UUID validation) and `golang.org/x/net` (IDNA for the
  `domain` type, ADR 0007) as dependencies.

## Installation

**Linux / macOS — one-liner** (downloads the latest release, verifies its
SHA256 checksum, installs atomically; idempotent — re-running replaces the
binary; default bindir: `/usr/local/bin` when writable, else
`~/.local/bin`, override with `INSTALL_DIR`):

```bash
curl -fsSL https://raw.githubusercontent.com/ripmav/golock/main/install.sh | sh
```

The script is POSIX sh and prints a PATH hint when the bindir is not on
your PATH. **Windows:** download the `golock_<version>_windows_<arch>.zip`
archive from the [releases page](https://github.com/ripmav/golock/releases),
take `golock.exe` out of it and put it on your PATH (the install script is
POSIX-only by design).

From source (requires Go ≥ 1.27.5):

```bash
git clone https://github.com/ripmav/golock.git
cd golock
go build -o golock ./cmd/golock
# optionally into PATH:
sudo mv golock /usr/local/bin/
```

Once releases exist, also via `go install`:

```bash
go install github.com/ripmav/golock/cmd/golock@latest
```

## Quickstart

```bash
# 1. Onboard a directory: scans .env files and generates .env.schema
golock init

# 2. Review and adjust the schema
$EDITOR .env.schema

# 3. Load, resolve and print the values
golock load

# 4. Run a command with the variables injected
golock run -- ./myapp
```

Coming from varlock? `golock migrate --dry-run .` previews the one-time
conversion of your `.env.schema` + `.env.*` files — see
[docs/migration-from-varlock.md](docs/migration-from-varlock.md).

Example `.env.schema`:

```ini
# .env.schema

# @public — not sensitive, never redacted
APP_NAME="golock-demo"

# Default is @sensitive — redacted in --agent/explain/run
DATABASE_URL=postgres://localhost:5432/app

# Fallback with default
GOLOCK_HOME=${HOME:-/tmp}

# Command expansion at build/load time
GIT_COMMIT=$(git rev-parse HEAD)

# Prompt interactively, then write it back encrypted into the file
API_KEY=golock("Enter API key")
```

## CLI commands

| Command | Purpose |
|---|---|
| `load [<path>]` | Load the schema, resolve values, print them (`--format`, `--agent`, `--filter`, `--frozen`). |
| `run <cmd> …` | Run a command with the resolved variables injected (`--redact`, `--frozen`). |
| `printenv <key>` | Print the resolved value of a single key. |
| `explain <key>` | Explain where a key comes from and how it resolves. |
| `init` | Onboard a directory: scan `.env` files, generate `.env.schema`. |
| `generate-key [<key-id>]` | Generate a P-256 key pair and store it in the key store. |
| `list-key` | List the stored key pairs. |
| `delete-key [<key-id>]` | Delete a stored key pair (no undo). |
| `encrypt` | Encrypt a value (stdin/prompt) or a file's sensitive values in place. |
| `reveal [<path>]` | Decrypt and print a config's sensitive encrypted values. |
| `lock` | Invalidate the encryption helper's biometric session (nothing to do when no daemon runs). |
| `freeze [<path>]` | Resolve the env graph at build time + write the frozen artifact. |
| `scan [<paths> …]` | Search the project files for resolved sensitive values (exit 1 on a leak; `--staged`, `--include-ignored`; `--install-hook` installs the pre-commit hook). |
| `flatten [<path>]` | Flatten the `@import` graph structurally into one directory (`--out-dir`, `--include-local`; no value resolution). |
| `codegen [--path PATH]` | Run the codegen decorators (`@generateGoEnv`, `@generateTsTypes`, `@generatePythonEnv`, `@generateRustEnv`, `@generatePhpEnv`, `@generateJavaEnv`, `@generateCsharpEnv`, `@generatePwshEnv`) from the schema headers and write the generated files (schema definitions only; keys only in `.env` are ignored + reported). |
| `typegen` | Deprecated alias of `codegen` (warns). |
| `migrate [--dry-run] [<dir>]` | One-time conversion of a varlock project directory to the golock format (in place; encrypted values re-encrypted via varlock-CLI mediation or marked for re-entry; verification before commit). |
| `proxy run <cmd> …` | Run a command under the credential-broker proxy: the child gets placeholders instead of secrets; real values are injected only at the network boundary into verified public TLS hosts (ephemeral in-memory CA, per-host certificates; `--redact`). Records a durable session + audit log; attaches to a running daemon for the directory when one exists. `--sandbox=auto\|sandbox-exec\|docker\|podman` runs the child under an OS-level jail (availability is reported, never assumed — a missing backend is a clear error); `--expose[=ADDR]` exposes the proxy for remote sandboxes via the authenticated WebSocket tunnel; `--persist-ca` persists the CA (key + certificate, 0600) for stable trust across runs — the documented security trade-off vs the ephemeral default. |
| `proxy start [--path PATH]` | Start the background proxy daemon for a directory (durable session, audit log, standing grants; `--persist-ca`, `--expose[=ADDR]` pass through to the daemon). |
| `proxy stop [--path PATH]` | Stop the daemon (session ended, state cleaned). |
| `proxy status [--path PATH]` | Show the session/daemon status (egress, reload mode, schema fingerprint). |
| `proxy audit [--path PATH]` | Show the session audit log (coordinates + decisions, never values; `--tail`, `--json`). |
| `proxy reload [--path PATH]` | Hot reload the daemon — human terminal only (agent reloads are refused and logged); the schema fingerprint must be unchanged. |
| `proxy grant add/list/revoke` | Manage standing approval grants (lifetimes `once`/`session`/`duration`, granularity host/endpoint/request, capped by the rule's `maxDuration`). |
| `proxy schemes` | List the registered transform schemes (`hmac-sha256`, `hmac-sha512`, `http-basic`; plugin schemes via `RegisterProxyTransformScheme`). Transforms are schema-driven: `transform={scheme=…}` on a `@proxy` rule consumes the credential at the network boundary — the signature covers the final outbound request, the child only ever holds the placeholder. |
| `proxy token issue\|show` | Issue (0600, refuses silent rotation) and inspect the data-plane token that authenticates the `--expose` tunnel. The token never appears in `proxy status` and never reaches a child environment. |
| `proxy tunnel --server URL` | Run the sandbox-side tunnel forwarder: a local listener bridging child connections to an exposed proxy over the authenticated WebSocket tunnel (`--token-stdin` or `GOLOCK_PROXY_TUNNEL_TOKEN` — never a command line). |
| `cache status \| clear \| browse` | Manage the disk cache: report location/size/entries, clear the current cache key (under the store lock; `--yes` required without a terminal), or browse entries interactively (TTY). |
| `complete <shell>` | Print a shell completion script (`zsh`/`bash`/`fish`/`powershell`) generated from the CLI grammar — subcommands incl. nested groups + static flags (long + short); hidden entries excluded. |

Every command documents itself: `golock <command> --help`.

Global cache flags (every command but `cache`): `--skip-cache` skips the cache for
this invocation; `--clear-cache` clears the cache file of the current
cache key (`GOLOCK_CACHE_KEY`) before running. The
`cache(<expression>, ttl=…, key=…)` resolver caches the value of a
wrapped resolver (e.g. `cache($(cmd))` or `cache(golock(...))`): a hit
returns the cached value, a miss fetches under a per-value lock
(concurrent processes wait instead of re-fetching); `ttl=` defaults to
`forever`; `key=` pins the entry (editing the wrapped expression does
not invalidate a pinned key) — otherwise editing the expression
invalidates automatically. `cache(generateOtp(...))` is rejected —
one-time passwords are never cached. Set `GOLOCK_CACHE_KEY` (256-bit
hex) for a persistent disk cache; without it the cache is memory-only.
The `cache` command manages that disk cache: `cache status` reports the
cache location, the size and entry count of the current cache key and
the directory totals; `cache clear` removes the current key's cache
file under the store lock (a concurrent write cannot resurrect
cleared entries) and sweeps crash litter — `--yes` is required
without a terminal; a bare `golock cache` opens the interactive
browser (TTY), which lists the entries (values stay encrypted) and
deletes single ones.

## Shell completion

`golock complete <shell>` prints a completion script for zsh, bash, fish
or powershell — subcommands (incl. nested groups and aliases) and static
flags (long + short), generated from the CLI grammar. Regenerate the
script after upgrading golock.

**zsh** — place it on a directory of your `fpath` as `_golock` (requires
`compinit`):

```zsh
golock complete zsh > "${fpath[1]}/_golock"
# or source it from your .zshrc after compinit:
#   source <(golock complete zsh)
```

**bash** — source it from your `~/.bashrc`, or drop it into your
bash-completion directory:

```bash
golock complete bash >> ~/.bashrc
# or: golock complete bash > ~/.local/share/bash-completion/completions/golock
```

**fish** — drop it into your completions directory:

```fish
golock complete fish > ~/.config/fish/completions/golock.fish
```

**PowerShell** — dot-source it from your profile:

```powershell
golock complete powershell >> $PROFILE
```

## Schema format

The schema is a `.env.schema` file with `KEY=value` items, comment blocks
and decorator lines (`# @name`). Values support quotes, expansion
(`$VAR`, `${VAR:-default}`, `$(cmd)`), references and calls.

Full specification: **[docs/spec/env-spec.md](docs/spec/env-spec.md)**.

## Plugins
golock ships first-party secret-backend plugins as compiled-in contributions
(in-binary registry — [ADR 0003](docs/adr/0003-plugin-strategie.md) direction (a):
no plugin downloads, no `init()` magic). Activate a plugin in the schema with
`# @plugin(<name>)` plus its init decorator; references then resolve at load time:

- **1password** — [1Password](https://1password.com): `op(op://vault/item/field)`
  resolves through the `op` CLI — the desktop app's biometric unlock
  (`auth=app`, the default) or a service account (`auth=service-account`,
  the token travels via the `OP_SERVICE_ACCOUNT_TOKEN` env, never argv),
  with bounded per-unique-reference reads.
  Details: **[docs/plugins/onepassword.md](docs/plugins/onepassword.md)**.
- **bitwarden** — [Bitwarden](https://bitwarden.com) and Vaultwarden-compatible
  secret managers: `bitwarden(<cipher>/<field>)` resolves through the
  secrets-manager REST API (machine token, the default) or the `bw` CLI
  (`backend=cli`).
  Details: **[docs/plugins/bitwarden.md](docs/plugins/bitwarden.md)**.
- **dashlane** — [Dashlane](https://www.dashlane.com):
  `dl(dl://<identifier>[/<field>])` resolves through the official
  `dcli` CLI — a service device key (`device_key=$ITEM`, delivered via
  the CLI's documented `DASHLANE_SERVICE_DEVICE_KEYS` env mechanism,
  never argv) for CI or the interactive login, with bounded
  per-unique-reference reads. The field is optional: without it the
  whole secret resolves as JSON.
  Details: **[docs/plugins/dashlane.md](docs/plugins/dashlane.md)**.
- **keepass** — [KeePass](https://keepassxc.org) (KDBX) databases:
  `keepass(<entry-path>/<field>)` resolves through `keepassxc-cli` —
  database password (`password=$ITEM`) and/or key file
  (`keyfile=$ITEM`), the password delivered via the CLI's stdin
  mechanism (never argv), with bounded per-unique-reference reads.
  Details: **[docs/plugins/keepass.md](docs/plugins/keepass.md)**.
- **pass** — the unix [pass](https://passwordstore.org) password store:
  `pass(<entry>)` reads entries through the `pass` CLI (read-only), with
  auto-inference of the entry and bounded bulk reads.
  Details: **[docs/plugins/pass.md](docs/plugins/pass.md)**.
- **proton-pass** — [Proton Pass](https://proton.me/pass):
  `protonpass(pass://vault/item/field)` resolves through the official
  `pass-cli` — a personal access token (`token=$ITEM`, delivered via the
  CLI's documented env mechanism, never argv), with bounded
  per-unique-reference reads. The `pass://` scheme is optional sugar:
  `protonpass(vault/item/field)` works too.
  Details: **[docs/plugins/proton-pass.md](docs/plugins/proton-pass.md)**.

## Secrets & encryption

Two separate crypto schemes:

- **Local encryption (at rest)** — `golock("local:<…>")` values in the
  schema file: ECIES (P-256 ECDH + HKDF + AES-256-GCM), envelope `GLEN`,
  dispatched by a backend byte. The **file backend** (pure Go, key pairs as
  JSON mode 0600, `generate-key`/`list-key`/`delete-key`) and the
  auto-detected **hardware backend** (varlock native helpers: TPM on
  Linux/Windows, Secure Enclave on macOS) share the envelope — existing
  values stay readable, and a hardware value without its helper fails loudly
  instead of falling back silently. Helpers are user-installed (golock never
  bundles or downloads them): install them through varlock (its `install.sh` /
  npm packages place `varlock-local-encrypt` or `VarlockEnclave`), and golock
  detects them automatically from there — see
  [docs/architecture.md](docs/architecture.md#encryption-backends-hybrid-e14s1)
  for detection, helper invocations and biometric flows. Details: functional
  analysis §6.4.
- **Blob encryption** — frozen file and `__GOLOCK_ENV` blob:
  AES-256-GCM with a symmetric 256-bit key from `_GOLOCK_ENV_KEY`,
  envelope `golock:blob:v1:`. Details: functional analysis §6.3 / §7.1.

Both are clean-room formats — **no** interoperability with varlock.

## Documentation

| Document | Content |
|---|---|
| [docs/spec/env-spec.md](docs/spec/env-spec.md) | Schema format specification. |
| [docs/varlock-functional-analysis.md](docs/varlock-functional-analysis.md) | Functional analysis of the original (behavioral inspiration). |
| [docs/migration-from-varlock.md](docs/migration-from-varlock.md) | Migrating a varlock project with `golock migrate`. |
| [docs/epics.md](docs/epics.md) | Implementation plan (epics/stories). |
| [docs/adr/](docs/adr/) | Architecture decisions (ADR 0001–0007). |
| [docs/tenets.md](docs/tenets.md) | Design principles (T1 stdlib-first, T2 latest Go). |

## Development

```bash
go build ./...        # build
go test ./...         # tests (without -race; CI runs it)
go vet ./...          # static analysis
```

The version is injected at build time (the release path derives it from the
git tag, stripping the leading `v`: tag `v0.1.0` renders as `0.1.0`):

```bash
go build -ldflags "-X github.com/ripmav/golock/internal/cli.Version=0.1.0" ./cmd/golock
```

## License

[MIT](LICENSE) © 2026 Sebastian Burmester
# Epics & Stories — golock

`golock` is the Go reimplementation of the env-var tool [varlock](https://github.com/dmno-dev/varlock):
schema-file-driven `.env` management (`.env.schema` as single source of truth), with
validation/coercion, multi-environment loading, secrets (device-local encryption, redaction,
leak scanning) and `golock run`-artifacts (frozen env, injected env blob). The basis is
the [functional analysis of the original](./varlock-functional-analysis.md); design-guiding principles:
[tenets.md](./tenets.md) (T1 stdlib-first, T2 latest stable Go); open decisions:
[decisions-open.md](./decisions-open.md).

---

## Milestones

- **M1 — Core** → parse, load, resolve, validate, and output `.env.schema` — the heart of varlock (functional analysis §4, §5)
- **M2 — Secrets & Security** → sensitive values, encryption at rest, frozen env (functional analysis §6, §7.1)
- **M3 — Ecosystem features** → scan/audit, flatten/codegen, caching, proxy (functional analysis §7.2–§7.4)
- **M4 — Distribution** → a static binary, release, completion, onboarding (functional analysis §3, §9)
- **M5 — Backlog** → plugins ((a)+(b) per D4/[ADR 0003](./adr/0003-plugin-strategie.md), E10),
  hardware encryption backends (hybrid per D6/[ADR 0005](./adr/0005-encryption-backend.md), E14)
  and the conversion tool varlock → golock (E13; per D1/[ADR 0002](./adr/0002-clean-room-formate.md))

**First delivery per D3 (2026-12-19): M1+M2.** M3 epics afterwards in open priority
order; M4 (distribution) and the backlog milestone M5 (E10, E13, E14) are not
scheduled in time.

> Assumption: golock is built and released with the latest stable Go version
> (T2, [ADR 0001](./adr/0001-go-latest-stable.md)).

> Decision D1 (2026-12-19): golock is **clean-room / go-idiomatic** — its own formats,
> no varlock compatibility; see [ADR 0002](./adr/0002-clean-room-formate.md).
> Migration from varlock projects is a backlog feature ([E13](#epic-e13--migration-varlock--golock)).
> The varlock names/file names mentioned in the epics are placeholders; final name: **`golock`**
> (D8 confirmed 2026-12-19, see Cross-cutting).

---

## Milestone 1 — Core

### Epic E1 — env-spec Parser
**Why:** Nothing without a parser — the `.env.schema` file format is the foundation; the original parser (`@env-spec/parser`) is TypeScript and has to be redone in Go.

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E1S1** Parse file structure | the core parser for ConfigItems, comments, decorator lines, dividers, blank lines, and the document header | the own spec defines the disputed points itself (key characters, divider variants, `looks-like-call` fallback, `${FOO:-$BAR}` handling — discrepancy points from functional analysis §4.11 as design input, per [ADR 0002](./adr/0002-clean-room-formate.md)); golden tests for every node type; errors with line/column (CRLF remapping); indented comment lines = error; header rules (all blocks before the first item) | in progress ([PR #2](https://github.com/ripmav/golock/pull/2)) |
| **E1S2** Parse values | value forms: unquoted/quoted (three styles)/multiline (`"""`, triple backticks), auto-coercion (JS-compatible: `true`/`false`, number round-trip, safe integer) — object/array literals + function calls see E1S6 | table tests per rule from functional analysis §4.3; `null` is not coerced; `'`-quotes do not expand; auto-coercion edge cases (`.5`, `-0`, `1.50`, `1e5`, `01`) stay strings | in progress ([PR #4](https://github.com/ripmav/golock/pull/4)) |
| **E1S3** Parse decorators | `@name`, `@name=value`, `@func(args)`, repeatability (bare calls accumulate), attachment to items (preComments/postComment, blank line/divider breaks off), header assignment for root decorators | tests per decorator form; name validation (`[a-zA-Z][a-zA-Z0-9_]*`, otherwise warning); multiple `@docs(...)` accumulate; per functional analysis §4.2 | in progress ([PR #5](https://github.com/ripmav/golock/pull/5)) |
| **E1S4** Implement expansion | `$VAR`, `${VAR}`, `:-default`/`-default`, `$(cmd)`, `\$`-escaping → expression AST (Ref/Concat/Fallback/Exec); no expansion in single-quoted strings | tests per transform from functional analysis §4.8; the known defect `${FOO:-$BAR}` is **parsed correctly clean-room** (single-pass AST instead of varlock's 3-pass — the defect is not replicated; see WP E1S4 deviation 1) | in progress ([PR #6](https://github.com/ripmav/golock/pull/6)) |
| **E1S5** Specification suite | fully cover the own format specification (grammar + semantics) | own spec as documentation (`docs/spec/`); golden test suite covering all grammar/value/decorator rules (incl. E1S6) as well as all edge cases documented in functional analysis §4 (as behavior inspiration, **no** compatibility claim per [ADR 0002](./adr/0002-clean-room-formate.md)); suite green in CI. *Scope note: E1S5 = core (spec `docs/spec/env-spec.md` 10 chapters + 8 goldens + multiline literals via `scanLiteral`; bug-fix round: document-killer regression single-line `#`, `\#` escape, error message); caught up after E3S6 (skipped in the stack); `Config.Items` sorting + E1S2 backslash unescape are separate follow-ups.* | in progress ([PR #20](https://github.com/ripmav/golock/pull/20)) |
| **E1S6** Parse object/array literals + function calls | the value forms from §4.3 that go beyond simple values: `{key=value, …}`/`[v1, v2, …]` (nestable, trailing comma allowed, fallback to string for non-parseable literals) and function calls (positional + named, mixed) as AST nodes — resolution only in E2 | tests per literal/call rule from §4.3 (single-line); function calls are critical path for the M2 resolvers (`exec()`, `golock()`, `keychain()`); the E1S5 suite covers these rules as well. *Scope note: multiline literals (across lines + `#` comments) deferred as `shortcut:` → E1S5/follow-up* | in progress ([PR #7](https://github.com/ripmav/golock/pull/7)) |

### Epic E2 — Load-Pipeline
**Why:** Loading is the second core: file detection, precedence, imports, resolution, coercion, validation — the behavioral heart of varlock (functional analysis §5).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E2S1** Data-source detection & auto-load | find directory/file sources and load them in the right order (`.env.schema` → `.env` → `.env.local` → resolve currentEnv → `.env.<env>` → `.env.<env>.local` → imports) | tests per step + file classification (`schema`/`sample`/`example`/`default`/`local`/`override`/values, env qualifier); order per functional analysis §5.2. *Scope note: E2S1 delivers basic auto-load (`.env.schema` → `.env` → `.env.local` + precedence); currentEnv (`.env.<env>`, E2S3) + imports (E2S2) are hooks* | in progress ([PR #8](https://github.com/ripmav/golock/pull/8)) |
| **E2S2** Imports | `@import()` for files and directories (trailing `/`), `pick`/`omit` (selector language), `enabled=`, `allowMissing=`, precedence (later import < importing file), cycle detection, diamond dedup | tests per semantic from functional analysis §5.7; error messages with import chain on cycles. *Scope note: simple pick/omit key lists + `enabled=`-literal/truthy; full selector language (follow-up thread), `enabled=`-expr (E2S4), currentEnv two-pass (E2S3) deferred.* | in progress ([PR #9](https://github.com/ripmav/golock/pull/9)) |
| **E2S3** Current-env | `@currentEnv=$FLAG` (early-resolve, propagation through imports), `--env` as fallback, built-in `$GOLOCK_ENV`-auto-detect (CI platform detection) | tests: flag from schema/import, override by process.env, `--env` gets overridden, error if the flag is defined nowhere; platform-detection parts per functional analysis §4.9. *Scope note: resolve priority process.env > flag item > GOLOCK_ENV auto-detect; full §4.9 priority chain, `.env.schema` boundary + warning (E2S6) and env unload are follow-ups.* | in progress ([PR #10](https://github.com/ripmav/golock/pull/10)) |
| **E2S4** Resolution engine | topological resolution over the dep graph (values + decorator deps), base resolvers (`ref`, `concat`, `exec`, `fallback` + utilities `ifs`, `eq`, `if`, `not`, `and`, `or`, `isEmpty`, `regex`, `forEnv`, `remap`, `domainFromUrl`, `jsonKey`), random generators (`crypto/rand`), `generateOtp` (TOTP), process.env override as the top level | tests per resolver incl. short-circuit on `and`/`or`; cycle errors (`findGraphCycles`); `exec` trailing newline trimmed; exit-code propagation. *Scope note: E2S4 = core (engine + base resolvers `ref`/`concat`/`exec`/`fallback` + process.env override + recursion cap); utility resolvers + random generators + generateOtp + named-arg disambiguation as follow-up (additive into the registry schema).* | in progress ([PR #11](https://github.com/ripmav/golock/pull/11)) |
| **E2S5** Types: coercion + validation | all 17 builtin data types with options (string, number, boolean, url, domain, enum, email, port, ip, semver, isoDate, timeZone, uuid, md5, duration, array, record) incl. dynamic type options | table tests per type from functional analysis §4.4; error per element/entry on array/record; empty values skip validation; URL/regex semantics per §4.12 (RE2 limit documented). *Scope note: E2S5 = core (type system + 10 common scalar types + simple options; `string` not trimmed per §4.4, `number` rejects NaN/Inf); specialized scalar types (semver/isoDate/timeZone/md5/duration) + composite (array/record) + full dynamic options as follow-up.* | in progress ([PR #12](https://github.com/ripmav/golock/pull/12)) |
| **E2S6** Error model | SchemaErrors, ValidationErrors, CoercionErrors, ResolutionErrors, warnings; scrubbing sensitive values out of error messages; `json-full` delivers errors in JSON at exit 1 | tests per error class with location; sensitive values never appear in error messages/output (T: functional analysis §6.2). *Scope note: E2S6 = error model (error classes + scrubbing in `internal/errs`, additive; cause chain recursively scrubbed); wiring of the existing packages deferred (WP item 3, incremental follow-up); `json-full` output is E3S2 domain.* | in progress ([PR #13](https://github.com/ripmav/golock/pull/13)) |

### Epic E3 — Core-CLI
**Why:** No CLI, no tool: `load`/`run`/`printenv`/`explain` + filter language are the visible surface of M1 (functional analysis §3).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E3S1** CLI skeleton | command registry with strict flags, `--help`/`--version`, consistent exit codes (errors → stderr, exit 1); framework: kong ([ADR 0004](./adr/0004-cli-framework-kong.md)) | tests: unknown flag/subcommand → error; `golock` without argument → hint; registry structure allows lazy command registration. *Scope note: E3S1 = CLI skeleton (kong v1.17.0, lazy registry, exit codes, `App.Run` panic-free via safeRun+parse-convert); E3S2 forward-compat (kong `checkMissingChildren` kills the missing-command hint for registered commands) is an E3S2 follow-up.* | in progress ([PR #14](https://github.com/ripmav/golock/pull/14)) |
| **E3S2** `load` | all output formats (`pretty`, `json`, `env`, `shell`, `json-full`), `--agent` (redacted), `--compact`, `--show-all`, `--include-internal`, `--summary-*`, `--defer-boot-required`; env-format quoting rules, shell-format export lines | golden tests per format incl. quoting escaping (`'`, `"`, `\n`, `\$`), undefined→`KEY=` in the env format, skip in the shell format; `--agent` redaction per §6.2. *Scope note: E3S2 = core (`load` command + `env`/`json` formats + `--agent` redaction via errs.Scrubber + forward-compat root-run marker); `pretty`/`shell`/`json-full` + extra flags + typeconv integration are follow-ups; §6.2 mask → E4S2; backslash round-trip → E1S2.* | in progress ([PR #15](https://github.com/ripmav/golock/pull/15)) |
| **E3S3** `run` | start a child process with injected variables; injection modes (`all`/`vars`/`blob`), `--filter`/`--include-internal` strip keys also from ambient env, signal forwarding, exit-code propagation (128+N), redaction pipe for stdout/stderr | subprocess tests: exit codes, signal forwarding, redaction on pipe vs. TTY; `__GOLOCK_RUN=1` set; filter-excluded keys not in the child. *Scope note: E3S3 = core (`run` + child process + all-mode env injection + exit-code propagation 128+N + redaction pipe + `__GOLOCK_RUN=1`); vars/blob modes, real signal forwarding, --filter/--include-internal (E3S5), TTY redaction, stdin, timeout deferred; chunk-bound redaction limitation documented (follow-up).* | in progress ([PR #16](https://github.com/ripmav/golock/pull/16)) |
| **E3S4** `printenv` + `explain` | resolve/output a single value with transitive deps; explain all definitions/sources/overrides + the final value (sensitive redacted) | tests: exactly one of the sources (`<VAR>` vs. `--template`), `--escape json`, unknown key → error; explain shows the source chain. *Scope note: E3S4 built as printenv/explain with `--path`/`--env` + trace reconstruction (variant (b), `resolve` untouched) + override note before resolution. **Not scoped (follow-up from epic row):** `--template`, `--escape json`, sensitive redaction in explain.* | in progress ([PR #17](https://github.com/ripmav/golock/pull/17)) |
| **E3S5** Filter language | selectors (keys/globs `*`/`?`, `!negation`, `@sensitive`/`@required`/`@dynamic`, `#tag`), union-minus-negation semantics, filter scopes resolution+validation, `_GOLOCK_FILTER` fallback, `@internal` rules | tests per selector combination per functional analysis §3.3; filter without match → warning + success; decorator selectors match computed state. *Scope note: E3S5 = core (selector parsing keys/globs/negation/decorators/#tag + union-minus-negation + filter-scoped resolution + `--filter` on `load`; package `internal/filter` reusable); `_GOLOCK_FILTER` fallback, `@internal` rules, E2S2 pick/omit integration, --filter on run/printenv/explain + transitive ref deps are follow-ups.* | in progress ([PR #18](https://github.com/ripmav/golock/pull/18)) |
| **E3S6** `init` | interactive onboarding: scan `.env` files, generate `.env.schema` (from `.env.example`/`.env.sample`), `--agent` = non-interactive deterministic | tests: generated schema validates itself (E2S5); `--agent` runnable without TTY; existing files are not overwritten. *Scope note: E3S6 = core (scan + `.env.schema` generation from `.env.example`/`.env.sample` via `envspec.InferType` + `--agent` non-interactive + no-overwrite/idempotent); bug-fix round (4 bugs: duplicate-key warning, empty-example guard, stat+isdir scan, real key count); interactive prompt flows, schema editing, `.env` generation are follow-ups.* | in progress ([PR #19](https://github.com/ripmav/golock/pull/19)) |

---

## Milestone 2 — Secrets & Security

### Epic E4 — Sensitivity & Redaction
**Why:** The security core of varlock: sensitive values are detected, redacted, and never leaked (functional analysis §6.1–§6.2).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E4S1** Sensitivity model | determination order (explicit → type default → `@defaultSensitive`/`inferFromPrefix` → true), `@sensitive` option object (`enabled`, `preventLeaks`, `redact`, `allowShortValue`), `@public`, `@internal`, plausibility rules (short values, booleans/numbers, currentEnv item) | tests per determination path; errors vs. warnings per functional analysis §6.1; `@internal` exclusion rules (blob, types, ambient env) | in progress. *Scope note: E4S1 = package `internal/sensitivity` (`Determine`/`CheckPlausibility`/`Analyze`); data-type default deliberately NO-OP/extension point (clean-room, follow-up); `golock()`/`keychain()`-imply-sensitive skipped (D9 open), `@proxy`-managed = M3; wiring in `--agent`/redaction + `@internal` exclusion in blob/ambient env = E4S2/E4S3/E6.* |
| **E4S2** Redaction | mask (first 2 characters + `▒`), non-string → `[REDACTED]`; apply to `--agent`, `explain`, error scrubbing | tests: no output/output route contains a full sensitive value; `reveal` remains a conscious exception | in progress. *Scope note: E4S2 = ▒ mask as `sensitivity.Mask` + wiring in `--agent`/`explain`/error scrubbing (resolve error paths); E4S1 model consumed (default-sensitive, `redact`/`allowShortValue`). **Decision (explicit):** error scrubbing keeps `***` (full removal — safe for logs/CI), ▒ only for output routes. run-stream redaction was an E3S3 stopgap (`***`, decorator presence) — replaced in E4S3 by stream redaction with the ▒ mask (see E4S3); `printenv` stdout = plaintext route like `reveal` (deliberate); `reveal` (E5S4) not implemented.* |
| **E4S3** Stream redaction on `run` | per-stream auto (TTY through, pipe/redirect scrubbed), chunk holdback, split warning, drain after child exit; `_GOLOCK_REDACT_STDOUT` override, flags to force/disable | tests: secret value does not appear in piped stdout; TTY stays raw; env override works; flags override | in progress. *Scope note: E4S3 = new package `internal/streamredact` (holdback 100ms + secret-prefix retention, drain max 2s, split warning) + wiring in `run` (`--redact=auto\|force\|off`, `_GOLOCK_REDACT_STDOUT` for stdout, D9 naming); secrets from the E4S1 model (`collectMaskedSecrets`), E3S3 stopgap (`decoratedSecrets`+`***`) removed. **Decision (explicit):** the run stream uses the ▒ mask (output route like E4S2), not `***` — risk: 2-character prefix + length in captured logs/CI; short values (`<ShortValueLen`) are fully masked. TTY detection = ModeCharDevice approximation (fail-safe: pipes/files/unknown → scrubbed).* |

### Epic E5 — Local Encryption (at rest)
**Why:** encrypt/decrypt `golock("local:…")` values in gitignored files — the device-local
encryption of the original, wire-compatible (functional analysis §6.4).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E5S1** Encryption crypto | own envelope format for values at rest; proven algorithms (e.g. ECDH key agreement + AES-256-GCM) as design inspiration | round-trip tests encrypt/decrypt; unit tests per payload component; **no** varlock wire compatibility ([ADR 0002](./adr/0002-clean-room-formate.md)); native helper interop only via their CLI protocol, if raw crypto operations are possible there (backlog: E14S1 per [ADR 0005](./adr/0005-encryption-backend.md)). *Scope note: E5S1 = pure crypto + own envelope in `internal/encryption` (ECIES: P-256 ECDH + HKDF-SHA256 + AES-256-GCM, all stdlib; envelope magic `GLEN`, backend byte for later hardware backends per [ADR 0005](./adr/0005-encryption-backend.md)); key storage (E5S2), resolver (E5S3), CLI (E5S4), hardware backends (E14) follow.* | in progress (branch `feat/e5s1-encryption`) |
| **E5S2** Key management (file backend) | P-256 keypairs as JSON under the XDG config dir (mode 0600), key ID `golock-default`, list/delete-key, `generate-key` (256-bit hex, `--plain`) | tests: file permissions 0600, paths `$XDG_CONFIG_HOME`/fallbacks, round-trip encrypt/decrypt, `--plain` output | *Scope note: E5S2 = key storage in `internal/encryption` (`Store`, `ConfigDir`; own JSON format clean-room per [ADR 0002](./adr/0002-clean-room-formate.md), keys under `$XDG_CONFIG_HOME/golock/keys/<keyID>.json` mode 0600, **no** varlock legacy path per D8) + CLI `generate-key`/`list-key`/`delete-key` (kong). Deviations: key ID **`golock-default`** instead of `varlock-default` (D9); "256-bit hex" = P-256 private scalar (256 bits = 32 bytes = 64 hex characters), `--plain` prints it as hex on stdout (the epics named varlock's key model). Resolver wiring (decrypt on load) stays E5S3.* | in progress (branch `feat/e5s2-keymgmt`) |
| **E5S3** `golock()` resolver + write-back | decrypt on load; `golock(prompt)` → prompt → encrypt → write-back into the source file (round-trip preserving decorators/comments) | tests: batch prompts (prompts before decrypts), cancellation aborts the batch, write-back preserves the file structure (updater semantics) | *Scope note: E5S3 = `golock()` value resolver in `internal/resolve` (`lock.go`/`writeback.go`, opt-in via `WithLock`; expr calls dispatch by function name over the open registry). Deviations/decisions: resolver name **`golock()`** instead of `varlock()` (D9); envelope as **base64** in `golock("local:<base64>")` (E5S1 had delegated text encoding to E5S3); prompts must be quoted (parser rule §4.3: unquoted args without spaces); write-back line-oriented (structure/decorators/post-comments preserved, atomic temp+rename) and **deferred** — commit only when the entire batch is resolved, hence clean abort on prompt cancellation without partial write-back; prompts interleave with decrypts in topological order (no upfront prompt collect — shortcut, batch cancellation stays correct). `internal/sensitivity` as the E4S1 seed (implicit sensitivity: golock() values; `@sensitive`/`@public`; redaction wired). CLI wiring (load/run/prompt streams) stays E5S4.* | in progress (branch `feat/e5s3-resolver`) |
| **E5S4** `encrypt`/`reveal`/`lock` | `encrypt` (stdin/prompt, `--key`, `--file` batch in-place), `reveal` (only sensitive, picker/clipboard), `lock` (session invalidation) | tests: `--key`+`--file` together → error; reveal refuses non-sensitive keys; stdout = ciphertext only, status on stderr | in progress (branch `feat/e5s4-cli`). *Scope note: E5S4 = CLI commands `encrypt`/`reveal`/`lock` in `internal/cli/commands` + test helper `testing/cryptotest` (temp key stores, `golock()` value fixtures, canned prompter, CLI runner). Decisions: stdout ciphertext = **base64** of the E5S1 envelope (text encoding like `golock("local:…")`, E5S3 — pipe/terminal safe); `--file` = batch in-place for **sensitive** plain literal values (E4S1 model: `@public`/`@sensitive=false` are skipped), line-oriented/atomic/idempotent via `resolve.ApplyValueEdits`, expressions/multi-line/empty values are preserved with a warning; reveal = **fail-closed** (refuses the entire output if encrypted values belong to explicitly non-sensitive items — an encrypted `@public` item is a misconfiguration state), plaintext values ignored (there is load/printenv for that). `lock` = documented **no-op**: the file backend (ADR 0005) is one-shot (no daemon/session cache — every command reads the key file fresh), real session invalidation comes with the cache/hardware backend (E14/backlog); `lock` is the forward-compat hook point. Picker/clipboard = follow-up (no external deps; T1/stdlib-first → stdout). E5S3 handoff done: `golock()` resolver wired into load/run (`WithLock`, prompts on stderr).* |

> Hardware backends (TPM, secure enclave, biometrics) are backlog per D6/[ADR 0005](./adr/0005-encryption-backend.md):
> epic [E14](#epic-e14--hardware-encryption-backends-backlog).

### Epic E6 — Blobs & Frozen Env
**Why:** ship build/deploy-time resolution along as an artifact, runtime without secret
credentials — the frozen-env and blob concept (functional analysis §6.3, §7.1).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E6S1** Blob crypto | own encrypted blob envelope (AES-256-GCM) + own key env var (naming follows D8) | round-trip tests; key validation; **no** varlock compatibility ([ADR 0002](./adr/0002-clean-room-formate.md)) | in progress (branch `feat/e6s1-blobcrypto`). *Scope note: E6S1 = new package `internal/blobcrypto` (stdlib-only, T1): AES-256-GCM with 12-byte random nonce + 16-byte auth tag; envelope `"golock:blob:v1:" + base64(iv‖ciphertext‖tag)` (text format, inspired by functional analysis §6.3, but own magic per [ADR 0002](./adr/0002-clean-room-formate.md)); the magic prefix is additionally bound as GCM AAD (clean-room hardening vs. §6.3 — prefix tampering fails two ways). Key = 256-bit symmetric, 64 hex characters, from `_GOLOCK_ENV_KEY` (D9); **no** alias without `_` (decision, deviation from §6.3: golock controls its own launch environments, env names with a leading underscore are valid on all target platforms — risk: if later shells/CI strip `_`-names, an explicit alias would need retrofitting). `Generate()` = 32 random bytes as hex (helper, independent of the P-256 `generate-key` from E5S2). Tests: deterministic via `testing/cryptotest` (golden envelope pins the wire format), tamper/wrong-key/malformed cases, key validation, FuzzDecrypt. Wiring (freeze/frozen/`__GOLOCK_ENV`) stays E6S2–E6S4.* |
| **E6S2** `freeze` | resolve the graph at build time + serialize (`.golock-frozen-env`, JSON graph, mode 0600, temp+rename), encryption mandatory except `--allow-plaintext`, `--out -` for blob transport, boot keys (`@dynamic=boot`) recording + restriction checks | tests: file mode/atomicity, fail-fast without key, boot-key violations as schema errors, summary on stderr with `--out -` | in progress (branch `feat/e6s2-freeze`). *Scope note: E6S2 = new package `internal/freeze` (document type + run pipeline + boot inspection + atomic `WriteFile`) + CLI command `freeze` in `internal/cli/commands`. File **`.golock-frozen-env`** (D9 naming), JSON graph (`blobFormatVersion`, `golockVersion`, `basePath`, `sources[]` with `contentHash` = `sha256:<hex>`, `absentSourcePaths`, `settings.currentEnv`, `config{key:{value,isSensitive,isDynamic,source,type,boot}}`, `frozen:true`), mode 0600 via temp+rename (atomic, temp cleanup on error). Encryption mandatory via the E6S1 `blobcrypto` (`_GOLOCK_ENV_KEY`); **fail-fast before** load/resolve (no prompt/write-back side products on a missing key); `--allow-plaintext` = key-less schema path WITH warning (a valid key always wins over the plaintext path). `--out -` = envelope+newline on stdout, summary on stderr. Boot keys: `boot={type,typeArgs,required}` — type from `@type` (default `string`; must be builtin and non-composite in the typeconv registry — composite set = extension point), required from `@required` (bare/`=true`/`=false`; clean-room decision, no varlock wire), restriction checks (no reference to boot keys from any items incl. self-reference/fallback; no `@internal`; the currentEnv flag or an item with the `@currentEnv` decorator cannot be a boot key) as `errs.SchemaError`, collected and **before** resolution. `basePath` = data-source directory (for a file source, its dir); `sources[]` relative to it; `absentSourcePaths` = considered but missing candidates (base files + current-env files; dir sources only). The `golock()` resolver is wired like load/run (`WithLock`): values are decrypted at build time (runtime needs no credentials). Resolve errors go through the §6.2 secret-scrubbing route (raw values). *Out of scope / follow-ups:* frozen loading (`_GOLOCK_USE_FROZEN_ENV`, boot override) = E6S3; blob transport consumption/drift check = E6S4; non-boot `@dynamic` values are only recorded as `isDynamic` (runtime semantics open); no type coercion/validation of the values at freeze time (typeconv wiring like in load is a follow-up); sensitivity plausibility diagnostics are not enforced (only `isSensitive` recorded).* |
| **E6S3** Frozen loading | `load`/`run --frozen [path]`, `_GOLOCK_USE_FROZEN_ENV` semantics (unset/`1`/path), hard error on a missing/wrongly encrypted file (never fallback), boot-key override + validation against freeze metadata, reject resolution flags | tests per activation form; `_GOLOCK_FILTER`+frozen → error; frozen wins over runtime env; cleared keys | in progress (branch `feat/e6s3-frozen-loading`). *Scope note: E6S3 = frozen loading via `freeze.Read`/`freeze.Apply` (new `internal/freeze/read.go`) + CLI wiring `internal/cli/commands/frozen.go` + modifications to `load.go`/`run.go`. Activation: `--frozen [path]` (kong `MapperValue` with optional value — `--frozen`, `--frozen=PATH`, `--frozen PATH`; the space form eats the next plain token, so for `run` with a directly following child command use the `=PATH` form) or `_GOLOCK_USE_FROZEN_ENV` (unset/empty/`0`/`false` → never; `1`/`true` case-insensitive → default path `.golock-frozen-env`; otherwise path value; the flag wins over the env var). Hard errors without runtime fallback: missing file, missing/invalid key or wrong decrypt key (`_GOLOCK_ENV_KEY`), tampering, malformed JSON, missing `frozen` marker, `blobFormatVersion` ≠ 1 (fail-closed per the E6S2 contract). Plaintext artifact (freeze `--allow-plaintext`) loads WITH warning (no varlock-style plaintext-approval env var — clean-room, outside the epic scope). Boot keys: the process.env value (set, even empty) overrides the recorded default; the effective value is validated against `boot.type`/`boot.required` (typeconv; empty values skip the type check per §4.4; required+empty → error; recorded defaults are also type-checked — fail-closed, since the freeze does no type coercion); values stay raw (validation without rewriting). Resolution flags rejected on frozen: data source (load positional PATH, `run --path`), `--filter`, `--env` (the current env was chosen at freeze time) and a set `_GOLOCK_FILTER` (the filter feature itself stays an E3S5 follow-up; E6S3 uses it only as a frozen guard). Frozen wins over runtime env: no process.env level for non-boot keys (the resolve engine is fully bypassed in the frozen path); on `run` the frozen values override the ambient keys of the child env (including empty frozen values — "cleared keys"). Redaction/scrubbing via a synthetic `load.Config` from the document (`isSensitive` pins as `@sensitive`/`@public` decorators); boot-validation errors go through the §6.2 `***`-scrubbing route. Tests: activation forms (flag/env var, default/explicit path, never forms), hard errors per class, flag rejections (load+run), boot override/validation/scrubbing, frozen-wins-over-runtime-env, cleared keys, agent redaction, stream redaction, exit-code propagation, E6S2→E6S3 round-trip. *Out of scope / follow-ups:* `__GOLOCK_ENV` blob injection + drift check via `contentHash` = E6S4; `_GOLOCK_FILTER` feature = E3S5 follow-up; non-boot `@dynamic` values unchanged (E6S2 out of scope).* |
| **E6S4** `__GOLOCK_ENV` blob | blob injection on nested `run` calls (reuse instead of re-resolution), provenance/drift check via contentHash, `@encryptInjectedEnv` + `@injectUndefinedAsEmpty` honored | tests: nested run without re-resolution on an identical graph, re-resolution on drift, strips interned/filtered keys | in progress (branch `feat/e6s4-env-blob`). *Scope note: E6S4 = `__GOLOCK_ENV` blob transport (D9 naming, §7.1 alternative transport): generation stays `freeze --out -` (envelope on stdout, E6S2); consumption in `run` via `_GOLOCK_USE_INJECTED_ENV=1` + `__GOLOCK_ENV=<envelope>` + `_GOLOCK_ENV_KEY` (new `internal/cli/commands/injected.go`). A nested run with an identical data source REUSES the blob document via the same frozen runtime path as E6S3 (`freeze.ParsePayload` + `freeze.Apply`/boot override, synthetic config, redaction) — no re-resolution; drift (source content hash changed/removed, new `.env*` file, absent candidate appeared, `--env` mismatch, different base path, degraded freeze without hash) → re-resolution via the normal load+resolve pipeline (warning on stderr). Structural errors of the blob (missing/plaintext/wrong key/tampering/format) stay HARD (E6S3 policy); drift is not an error. `freeze.CheckDrift` (new `internal/freeze/drift.go`) is a pure file comparison (no parse/resolve); `.env.sample`/`.env.example` are not provenance; unknown `.env*` files → conservatively drift. **Strip interned/filtered keys:** `@internal` items (E4S1) and reserved `__GOLOCK_`/`_GOLOCK_`-prefix keys are stripped from the frozen document (each with a warning; file and blob route), `--filter` stays an E3S5 follow-up. **Size limits** (§7.1 "128 KB/4 KB", clean-room interpretation, flagged): the blob transport (`--out -`) is ALWAYS encrypted (no plaintext blob; `@encryptInjectedEnv` supplanted — encryption is mandatory, not opt-in); the 128 KB envelope cap + 4 KB single-value cap apply only to the blob transport (file route unlimited); error messages name key+size, never values. `@injectUndefinedAsEmpty` is covered by the frozen semantics (recorded empty values are injected as "" — E6S3 "cleared keys"; keys without an entry in the graph are not injected). Tests: `internal/freeze` (drift cases, stripping), CLI (`internal/cli/commands/injected_test.go`: reuse without resolution — the broken-ref fixture proves the omission, drift → new values/-errors, hard errors, activation forms, boot override, redaction of sensitive blob values, key requirement + size limits of the blob transport). *Out of scope / follow-ups:* injection in `load` = follow-up (`run` first); a real nested-run E2E (child starts the golock binary) not tested in-process; the drift check re-resolves conservatively when the effect of an unknown env situation is unclear (no schema parse in the check); non-boot `@dynamic` values unchanged (E6S2 out of scope).* |

---

## Milestone 3 — Ecosystem Features

### Epic E7 — Scan & Audit
**Why:** leak prevention is varlock's AI-safety promise (functional analysis §7.4).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E7S1** `scan` | search all resolved sensitive string values as substrings in project files; file selection via `git ls-files` (default), `--staged`, `--include-ignored`, explicit paths/globs; exit 0/1 | tests: leak → exit 1 with file:line:column + redacted line; gitignore respected; binary skip (null byte); unencrypted frozen files flagged by name | in progress (Branch `feat/e7s1-scan`). *Scope note: E7S1 = command `scan` in `internal/cli/commands/scan.go` (registry wiring in `cmd/golock/main.go`). Search set via the existing pipeline (`load` → `resolve` → `sensitivity.Analyze`, E4S1 model): `Result.Sensitive` is taken (not `Redacts()` — the search set is the leak set, the mask is the output rule) with a non-empty value; a composite-shaped value (detected via `sensitivity.Mask` == `[REDACTED]`, the `{…}`/`[…]` heuristic is not duplicated) stays in the search set and is searched fully masked — every resolved value is a string and substring-searchable, a silent drop would read real leaks as clean. File selection: default `git ls-files --cached --others --exclude-standard -z`; `--staged` = `git diff --cached --name-only --diff-filter=ACMR --relative -z` (interpretation: "files staged for the commit", precedent is the E7S2 hook; `--relative` keeps paths cwd-relative like `git ls-files`); `--include-ignored` = default ∪ `… --ignored …` (two calls, because git understands `--ignored` restrictively); explicit PATH args (file/dir recursive, `.git` excluded/glob) bypass all filters (§7.4) and are mutually exclusive to the selection flags; git failure is a hard error (no silent walk fallback — without git, "gitignore respected" would not be satisfiable). Report per line (leftmost occurrence decides key+column): `file:line:column: KEY: <redacted line>` on stdout, summary on stderr; redaction via the existing E4S2 route (`scrubMasked` + `sensitivity.Mask`, ▒-mask) — deliberately also for `@sensitive(redact=false)`, because a leak report lands in logs/CI; raw values appear in no output route. Long lines are capped to a 200-rune window around the hit, lines > 4 MiB are dropped after the cap. Binary skip: NUL byte in the first 8 KiB (only the probe read, git/grep heuristic). Unencrypted `.golock-frozen-env` files are flagged **by name** (only the first 64 bytes checked against the envelope magic, content is never printed); the flag is exit-code-neutral (exit 1 = leak; `--allow-plaintext` freeze without secrets is legit after E6S2), a secret in a plaintext artifact is additionally reported as a (redacted) leak via the normal search. Exit 0/1 via `cli.ExitError`. `scan` is read-only: the `golock()` resolver is decrypt-capable, but wired prompt-free without prompt/write-back. *Out of scope / follow-ups:* `--install-hook` (E7S2) and `audit` (E7S3) are separate stories; data source is fixed cwd (no `--path`/`--env` flags — the positional slots belong to file selection); entropy detector instead of pure substring search (deliberate §7.4 fidelity); a composite value still makes resolution fail (E2S4/E2S5 follow-up); composite-shaped values via the env layers are tested via the CLI since fix round 1.* |
| **E7S2** Git hook installation | `scan --install-hook` writes/appends `.git/hooks/pre-commit`, respects `core.hooksPath`/worktrees, detects husky/lefthook (→ instructions instead of writing) | tests: hook idempotency, existing-hook detection, package-manager prefix | open |
| **E7S3** `audit` | scan source code for env-var references (regex per language ecosystem), diff against schema keys (missing/unused), `@auditIgnore*` decorators + `--ignore`, fixed skip dirs | tests: per reference form (process.env.X, os.getenv, …), execution plumbing excluded, `@auditExtraPatterns` (first capture group = key) | open |

### Epic E8 — Flatten & Codegen
**Why:** `flatten` makes import graphs build-ready (Docker); codegen delivers typed
access modules — the Go emitter is doubly relevant for golock (functional analysis §7.6, §5.6 of the Scout-B report).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E8S1** `flatten` | flatten the `@import` graph structurally into an out dir (no value resolution, no plugin execution), rewrite paths, skip `.local` files (except `--include-local`), plugin pinning | tests: output layout, import rewriting, missing files → warning, gitignoring hints | open |
| **E8S2** Codegen framework + Go emitter | codegen decorator infrastructure (`@generateGoEnv`: `Env` struct, `Load()`, `SensitiveKeys` map, `path`/`auto`/`filter` args) + `golock codegen` command | golden tests for generated Go code; determinism (schema definitions only); keys only in `.env` → ignored + reported; the generated module reads the own env blob (contract per [ADR 0002](./adr/0002-clean-room-formate.md), naming follows D8) | open |
| **E8S3** More emitters | `@generateTsTypes`, `@generatePythonEnv`, `@generateRustEnv`, `@generatePhpEnv`, `@generateJavaEnv`, `@generateCsharpEnv`, `@generatePwshEnv` + `typegen` deprecated alias | golden tests per emitter against varlock reference output (D1); `@generateTypes` alias warning | open |

### Epic E9 — Caching
**Why:** secret backend calls (1Password, cloud…) are slow; the cache makes repeat
runs fast and prevents biometric prompt stampedes (functional analysis §7.3).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E9S1** Cache store | disk store (JSON per encryption key, envelope `{k,v,c,e}`), value encryption, TTL parsing (`ms\|s\|m\|h\|d\|w`, `forever`), modes `auto`/`memory`/`disk`/`disabled` + auto policy, `--skip-cache`/`--clear-cache` | tests: TTL expiry (lazy delete), key rotation invalidates, `0` TTL rejected, file modes/paths | in progress (branch `feat/e9s1-cache`). *Scope note: E9S1 = new package `internal/cache` (stdlib-only, T1): disk store, one JSON file per cache key (`$XDG_CONFIG_HOME/golock/cache/<keyID>.json`, `$HOME/.config/golock/cache` fallback — same XDG rules as `encryption.ConfigDir`, duplicated to keep the packages independent; file 0600, dir 0700, atomic temp+rename), envelope `{k,v,c,e}` per entry (k = plaintext cache key, v = base64(nonce‖ciphertext‖GCM tag) of the JSON value, c/e = RFC 3339 Nano UTC) inside a `{version, key_id, entries}` file. **Decision — encryption tie-in:** symmetric AES-256-GCM under `GOLOCK_CACHE_KEY` (256-bit hex, D9, no leading underscore; §7.3 names the symmetric cache-key model), HKDF-SHA256 domain separation (salt `golock-cache-v1`) from `_GOLOCK_ENV_KEY`; NOT the E5 ECIES key pairs (the cache needs a per-entry GCM AAD and a cheap rotatable symmetric key) and `internal/blobcrypto` stays untouched (its envelope fixes the AAD magic). **Swap protection:** per-entry AAD binds domain prefix + keyID + entry key — swapped/planted ciphertexts fail authentication (lazy delete); key id = hex(sha256(`golock-cache-key-id-v1`‖key))[:16]. **TTL:** new `cache.ParseTTL` (checked: no existing duration parser — E2S5/typeconv has none): `ms\|s\|m\|h\|d\|w` + long forms (case-insensitive), bare number = ms, `forever` ≈ 100 years (`ForeverTTL`), `0` rejected (`ErrZeroTTL`), negative/malformed/overflowing rejected, fuzz-tested. **Modes:** `auto`/`memory`/`disk`/`disabled`; auto policy = disk when a native backend exists and not CI (golock: NO native backend until E14/[ADR 0005](./adr/0005-encryption-backend.md) — `nativeBackend()` false, branch unreachable today; CI = `CI` env `1`/`true`), else disk when `GOLOCK_CACHE_KEY` is set (set-but-invalid fails loudly, never a silent memory downgrade), else memory; explicit `disk` requires a valid key. **Flags:** `commands.CacheFlags` embedded in every command's args (kong flattens embedded structs); `--clear-cache` removes the current key's cache file at command start (no key → warning + continue; a full scoped clear is E9S3's `cache clear`), `--skip-cache` parsed/recorded now, effective once the E9S2 resolver consults the cache (`Options.SkipCache` → disabled store, tested). **Invalidation:** lazy TTL delete on read (persisted; last entry gone → file removed), key rotation → new keyID → old file neither found nor readable (planted file → hard error via the file-identity check). *Out of scope / follow-ups:* `cache()` resolver + per-value locking/stampede prevention = E9S2; `cache` command (`status`, `clear --plugin`) = E9S3; auto-invalidation on a changed expression = E9S2.* |
| **E9S2** `cache()` resolver + locking | `cache(fn, ttl=…, key=…)`, auto-invalidation on a changed expression, per-value locks against stampede (atomic mkdir, owner JSON, liveness, stale reclaim, fail-open) | tests: a second concurrent process waits instead of fetching; a custom key bypasses auto-inval; `cache(generateOtp(…))` → error | open |
| **E9S3** `cache` command | `status` (location, size, entries), `clear --plugin <name> --yes` (without TTY `--yes` mandatory), interactive browser in the TTY | tests: status output, clear scope, TTY behavior | open |

### Epic E11 — Proxy (Credential Broker)
**Why:** AI agents/untrusted children should never see secrets — the proxy injects real
values only at the network boundary (functional analysis §7.2). The largest single block
of M3; comes after M1+M2 (D3, 2026-12-19).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E11S1** Proxy core | MITM proxy with an ephemeral in-memory CA + per-host certificates, rules engine (attached/detached, `domain`/`path`/`method`/`block`), substitution in header/path/query/body, injection only on verified public-TLS hosts | tests: a matched request gets the real value, unmatched → placeholder/403 (egress modes); never-substitute header list; HTTP/1.1-only on matched hosts | open |
| **E11S2** Sessions, audit, approvals | durable session records, daemon attach per directory, audit log per session (never values), approval flow (`once`/`session`/`duration`, fail-closed provider), standing grants | tests: audit log content, approval lifetimes, grant granularity (host/endpoint/request), agent reload refused + logged | open |
| **E11S3** Transforms | `hmac-sha256`, `hmac-sha512`, `http-basic`; the transform credential is consumed (signature over the final outbound request); plugin scheme registry (`aws-sigv4` later) | tests: the child cannot produce a valid request with a consumed credential; SigV4 flow against a fake endpoint | open |
| **E11S4** Sandboxing + tunnel | `--sandbox` (sandbox-exec jail or docker/podman `--internal` + forwarder), `--expose` + WebSocket tunnel + data-plane token, `--persist-ca`, child wiring (PROXY/CA env vars) | tests: jail regex/net isolation, token never in status/env, tunnel roundtrip; sandbox availability is reported, not assumed | open |

---

## Milestone 4 — Distribution

### Epic E12 — Build, Release, Onboarding Remainder
**Why:** golock is a single-binary tool; release, installation, and completion make it
a usable product (functional analysis §3, §9).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E12S1** Release pipeline | a statically compiled binary per platform/architecture (linux/darwin/windows × amd64/arm64), versioning via `--version`, reproducible build; final binary/project name per D8 | release artifacts with SHA256SUMS; `--version` prints a consistent ID; cross-compile in CI green | open |
| **E12S2** Installation + shell completion | install script (curl-pipe equivalent), `complete <shell>` for zsh/bash/fish/powershell (subcommands + static flags); completion via the kong built-in ([ADR 0004](./adr/0004-cli-framework-kong.md)) | completion scripts for all four shells generated and smoke-tested in CI; install script idempotent | open |
| **E12S3** Finish platform detection | `GOLOCK_*` builtins (ENV, IS_CI, BRANCH, PR_NUMBER, COMMIT_SHA, PLATFORM, BUILD_URL, REPO, OS) for all recognized CI platforms + test runtime detection | tests per platform fixture (env vars); branch inference rules per functional analysis §4.9; local fallback `development` | open |

---

## Milestone 5 — Backlog

### Epic E10 — Plugins (Backlog)
**Why:** plugins bring the secret backends (1Password, Vault, AWS, …) into play.
D4 (2026-12-19, [ADR 0003](./adr/0003-plugin-strategie.md)): **no plugin system for
now**; until then, `exec()` is the universal resolver for CLI backends.
Backlog direction: **(a) in-binary registry first, then (b) subprocess protocol**.

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E10S1** Contrib model | in-process registry for root/item decorators, data types, resolver functions, codegen generators, proxy transforms; two-phase resolver (`process`/`resolve`) + `addDep`; scoped plugin cache (`getOrSet`) | tests with a test plugin per contrib type; name conflict → error (no shadowing); `standardVars` warning | open |
| **E10S2** Plugin declaration + init lifecycle | root decorator that references the compiled registry (e.g. `@plugin(1password)`), init decorators with instances per `id` (least-privilege segmentation), sensitive inputs as item references | tests: double declaration, init with `forEnv(...)`, reference handoff instead of an inline secret; unknown name → error | open |
| **E10S3** First-party plugins (subset) | the plugins built into the original / the most critical ones as compiled Go implementations (final list at plugin start; candidates: kubernetes read-only, hashicorp-vault, aws-secrets, 1password) | per plugin: resolver tests against a fake/CLI mock, `cacheTtl` support, error types; backend access without SDK deep dives (REST/CLI first, T1) | open |
| **E10S4** Subprocess plugin protocol (optional, after E10S1–S3) | if a third-party ecosystem is desired: the plugin as its own binary, JSON-RPC over stdin/stdout per the process/resolve schema | protocol spec + contract tests; documented as an extension of (a), no npm-style download/cache | open |

### Epic E13 — Migration varlock → golock
**Why:** golock is clean-room ([ADR 0002](./adr/0002-clean-room-formate.md)); users of
existing varlock projects need an exit. User instruction 2026-12-19:
"put a migration tool in the backlog".

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E13S1** Migration tool varlock → golock | convert an existing varlock project (`.env.schema`, `.env.*`) into the golock format | reads varlock formats read-only (one-time tool, no permanent compatibility); encrypted `varlock("local:…")` values are re-encrypted via mediation (varlock CLI/helper) or marked for re-entry; the generated project passes `golock load`; dry-run mode; migration docs | open |

### Epic E14 — Hardware Encryption Backends (Backlog)
**Why:** D6 (2026-12-19, [ADR 0005](./adr/0005-encryption-backend.md)): start with a pure-Go
file backend; hybridize later with native helpers (TPM, secure enclave, biometrics).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E14S1** Hybrid backends (native helpers) | integrate varlock's Rust/Swift helper binaries (Linux/Windows TPM, macOS secure enclave) as auto-detect encryption backends **on top of** the file backend | the envelope carries a backend identifier (no format break from hybridization, see [ADR 0005](./adr/0005-encryption-backend.md)); daemon client mocked in tests; backend auto-detect with file fallback; biometric flows documented | open |

### Epic E15 — Internationalized Domains (IDNA, Backlog)
**Why:** From [PR #12](https://github.com/ripmav/golock/pull/12) (CR3, 2026-12-20):
`golang.org/x/net/idna` was deliberately not adopted for the `domain` type — the M1 spec
does not require internationalized domains, it would be another third-party dependency
(T1, [ADR 0004](./adr/0004-cli-framework-kong.md)), and `ToASCII` normalizes/rewrites
values instead of only validating. If internationalized domains are actually desired,
add them here later behind an explicit opt-in.

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E15S1** IDNA support for the `domain` type | internationalized domains (Unicode → Punycode) in the `domain` type, behind an explicit opt-in (default stays ASCII, the value is passed through raw) | `golang.org/x/net/idna` justified as a T1 exception via ADR; the IDNA profile decision (IDNA2003 vs. 2008) recorded in the spec; opt-in flag; tests for opt-in + default | open |

---

## Cross-cutting

- **CI gate:** every PR passes the `go-precommit` checklist (gofmt/`go fix`, vet, golangci-lint
  latest, govulncheck, tests with `-race`); latest stable Go per T2/[ADR 0001](./adr/0001-go-latest-stable.md).
- **Behavior reference:** varlock is MIT-licensed; its documentation and smoke tests serve as
  inspiration for edge cases and behavior — **not** as format compatibility
  ([ADR 0002](./adr/0002-clean-room-formate.md)).
- **Paths:** XDG config directory (`$XDG_CONFIG_HOME/golock` or `~/.config/golock`);
  no varlock legacy paths (D1/[ADR 0002](./adr/0002-clean-room-formate.md)).
- **Naming (D8, 2026-12-19):** project/binary name `golock`; Go module `github.com/ripmav/golock`
  (repo created, SHA-256); config directory
  `~/.config/golock` (XDG); reserved env vars per the original pattern `GOLOCK_*` /
  `_GOLOCK_*` / `__GOLOCK_*` (D9 correction 2026-12-21: `GOLOCK` with a single L — the previous
  `GOLLOCK` was a typo; M1 code `VARLOCK_*` → `GOLOCK_*`); artifact file names (frozen file, blob) renewed per
  [ADR 0002](./adr/0002-clean-room-formate.md).
- **Docs:** every story keeps [varlock-functional-analysis.md](./varlock-functional-analysis.md)
  and its acceptance criteria up to date; after the first code, `docs/architecture.md` will be
  created (po-skill: architecture.md describes the current state).

## Out of scope

(for now — movable per D3/D7)

- JS framework integrations (Next.js, Vite, Astro, …) and `varlock/auto-load` equivalents —
  Go projects use the codegen emitter (E8S2) directly.
- VS Code extension, docs website, docs MCP server, prompt builder.
- Telemetry — decided (D7, 2026-12-19): **none**; add later as a standalone story if needed
  (privacy reference of the original: functional analysis §7.7).
- OIDC workload identity flow (plugin auth via OIDC) — after M3, when the plugin ecosystem arrives.
- macOS keychain integration (`keychain()` resolver, `keychain` command) — depends on E14
  (hybrid backends, D6/[ADR 0005](./adr/0005-encryption-backend.md)).
- Docker image, mise/direnv integration, GitHub Action.
- npm-style distribution of third-party plugins (`install-plugin`, tarball cache) — D4: no
  plugins for now; direction (a)+(b) as backlog in E10
  ([ADR 0003](./adr/0003-plugin-strategie.md)).

## Open questions

See [`decisions-open.md`](./decisions-open.md).
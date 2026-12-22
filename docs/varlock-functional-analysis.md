# Functional analysis: varlock

> Analysis of the original [github.com/dmno-dev/varlock](https://github.com/dmno-dev/varlock)
> as the basis for the Go reimplementation **golock**.
>
> As of: 2026-12-19 · analyzed version: varlock `1.26.0` (default-branch state on the
> analysis day) · original language: TypeScript (Node ≥ 22.3 / Bun ≥ 1.3.3) · license: MIT
>
> Note: all source paths cited in the running text (`packages/…`, `src/…`) refer to the
> original repo [github.com/dmno-dev/varlock](https://github.com/dmno-dev/varlock) (branch
> `main`), not to this repo.

---

## 1. What is varlock?

Varlock is a universal tool for **configuration, secrets and environment variables**, built
on the [@env-spec](https://github.com/dmno-dev/env-spec) specification — a DSL that extends
the usual `.env` syntax with structured metadata (`@decorator` comments à la JSDoc plus
function calls for values). Core ideas:

- **`.env.schema` as single source of truth** — replaces `.env.example`: names, types,
  validation rules and descriptions of the variables are versioned and shared across the
  team and AI, without ever containing real secret values.
- **Schema-driven resolution** — a varlock-enabled loader reads schema + value files
  (`.env`, `.env.local`, `.env.<env>` …), merges them with the process environment,
  expands references, resolves values via plugins/encryption/external sources and applies
  coercion + validation.
- **AI-safe** — agents read schema context instead of secrets; `varlock scan` detects
  leaked secrets in AI-generated code.
- **Language-independent** — although itself written in TypeScript, usable for every
  ecosystem (drop-in integrations for JS/TS, Python, Go, Rust, Java, PHP, C#, PowerShell
  …; for everything else `varlock run -- <cmd>`).

## 2. Source base and monorepo architecture

The original is a Bun/TypeScript monorepo (Turborepo). Packages under `packages/`:

| Package | Purpose |
|---|---|
| `varlock` | main CLI (v1.26.0, **zero runtime dependencies**), entry `bin/cli.js` |
| `env-spec-parser` | parser/resolver for the @env-spec file format (parsing only, no loading) |
| `plugins/` | 18 secret-backend plugins (1Password, AWS, Azure, GCP, Vault, Infisical, Kubernetes, …) |
| `integrations/` | drop-in integrations per language/framework |
| `encryption-binary-rust`, `encryption-binary-swift` | natively encrypted encryption helpers (hardware-backed keys) |
| `native-helpers` | native helpers (incl. keychain access) |
| `varlock-github-action` | GitHub Action |
| `varlock-docs-mcp` | MCP server for varlock docs |
| `vscode-plugin` | VS Code extension (schema support) |
| `varlock-website` | docs website (varlock.dev, Astro/Starlight) |
| `utils`, `tsconfig`, `ci-env-info` | internal tooling stuff |

Important source areas in the main package `packages/varlock/src/`:

- `cli/` — command registry (`cli-executable.ts`, framework: **gunshi**, strict) and a
  file pair (`*.command-spec.ts` + `*.command.ts`) per command
- `env-graph/lib/` — core of the load pipeline: `loader.ts` (entry/cache mode),
  `data-source.ts` (file detection, auto-load, imports, precedence), `env-graph.ts`
  (resolution, serialization), `config-item.ts` (decorator precedence, coercion,
  validation)
- `lib/` — `load-graph.ts`, `flatten.ts`, `frozen-env-file.ts`, `build-frozen-env.ts`,
  `injected-env-reuse.ts`, `local-encrypt/` (ECIES + backends), `cache/`, `audit.ts`, …
- `runtime/` — Node runtime integration (auto-load, console/Response patching, crypto)

## 3. CLI surface

### 3.1 Command inventory

Registered commands: `init, load, run, printenv, encrypt, lock, reveal, explain, flatten,
freeze, help, telemetry, scan, audit, codegen, typegen, install-plugin, generate-key,
cache, keychain, proxy`.

- **Non-existent:** `doctor`, `login`, `plugin` (files only, not registered);
  **there is no `decrypt`** — decryption happens automatically at load time, the plaintext
  view is `reveal`.
- Groups per docs: Load/Run (`load`, `run`, `printenv`, `explain`), Project (`init`,
  `scan`, `install-plugin`, `flatten`, `telemetry`, `help`), Encryption (`encrypt`,
  `reveal`, `lock`, `audit`, `generate-key`), Cache/Codegen (`cache`, `codegen`), Proxy
  (`proxy`).

Global error behavior: CLI/env errors → formatted message on stderr, exit 1; unknown
subcommands are rejected (strict); `--version` prints the version ID.

### 3.2 Common options

- `--path` / `-p` `<path>`: entry point (`.env` file or directory), repeatable, later
  paths win. For `scan`/`audit`: schema entry point.
- `--env <env>`: environment fallback (**overridden** by `@currentEnv` in the schema).
- `--clear-cache` / `--skip-cache`: cache behavior per invocation.
- `--filter` (for `load`/`run`): item filter (see 3.3).
- Configuration via the `varlock` key in `package.json` (`loadPath`, `filter`, cwd only) —
  Node-specific, to be replaced by flags/env vars in Go (§ 8).

### 3.3 Filter language

`--filter`, `pick`/`omit` on `@import()` and `filter=` on codegen decorators share a
selector language: key names/globs (`STRIPE_*`, `?`), negation (`!selector`), decorator
selectors (`@sensitive`, `@required`, `@dynamic`), tag selectors (`#tagname`, via
`@tag(tag)`). Semantics: **union** of all non-negated selectors **minus** the union of all
negated; no intersections. The filter **also applies to resolution and validation**: only
selected items (plus transitive dependencies) are resolved; resolvers of non-selected items
never run. `@internal` items stay hidden (exceptions: `pretty` output shows them, `--agent`
shows them redacted, `json-full`/`run` only with `--include-internal`). Fallback order:
env var `_VARLOCK_FILTER`, then `package.json` `varlock.filter` (only with `loadPath`).
Filters that match nothing → warning on stderr, success with empty output.

### 3.4 Commands in detail

| Command | Purpose | Most important options/behavior |
|---|---|---|
| `load` | load schema, validate, resolve values, print | `--format pretty\|json\|env\|shell\|json-full` (default pretty), `--agent` (redacted, implies JSON), `--compact`, `--show-all`, `--include-internal` (json-full), `--defer-boot-required`, `--frozen [path]`, `--filter`, `--env`, `--path` (repeatable), `--summary-stderr`, `--summary-file`, cache flags. With `--frozen`/`_VARLOCK_USE_FROZEN_ENV`: no schema/`.env` reading, `--path/--filter/cache flags` rejected. `json-full` writes JSON (incl. `errors`) to stdout, then exit 1 |
| `run` | start a child process with injected, resolved variables | `varlock run -- <cmd>` (error without `--`). `--redact-stdout/--no-redact-stdout` (per-stream auto: TTY passes through, pipe/redirect → redaction), `--inject all\|vars\|blob`, `--frozen`, `--include-internal`, `--filter`, `--path`, cache flags. Reuse: `__VARLOCK_ENV` blob or frozen file → no re-resolution. Signal forwarding (SIGTERM/INT/HUP/QUIT), exit-code propagation (signal death → 128+N), optional SIGKILL escalation |
| `printenv` | resolve and print a single value | `varlock printenv <VAR>`; resolves only the item + transitive deps. `--template/-t` (+`--escape json`), `--path`, cache flags |
| `explain` | shows all definitions/sources/overrides + final value of a key | `varlock explain <VAR>`; sensitive values redacted; `--env`, `--path` |
| `encrypt` | device-local encryption at rest | interactive hidden prompt or stdin; `--key KEY` (prints a `KEY=varlock("local:…")` line), `--file` (batch: encrypt `@sensitive` items with plaintext in place), `--key-id` (hidden, default `varlock-default`). `--key`+`--file` together → error |
| `reveal` | show plaintext of `@sensitive` items **only** | without arg: interactive picker; alternate screen, key blurs; `--copy` (clipboard, auto-clear 10 s); non-sensitive keys → error (pointer to `printenv`) |
| `lock` | invalidate the encryption daemon's biometric session cache | without a biometric backend: message + exit 0 |
| `scan` | leak scanning: searches for plaintext occurrences of resolved `@sensitive` values in files | targets: paths/globs (bypass git filtering) or default: non-gitignored files in cwd; `--staged`, `--include-ignored`, `--install-hook` (husky/lefthook/`.git/hooks`), `--path`. Exit 0 clean / 1 leak |
| `audit` | code-vs-schema drift: regex scan (`process.env.X`, `os.getenv` …) against schema keys | "Missing in schema" / "Unused in schema"; execution plumbing (`PATH`, `HOME`, `npm_*`) exempt; `--ignore` repeatable; fixed file-extension list, >1 MB skipped, `.git`/`node_modules`/… always skipped. Exit 0 sync / 1 drift |
| `flatten` | structurally flatten `@import` graphs into one directory | **no** value resolution, no plugin execution; `--out-dir` (default `.env-flat`), `--include-local`, `--vendor-plugins`; files outside are mirrored under `.env-imports/`, import paths rewritten; gitignore the artifact |
| `freeze` | resolve the graph at build/deploy time + serialize as artifact | `--out/-o` (default `.varlock-frozen-env`, `-` = stdout), `--allow-plaintext`, cache flags, `--path` (repeatable); no `--filter`; exit error if `_VARLOCK_ENV_KEY` unset without `--allow-plaintext` |
| `cache` | manage the disk cache | `status` (location, size, entries), `clear --plugin <name> --yes` (`--yes` required without TTY); without subcommand: interactive browser (TTY) |
| `codegen` | run codegen decorators (`@generateTsTypes`, `@generateGoEnv`, `@generatePythonEnv`, … + plugin generators) | schema definitions only (deterministic); keys that exist only in `.env`/`.env.local` are ignored + reported; `--path` |
| `typegen` | deprecated alias of `codegen` | warns |
| `init` | interactive onboarding | scans `.env` files, generates `.env.schema` (from `.env.example`/`.env.sample`), installs varlock as a dependency; `--agent` = non-interactive, deterministic defaults |
| `keychain` | macOS-only: keychain management for sensitive values | `list`, `fix-access`, `set`, `import` (migrates plaintexts into the keychain); `--write-to`, `--force` |
| `generate-key` | generate a 256-bit key as 64 hex chars | `--plain` = key only on stdout (for pipes, e.g. `vercel env add`) |
| `install-plugin` | load an npm plugin into the local plugin cache | `<name@version>`, exact version required |
| `telemetry` | enable/disable telemetry | writes `$XDG_CONFIG_HOME/varlock/config.json`; opt-out via `VARLOCK_TELEMETRY_DISABLED`, `DO_NOT_TRACK` |
| `help` | alias for `--help` | `varlock <sub> --help` for details |
| `proxy` | secret proxy with sessions, rules, sandboxing | subcommands: `run`, `start`, `rules`, `env`, `token`, `status`, `audit`, `reload`, `stop`, `prune`; bind flags `--port`, `--cert-dir`, `--persist-ca`, `--expose`, `--url`+`--token`, `--sandbox[=docker\|podman]` (details § 7.2) |

## 4. Schema language (.env.schema / @env-spec)

Architectural principle of the original: **parser and loader are strictly separated**
(`@env-spec/parser` only produces a typed node tree + expansion; all functions `ref`,
`exec`, … are only parsed by the parser, never executed). Resolution, validation, coercion
and codegen live in the varlock loader. For golock this means: our own parser
implementation (hand parser or generator) + our own semantics layer.

### 4.1 File format

A file is a sequence of exactly four node types: **ConfigItem**, **Divider**,
**CommentBlock**, **BlankLine**.

- **Config item:** `KEY=value` — key, optional value, optional preceding comments,
  optional post-value comment. An `export` prefix (`export KEY=…`) is tolerated (foreign
  `.env` files stay readable).
- **Keys:** docs: start `[a-zA-Z_]`, then `[a-zA-Z0-9_]`. The grammar is more permissive
  (also allows `.` and `-` after the first character) → to be fixed for golock: strict
  validation loader-side (open question, see `decisions-open.md`).
- **Comments:** introduced with `#`; own lines or post-value (`FOO=val # comment`). A
  comment **line** must **not be indented** (syntax error); items may be indented. A
  comment line whose content starts with `@` is a **decorator line** (multiple decorators
  per line allowed). Normal comment lines become the item description (for codegen),
  except lines that look like commented-out items (`# KEY=value`).
- **Attachment:** comment lines directly above an item become its `preComments`; the
  post-value comment goes to `postComment`. **A blank line or divider breaks the
  attachment.**
- **Document header:** all comment blocks before the first config item form the header —
  **root decorators** apply there. Blank lines/dividers do not interrupt header
  collection; only a config item ends it.
- **Divider:** comment starting with `---` or `===` (`# ---`, `# ===`); everything after
  is ignored. Dividers end comment blocks and break the attachment to the next item;
  conventional end of the header.
- **Line endings/encoding:** `\n` and `\r\n` equivalent (CRLF is normalized, error
  positions remapped to the original text); implicitly UTF-8.

### 4.2 Decorator syntax

- Forms: `@name` (≙ `@name=true`), `@name=value` (single use), `@func(args)` (bare
  function call, repeatable, arguments accumulate — e.g. multiple `@docs(...)`).
- The value can be: a function call (`@type=string(minLength=3)`), an object literal
  (`@sensitive={preventLeaks=false}`), an array literal, a quoted/unquoted string.
- Decorator values undergo **expansion** (like item values).
- Unquoted decorator values may not contain spaces, no `#`, no newline.
- Decorator name: grammar permissive, strict validation downstream
  (`[a-zA-Z][a-zA-Z0-9_]*`, otherwise a warning).

### 4.3 Value rules (apply to item values, decorator values, function arguments)

**Unquoted (item value):** leading/trailing whitespace is trimmed; empty after trim →
`undefined` (`ITEM=`). **Auto-coercion:** exactly `true`/`false` → boolean; numbers only
when round-trip safe (`String(num) === original`), no leading zeros, no exponent
notation, no `+`, no hex, safe-integer limit — otherwise string (`.5`, `-0`, `1.50`,
`1e5`, `01` stay strings). `null` is deliberately **not** coerced. If it can be parsed as
a function call, otherwise string. May not contain `#`, but may contain spaces. A value
that looks like a function call but does not parse (e.g. `fn(foo bar)`) is, per the docs,
an **error**, not a string.

**Quoted (all contexts):** always string; styles `'`, `"`, backtick interchangeable;
escaped matching quote ok. Escape semantics: `\<quote>` → quote (all styles); `\$` → `$`
and `\n` → newline **only** for `"` and backtick. **Single-quoted: no expansion, no
`\$`-unescape.** No raw newlines in single-line quoted strings.

**Unquoted (decorator value):** as above, plus no spaces allowed.
**Unquoted (function argument):** may contain `#`, but not ` `, `,`, `)`, newline —
arguments with spaces must be quoted.

**Multi-line values** (item values only): `'…'`, `"…"` (multi-line), `"""…"""`,
``` ```…``` ``` (triple backticks recommended). Expansion applies (except for `'`).

**Object/array literals:** `{key=value, …}` (keys = identifiers, **`=` not `:`**),
`[v1, v2, …]`; nestable; as an item value they imply the type (`record`/`array`);
unparseable `{`/`[` values fall back to string. Trailing comma allowed. Multi-line with
`#` comments (item context: real newlines; decorator context: `#` per continuation
line).

### 4.4 Data types (`@type`)

Pipeline: raw value → **coercion** → **validation**. All types except `string` trim before
validation; whitespace-only counts as empty. **Empty values skip type validation entirely**
(only `@required`/`@optional` decide). Default without `@type`: inference where possible
(static `123`→number, `true`→boolean; `eq()`→boolean; `concat()`→string), otherwise
`string`; quotes force string. **Dynamic type options** allowed
(`minLength=if(eq($APP_ENV, production), 32, 8)`); the whole type can be dynamic
(`@type=if(…, url, string)`), but generated types must not vary per environment.

| Type | Options (selection) | Specialties |
|---|---|---|
| `string` (default) | `minLength`, `maxLength`, `isLength`, `startsWith`, `endsWith`, `matches` (RegExp via `regex()`), `trim`, `toUpperCase`, `toLowerCase`, `allowEmpty` | whitespace is kept by default |
| `number` | `min`, `max` (inclusive), `coerceToMinMaxRange` (clamping), `isDivisibleBy`, `isInt`, `precision` | string→number; precision rounding |
| `boolean` | — | true: `t/true/yes/on/1` (also as string); false: `f/false/no/off/0`; otherwise invalid |
| `url` | `prependHttps`, `allowedProtocols` (default http/https, `*`=all), `allowNoHost`, `allowedDomains`, `noTrailingSlash`, `matches` | whitespace/control chars rejected; host checks (backslash, percent-encoded host, IPv4 shorthand, hyphen labels); checks are currently warnings, in the next major errors |
| `domain` | `allowWildcard`, `allowSingleLabel`, `allowIp`, `allowIpV6`, `normalize`, `matches` | bare hostname, no protocol/port/path |
| `enum` | members: positional values or `$REF` arrays | the only type where **no** member is invalid (schema error); coercion of the members |
| `email` | `normalize`, `allowedDomains` | — |
| `port` | `min` (default 0), `max` (default 65535) | integer 0–65535 |
| `ip` | `version` (4\|6), `normalize` | IPv6 accepts IPv4-mapped |
| `semver` | — | RFC semver |
| `isoDate` | — | ISO 8601, optional time + ms |
| `timeZone` | — | IANA zone, case-sensitive; Go: `time.LoadLocation`/embedded tzdata |
| `uuid` | `version` (1–8) | RFC 9562, incl. NIL/MAX |
| `md5` | — | 32 hex; normalized to lowercase |
| `duration` | `output` (ms\|seconds\|minutes\|hours\|days\|weeks), `min`/`max` | human strings (`1h`, `30m`, `500ms`, `2days`) or bare number = ms; same parser as `cache(ttl=…)` |
| `array` | element type (1st positional arg, nestable), `separator` (default `,`), `format` (`separator`\|`json`), `minLength` (**default 1**), `maxLength`, `isLength`, `unique` | 3 input forms: literal, separator-joined string, JSON array; **error per element**; empty input → `undefined` (never an empty array; `[]` only with `minLength=0`) |
| `record` | value type (1st positional arg), `keyType`, `entriesMinLength` (**default 1**), `entriesMaxLength`, `entriesIsLength` | JSON object strings ok; **error per entry** |
| `simpleObject` | — | deprecated alias of `record` |

Plugins can register their own data types (npm-specific, for Go see § 9).
### 4.5 Builtin functions

The parser parses functions, never executes them. Semantics live in the loader. Mandatory
for every spec tool are the four **expansion functions** `ref`/`concat`/`exec`/`fallback`.

**Core:**

| Function | Behavior |
|---|---|
| `ref(ITEM)` | ≙ `${ITEM}`/`$ITEM` — reference to another item |
| `concat(…)` | concatenates to string; nested `concat` args are flattened during expansion recursion |
| `exec(cmd)` | ≙ `$(cmd)` — subprocess, output trimmed; child env = resolved + ambient |
| `fallback(a, b, …)` | first value ≠ undefined and ≠ `""`; otherwise undefined |
| `remap(value, match, result, …, default)` | (match, result) pairs; odd remainder arg = trailing default; match value: string, `undefined` or `regex()`; no match + no default → original value |

**Utilities:** `ifs()` (cond/value pairs, first truthy, otherwise default/undefined),
`regex(pattern, flags)` (flags `d g i m s u v y`; pattern **without** surrounding slashes;
deprecated: blind `/re/` strings), `forEnv(a, b, …)` (bool, whether the current env is in
the list; requires `@currentEnv`), `eq(a,b)`, `if(cond, a, b)`, `not()` (falsy = `false`,
`""`, `0`, `undefined`), `and()`/`or()` (≥2 args, **short-circuit** for function calls,
but references are still resolved), `isEmpty()`, `domainFromUrl()` (extract host, lowercase
+ Punycode, inferred type `domain`; unparseable → resolution error), `jsonKey(src,
"db.host")` (dot path; exact top-level key with a dot in the name takes precedence;
object/array result → JSON text; invalid JSON/missing path = error with available keys).

**Random generators** (cryptographically secure → Go: `crypto/rand`): `randomNum()`
(integer default; 1 arg = 0…max incl., 2 args = min…max incl.; `precision=N` → float),
`randomUuid()` (v4), `randomHex(n)` (default n = chars, `bytes=true` → bytes),
`randomString(n)` (default 16, `A-Za-z0-9`, `charset=`).

**`generateOtp()`** (TOTP): shared secret (Base32 or complete `otpauth://` URI); options
`digits` (6–10, default 6), `period` (default 30 s), `algorithm` (SHA1|SHA256|SHA512,
default SHA1), `encoding` (base32|hex|ascii); URI parameters are used, explicit options
override; **`cache(generateOtp(...))` = error**.

**`cache()`**: 1st arg = resolver to cache; `ttl=D` (default `forever`; duration strings
`ms/s/m/h/d/w`, bare number = ms); `key=S` (explicit key); auto-invalidation when the
wrapped expression changes.

**Encryption:** `varlock("local:<payload>")` (decrypt at rest), `varlock(prompt)`
(interactive prompt → encrypt → **write-back into the source file**), `keychain(…)`
(macOS only, Swift daemon).

**Plugin resolvers** (`op(...)`, `awsSecret(...)`, `vaultSecret(...)` etc.) come from
plugins — npm ecosystem, for Go a separate concept (§ 7.5, § 9).

### 4.6 Item decorators

Per-item defaults inherit from root defaults (`@defaultRequired`, `@defaultSensitive`,
`@defaultDynamic`).

| Decorator | Semantics |
|---|---|
| `@required` / `@optional` | required fails on `undefined` **or** empty string; dynamic via `forEnv()`/`eq()` |
| `@sensitive` | redacts output (`▒`), leak detection; **options object:** `enabled`, `preventLeaks`, `redact`, `allowShortValue`. Plausibility check: short values, booleans/numbers, currentEnv item, secrets in public values are reported |
| `@public` | ≙ `@sensitive=false` |
| `@internal` | varlock-internal only: resolved/referencable, but excluded from injected env vars, blob, generated types, integrations; `run` also strips internal items from the ambient env |
| `@dynamic` / `@static` | runtime instead of build-time resolution; **`@dynamic=boot`**: values bound per instance at process start (only relevant under `freeze`; restrictions see 4.9) |
| `@type` | see 4.4 |
| `@example` | example value for tooling |
| `@docs(url)` / `@docs(desc, url)` | docs URL for generated types; repeatable |
| `@tag(name, …)` | tags for `--filter`, `pick`/`omit`, codegen `filter=`; repeatable; invalid name = schema error |
| `@icon` | Iconify ID for generated types |
| `@deprecated` | bool or message; marking only (CLI strike-through, JSDoc) |
| `@auditIgnore` | suppresses "unused in schema" for this item |
| `@placeholder` | explicit placeholder for the credential proxy |
| `@proxy` | route the item value through the credential proxy (child sees only a placeholder); **implies `@sensitive`**; function form: `domain`, `path`, `method`, `block`, `approval`, `keys`, `substituteIn`, `rules`, `transform`; value form: `passthrough`\|`omit` |
| `@docsUrl` | deprecated → `@docs(url)` |

### 4.7 Root decorators (in the header)

Important: **built-in defaults without a decorator are `@defaultRequired=true` and
`@defaultSensitive=true`** — but `varlock init` writes `@defaultRequired=infer` and
`@defaultSensitive=false`.

**Environments & defaults:**

| Decorator | Semantics |
|---|---|
| `@currentEnv=$FLAG` | environment flag; must be a simple reference to an item (own file or via `@import`); controls `.env.<env>` loading + `forEnv()`; **overrides `--env`**; only in `.env.schema` |
| `@envFlag` | deprecated → `@currentEnv=$X` |
| `@defaultRequired` | `true` (default when absent) / `false` / `"infer"` (items with a value in the same file are required). **Per file** |
| `@defaultSensitive` | `true` (default) / `false` / `inferFromPrefix(PUBLIC_)`. Per file |
| `@defaultDynamic` | `inferFromSensitive` (default) / `true` / `false`; `boot` as default invalid |
| `@disable` | `true` ⇒ file is not loaded; typically with `forEnv()` |

**Schema composition:**

| Decorator | Semantics |
|---|---|
| `@import(path, …)` | repeatable; file or directory (trailing `/`); `~` = home; `enabled=<expr>`, `allowMissing`, `pick`/`omit` (selector language, intersection across import chains); local definition wins |
| `@setValuesBulk(dataResolver, …)` | inject bulk values from an external source (`opLoadEnvironment(...)`, `exec(...)`) as definitions; `format` `json`/`env` (auto-detect via leading `{`), `createMissing` (default false, not in generated types), `enabled`, `pick`/`omit`; precedence: process.env > higher files > bulk > schema defaults |
| `@plugin(identifier)` | loads a plugin (npm package); registers decorators, resolvers, types, generators |

**Loading & runtime protection:**

| Decorator | Semantics |
|---|---|
| `@cache` | `auto`\|`memory`\|`disk`\|`disabled`; `auto`: disk with a native encryption backend outside CI, otherwise disk with `_VARLOCK_CACHE_KEY`, otherwise memory |
| `@redact` | bool or `{console, stdout}`; log redaction; was called `@redactLogs` until v1.22 (both in the same schema = error) |
| `@preventLeaks` | leak detection: scans outgoing HTTP responses (JS runtime integrations only) |
| `@encryptInjectedEnv` | encrypts the injected env blob (AES-256-GCM) with `_VARLOCK_ENV_KEY`; default false |
| `@disableProcessEnvInjection` | no process.env injection (must be static) |
| `@injectUndefinedAsEmpty` | inject undefined as `""` (dotenv-compatible); default false; static |

**Audit decorators:** `@auditIgnorePaths(...)` (directory/path exceptions),
`@auditIgnoreKeys(...keys)` (exact keys/globs), `@auditExtraPatterns(...regex(), fileTypes)`
(custom scan patterns; first capture group = env key; recognized default extensions:
`.js .mjs .cjs .jsx .ts .mts .cts .tsx .vue .svelte .astro .mdx .py .go .rb .php .rs
.java .cs`).

**Proxy root form:** `@proxyConfig={egress?: "permissive"|"strict", reload?: "off"|"manual"|"auto"}`;
`@proxy(...)` in the header = detached rule.

**Codegen decorators** (all repeatable, one output file each; common args `path`, `auto`
(default true), `executeWhenImported`, `filter`): `@generateTsTypes()` (+`exposeEnv`,
`processEnv`, `importMetaEnv`, `icons`), `@generatePythonEnv()`, `@generateRustEnv()`
(serde), **`@generateGoEnv()`** (`Env` struct, `Load()`, `SensitiveKeys` map),
`@generatePhpEnv()` (PHP 8.1+), `@generateJavaEnv()` (Java 17+, Jackson),
`@generateCsharpEnv()` (.NET 6+), `@generatePwshEnv()` (PS 7.4+); `@generateTypes()` is
the deprecated TS-only alias.

### 4.8 Variable expansion / interpolation

Happens **in the parser** instead and applies to item values, decorator values and
function arguments (recursively, also inside literals). Non-string values and
**single-quoted strings are never expanded**.

| Syntax | Becomes |
|---|---|
| `$ITEM_NAME` | `ref(ITEM_NAME)` (regex without dots) |
| `${ITEM_NAME}` | `ref(ITEM_NAME)` (dots allowed) |
| `pre${ITEM}post` | `concat("pre", ref(ITEM), "post")` |
| `${ITEM:-default}` and `${ITEM-default}` | `fallback(ref(ITEM), "default")` — operator is **not** distinguished; default = string slice up to the first `}` |
| `$(cmd)` | `exec("cmd")` — balanced parentheses + quote-aware, `\$(` = escape |
| Escaping | `\$` prevents expansion; in `"`/backtick strings `\$` becomes `$` |

Pass order: **execs → simple refs (`$VAR`) → bracketed refs (`${VAR}`)**. Known defect of
the original: a `$VAR` **inside** a `:-` default (`${FOO:-$BAR}`) is cut apart in the
simple-ref pass → no correct `fallback`; nested defaults are unsupported (docs recommend
`fallback(ref(FOO), ref(BAR))` directly). **Cycle detection is missing in the parser** —
it has to come loader-side (and it does: `findGraphCycles`).

### 4.9 Builtin and reserved variables

**Builtin `VARLOCK_*`** (opt-in: exist only when referenced or declared empty):
`VARLOCK_ENV` (`development|preview|staging|production|test`; detection priority: test →
platform env → branch inference in CI → CI fallback `preview` → locally `development`),
`VARLOCK_IS_CI`, `VARLOCK_BRANCH`, `VARLOCK_PR_NUMBER`, `VARLOCK_COMMIT_SHA`/`_SHORT`,
`VARLOCK_PLATFORM`, `VARLOCK_BUILD_URL`, `VARLOCK_REPO`, `VARLOCK_RUNTIME` (JS-specific),
`VARLOCK_OS`. Built-in platforms: GitHub Actions, GitLab CI, Vercel, Netlify, Cloudflare,
AWS Amplify/CodeBuild, Azure Pipelines, Bitbucket, Buildkite, CircleCI, Jenkins, Railway,
Render, Travis, Google Cloud Run, Deno Deploy, Zeabur, Firebase App Hosting, Fly. a.o.;
dev sandboxes (CodeSandbox, StackBlitz, Codespaces, Gitpod, Replit) are reported as
platform but `VARLOCK_IS_CI=false`.

**Reserved namespaces:** `VARLOCK_*` (0 underscore) = computed by varlock; `_VARLOCK_*`
(1) = **user configuration**; `__VARLOCK_*` (2) = varlock-internal. Schema items with a
`_VARLOCK_` prefix are reserved (excluded from blob/types/provenance + warning).

Config variables: `_VARLOCK_ENV_KEY` (blob/frozen decrypt key),
`_VARLOCK_ALLOW_PLAINTEXT_FROZEN_ENV`, `_VARLOCK_CACHE_KEY`, `_VARLOCK_REDACT_STDOUT`,
`_VARLOCK_FILTER`, `_VARLOCK_DYNAMIC_BUILD_ACCESS_MODE`, `_VARLOCK_THROW_ON_LOAD_ERROR`,
`_VARLOCK_ALLOW_EMPTY_CONFIG`, `_VARLOCK_USE_INJECTED_ENV`, `_VARLOCK_USE_FROZEN_ENV`.
Alias rule: platforms without a leading `_` (AWS Lambda) accept names without underscore;
when both forms exist, `_VARLOCK_*` wins.

Internal: `__VARLOCK_ENV` (serialized env graph), `__VARLOCK_RUN` (recursion protection),
`__VARLOCK_REDACTED_STREAMS`, `__VARLOCK_CLI_CHILD`, `__VARLOCK_EXECUTION_PHASE`.

### 4.10 Validation and error behavior

- `ITEM=` → `undefined`; `ITEM=""` → explicit empty string — **both differ when merging
  multiple definitions**. Empty skips type validation; only `@required` decides (fails on
  `undefined` **or** `""`). Whitespace-only = empty (except `string`).
- **Schema errors** (examples): `enum()` without members; invalid `@tag` name;
  `@redactLogs`+`@redact` at the same time; boot-key violations; "looks-like-call" values
  that do not parse; parse errors with position (line/column, CRLF-remapped).
- **Granular validation errors:** array per element (`[1] …`), record per entry.
- **Warnings (errors in the next major):** URL checks/protocol default, blind `/regex/`
  strings, deprecated decorators/syntaxes, short values <3 chars (with
  `@defaultSensitive`), `VARLOCK_ENV` CI fallback.
- **Unprotectable sensitive values** are reported: <3 chars (error with explicit
  `@sensitive`), booleans/numbers, currentEnv item, secrets in unsensitive values.

### 4.11 Identified discrepancies / open points for the Go port

1. **Key characters:** grammar allows `.`/`-`; docs forbid `BAD-KEY` → fix the target
   validation (open question D2 in `decisions-open.md`).
2. **Divider exactness:** grammar character class `[-=*#]` vs. documented `---`/`===` →
   implement the doc behavior.
3. **Indented comment lines = syntax error** (items may be indented) — handle explicitly.
4. **"Looks-like-call" fallback:** raw grammar falls back to string, docs demand an error
   → replicate the loader check.
5. **Expansion order** produces garbage for `$VAR` in `:-` defaults; nested defaults
   unsupported → choose the same warn/error strategy.
6. **`simpleResolver` is test code** — do not use it as a semantics template.
7. **README (old) vs. reference.mdx (new):** reference.mdx + code are authoritative.
8. **Mixed function args** (positional + named): the original simplifies → the Go API
   should keep an ordered list separately.
9. **`export` prefix** is tolerated — account for it when writing back round-trip.

### 4.12 JS semantics that must be deliberately replicated in Go

- **Auto-coerce number rules** (round-trip, safe-integer limits, `null` deliberately
  not) — Go: `strconv` with explicit limits; float formatting deviates.
- **`undefined` vs. `""`** as merge/inject semantics — Go: pointer/nil or sentinel.
- **JS RegExp semantics** (`regex()` flags `d g i m s u v y`); expansion uses lookbehind
  `(?<!\\)` — Go RE2 (`regexp`) supports **no** lookarounds → implement manually.
- **WHATWG URL semantics** for `url`/`domain`/`domainFromUrl` — Go `net/url` deviates;
  the documented extra rules are the actual specification.
- **IANA time bank** → `time.LoadLocation` or embedded tzdata.
- **AES-256-GCM** — directly available in Go (`crypto/aes`, `crypto/cipher`).
- **CRLF normalization + offset remapping** for error positions.

## 5. Load pipeline, environments, imports

### 5.1 Entry-point resolution

1. `--path` (repeatable) → 2. `package.json` → `varlock.loadPath` (cwd only) → 3. cwd.
2. Existence check of all paths (error = exit 1).
3. One path: directory (trailing `/`) → directory data source; file → file data source.
   Multiple paths: all are loaded, later paths = higher precedence.
4. After load: internal resolvers register themselves (`varlock()`/`varlock(...)`,
   `keychain()`); `process.env` always counts as an override layer.

### 5.2 File detection and auto-load order

File name pattern `.env[.<env>][.<suffix>]`; suffix classification: `schema` → schema,
`sample|example` → example, `default|defaults` → defaults, `local|override` → overrides,
otherwise values; the remaining part = env qualifier (`applyForEnv`). Explicit
imports/roots are never env-specific.

Auto-load of a directory:

1. `.env.schema`, then `.env`, then `.env.local` (without import processing).
2. Current env from own `@currentEnv` early-resolve (fallback `--env` deliberately
   **not** first — an import could provide the real flag).
3. If an env is set: load `.env.<env>` + `.env.<env>.local`.
4. Process imports of all children in reverse order (oldest first).
5. Check the env flag again (an import can provide/set it) → load `.env` files if needed.

### 5.3 Precedence (ascending dominance)

- Within one directory: `.env.schema` < `.env` < `.env.local` < `.env.<currentEnv>`
  < `.env.<currentEnv>.local`
- Imports: later import overrides earlier; **the importing file overrides the imported
  files**.
- **`process.env` overrides always highest.**
- Multi-path: later paths higher.
- Diamond imports are deduplicated (same source loaded only once).

### 5.4 Current env / `@currentEnv`

Root decorator `@currentEnv=$FLAG` (flag item must be defined in the same schema or via
`@import`). The value is resolved via early resolve **before everything else** and
controls which `.env.<env>` files are loaded. `--env` is only a fallback and is
overridden by `@currentEnv`. Built-in `$VARLOCK_ENV` auto-detects CI/deploy platform.
Flag propagation goes up the import chain as long as the key is visible through all
import filters. Circular imports → error with chain indication.

### 5.5 Resolution

After loading (finishLoad): register builtins, reserved-key warnings, root decorator
process phase, `@cache` policy, item processing (resolvers/decorators/`@type`
plan/tags), cycle check, boot item check, root decorator execute phase, settings
decorators, scrubbing of sensitive values from error messages. Then parallel
**topological resolution** (dep graph from value resolvers + decorator deps): per item
first metadata (required/sensitive/dynamic), then value resolver, then **coercion**
(e.g. string→number/bool), then **validation** (with warnings). Sensitivity
plausibility: values < 3 chars → error (when explicitly `@sensitive`) or warning; < 12 →
warning; booleans/numbers never sensitive; currentEnv item never sensitive.
Empty/undefined → short-circuit (composite: also `''` → undefined) with `@required` check
(except `deferBootRequired` with `@dynamic=boot`).

### 5.6 Where values come from (sources, ordered)

1. `process.env` override (always highest).
2. File values: plaintext, `varlock("local:<ct>")` (device-local decrypt),
   `keychain(...)` (macOS), plugin resolvers (`op(...)` etc.), `exec(...)`, `cache(...)`.
3. `varlock(prompt)` placeholder → interactive prompt → encrypt → **write-back** into
   the source file.
4. `@setValuesBulk()` (bulk injection at the file's precedence level).
5. Builtins.

Prompts/decrypts are batched (prompts before decrypts), cancellation aborts the batch.

### 5.7 Import (`@import()`)

- Sources: only local `.env` files (name must start with `.env.`); path must start with
  `./`, `../`, `/` or `~/`. Directory import only with trailing `/` (loads the complete
  directory incl. schema + env-specific files; the flag is inherited, unless the
  directory has its own `@currentEnv`). HTTP/npm imports: "not supported yet".
- Partial: `pick=[...]`/`omit=[...]` (selector language like `--filter`, but without
  decorator selectors — the filter applies at load time before resolution); not
  combinable; across import chains all filters are **intersected**.
- `enabled=<bool-expr>`: conditional loading; `allowMissing=true`: missing path is
  silently skipped.
- Item without value (`ITEM=`) is skipped during value lookup, but can bring
  decorators/description. `@disable` in an imported file skips it completely.

### 5.8 Environments and monorepos

- Environment definition: `@currentEnv=$FLAG` in the schema; selection: process.env >
  schema default; `--env` only fallback.
- Skipping `.env.local` in the `test` env is **not** default (Vite behavior); opt-in via
  `@disable=forEnv(test)`.
- Monorepos: one `.env.schema` per package, resolution always from **cwd** (no walking
  upward); sharing via `@import(../../, pick=[...])` or tag-based (`@tag(web)` +
  `pick=[#web]`); `package.json` `loadPath`/`filter` as an alternative without own
  schema; Turborepo: declare env flags in `turbo.json` `env`/`globalEnv`; `flatten` for
  partial build contexts (e.g. Docker).

## 6. Secrets: sensitivity, redaction, encryption

### 6.1 Sensitivity model

Default is `@sensitive=true`. Determination order: explicit `@sensitive`/`@public` (or
`@sensitive={enabled=…, preventLeaks=…, redact=…, allowShortValue=…}`) → data-type
default → root `@defaultSensitive=<bool>` or prefix inference (`P` prefix = not
sensitive) → default true. Resolvers `varlock()`/`keychain()` imply sensitive (respect
explicit `@sensitive=false`, otherwise warning). `@proxy`-managed items are **forced**
sensitive. Plausibility rules (short values, booleans, numbers, composite non-string,
currentEnv item, secret-in-public-value) → warning (with `@defaultSensitive`) or error
(with explicit `@sensitive`).

### 6.2 Redaction

Mask keeps the first 2 chars + `▒` (`my▒▒▒▒▒`); non-string sensitive → `[REDACTED]`.
Places: `--agent` output, `explain`, error scrubbing. `run`: per-stream redaction on
pipe/redirect (100 ms chunk holdback, split warning, max. 2 s drain after child exit).
Node runtime additionally patches `console`, stdout/stderr and server responses (leak
prevention via `@preventLeaks`) — Node-specific (§ 8). `reveal` = deliberate plaintext
display.

### 6.3 Blob encryption (`varlock:v1:`)

**AES-256-GCM**, 12-byte random IV, 16-byte auth tag; format
`"varlock:v1:" + base64(iv ‖ ciphertext ‖ tag)`; key = 64 hex chars (256 bit) from
`_VARLOCK_ENV_KEY` (alias `VARLOCK_ENV_KEY` on platforms without `_` names). Usage:
frozen file, `__VARLOCK_ENV` blob, framework build output. `generate-key` = 32 random
bytes as hex.

### 6.4 Local encryption (at rest in `.env` files)

Value format `varlock("local:<ciphertext>")`, placeholder `varlock(prompt)`. Crypto:
**ECIES** — P-256 ECDH, HKDF-SHA256 (salt `"varlock-ecies-v1"`, info
`ephemeralPub‖recipientPub`), AES-256-GCM (12-byte nonce); payload
`version(0x01) ‖ ephemeralPub(65 B uncompressed) ‖ nonce(12) ‖ ciphertext ‖ tag(16)` —
wire-compatible with the Swift Secure Enclave helper.

Backends (auto-detect): macOS Secure Enclave (Swift binary, Touch ID), Windows NCrypt TPM
(fallback DPAPI), Linux TPM2/Secret Service, file fallback (pure ECIES, all platforms;
P-256 keypairs as JSON under `<userDir>/local-encrypt/keys/<keyId>.json`, mode 0600).
`userDir` = `$XDG_CONFIG_HOME/varlock` → legacy `~/.varlock` → `~/.config/varlock`.
Encrypt needs only the public key; decrypt runs via daemon client (session caching,
`varlock lock` invalidates) or one-shot. **There is no `.env.enc` file format** —
encrypted values live inline in normal `.env` files.

### 6.5 Related flows

`varlock encrypt` (stdin/prompt → ciphertext; `--file` batch in-place) ↔ automatic decrypt
at load; `varlock(prompt)` → prompt → encrypt → write-back; `varlock reveal`;
`varlock lock`; `generate-key` → `_VARLOCK_ENV_KEY` (deploy-side, independent of
local-encrypt).

## 7. Further feature areas

### 7.1 Frozen env

- **Purpose:** resolve + validate the complete graph once at build/deploy time, ship it
  as an artifact; runtime without CLI/`.env`/resolver credentials; atomic rollback.
- **File format:** `.varlock-frozen-env` (default), content = serialized env graph as
  JSON (`blobFormatVersion`, `varlockVersion`, `basePath`, `sources[]` with
  `contentHash`, `absentSourcePaths`, `settings`,
  `config{key: {value, isSensitive, isDynamic, boot, …}}`, `frozen: true`), optionally as
  a `varlock:v1:` AES-GCM blob (default mandatory; `--allow-plaintext` for key-less
  schemas with warning). File mode **0600**, written via temp+rename.
- **Usage only explicit:** `_VARLOCK_USE_FROZEN_ENV` = unset/`0`/`false` → never;
  `1`/`true` → default path; otherwise a path value. Required but missing/wrongly
  encrypted file = **hard error, never a fallback**. `_VARLOCK_FILTER` + frozen → error.
- **Boot keys** (`@dynamic=boot`): recorded in the payload as
  `boot={type,typeArgs,required}`; at boot the process.env value (set even when empty)
  overrides the default and is checked against type/required; nothing may reference boot
  keys; type must be builtin/non-composite; no `@internal`; currentEnv must not be boot.
- **Alternative transport:** `freeze --out -` → `__VARLOCK_ENV` blob +
  `_VARLOCK_USE_INJECTED_ENV=1` + `_VARLOCK_ENV_KEY` (serverless-friendly; size limits
  128 KB/4 KB). Reuse logic with drift check via `contentHash`.

### 7.2 Proxy (credential broker)

**Purpose:** credential broker for AI agents/untrusted children. The child sees
**placeholders** instead of secrets; real values are injected only at the network
boundary into the connection to verified upstreams (`varlock proxy run -- claude`).
Secrets only in memory.

**Rules** (`@proxy` item decorator = attached rule; in the header = detached policy
rule):

- `domain` (required, globs), `path` (glob on the canonicalized path), `method`,
  `block=true` (always wins), `keys=[…]` (inject further items), `rules=[…]` (grouping
  per domain), `substituteIn` (`header` default / `header:<name>` / `path` /
  `query[:param]` / `body:<path>` / `body:*`; one substitution per target, otherwise 403;
  never-substitute headers: cookie, host, x-forwarded-*, …),
  `approval=true|{each=host|endpoint|request, maxDuration}`,
  `transform={scheme=…}`.
- `@proxyConfig={egress="permissive"|"strict", reload="off"|"manual"|"auto"}` in the
  header; `strict` = only matched rules allowed.
- **Transforms:** `hmac-sha256`, `hmac-sha512`, `http-basic` built in; plugin schemes
  (aws-sigv4) via `registerProxyTransformScheme`. The transform credential is *consumed*
  (the child can never produce a valid request), signature over the final outbound
  request.
- **Placeholders:** explicitly `@placeholder=…` → type-based generated
  (`generatePlaceholder` of the data type) → generic `vlk_placeholder_<KEY>_…` (warning).
  Modes per item: `@proxy=passthrough` / `@proxy=omit`; sensitive items without a rule →
  placeholder.
- **TLS:** ephemeral in-memory CA per run, per-host certificates (3 days, auto re-minted),
  injection only on verified public TLS hosts; MITM only HTTP/1.1; response scrubbing
  only small/uncompressed text bodies (defense in depth).
- **Running:** sessions (durable records), attach to a daemon per directory, `--expose` +
  WebSocket tunnel + data-plane token for remote sandboxes; child wiring via
  `HTTP(S)_PROXY`, `NO_PROXY`, CA env vars; stdout redaction per stream; schema
  fingerprint check + hot reload only from a human terminal (agent reload refused +
  logged); audit log per session (host/method/path/hash/rule/decision/keynames, never
  values).
- **Sandboxing:** `--sandbox` = macOS sandbox-exec jail (loopback-only egress, deny on
  varlock dir/keychain); `--sandbox=docker|podman` = `--internal` network + forwarder
  container; third-party recipes (smolvm, Fence, MXC …).
- **Approvals/grants:** `ApprovalRequest` bound to the exact request (method + verified
  host + path + bodyHash + nonce + expiresAt), `ApprovalLifetime` =
  `once|session|duration`, provider must be fail-closed; standing grants with `grantKey`
  (ruleId + `each` granularity host/endpoint/request) and schema maxDuration.

### 7.3 Caching

- Generic KV store (not just env values) for plugins (`cacheTtl`) and
  `cache(fn, ttl=…)`; type-safe (JSON envelope `{k, v}` binds ciphertext to its key —
  swap protection).
- Location: disk `~/.config/varlock/cache/<keyId>.json`, one file per encryption key;
  keys are plaintext structures, only **values** encrypted (local-encrypt resp.
  `_VARLOCK_CACHE_KEY`, 256-bit hex); per user, shared across projects.
- Modes (`@cache` + auto policy): `auto` → disk when native backend and not CI, otherwise
  disk when `_VARLOCK_CACHE_KEY` is set, otherwise memory; explicitly
  `memory`/`disk`/`disabled`.
- Entry `{v: encrypted, c: createdAt, e: expiresAt}`; `forever` ≈ 100 years; TTL parse
  `ms|s|m|h|d|w` (+ long forms), bare numbers = ms, `0` rejected.
- Invalidation: TTL (lazy), `cache clear`, key rotation, `--clear-cache`.
- Concurrency: per-value lock directories (atomic mkdir, owner JSON with pid/host/token,
  liveness check, stale reclaim, heartbeat, fail-open on timeout) → no stampede, no
  duplicate biometric prompts.

### 7.4 Scan / audit / leak prevention

**`scan` (leak scanning):** loads the env graph, resolves all items, collects all
resolved, non-empty string values of `@sensitive` items, searches project files per
**substring match** (line by line, one finding per line; report with file:line:column,
key name, redacted line). Additionally: unencrypted `.varlock-frozen-env` files are
flagged by name. Exit 0 = clean, **1 = leak** (CI gate). File selection: default via
`git ls-files --cached --others --exclude-standard` (respects gitignore); `--staged`;
`--include-ignored` (walk with SKIP_DIRS + binary-extension skip); explicit paths/globs
bypass all filters. `--install-hook` writes/appends `.git/hooks/pre-commit` (respects
`core.hooksPath`/worktrees; detects husky/lefthook and gives instructions instead of
writing itself).

**`audit` (code-vs-schema drift):** scans source code for env var references (regex
`process.env.X`, `os.getenv` …) and diffs against schema keys; refinement via
`@auditIgnorePaths`/`@auditIgnoreKeys`/`@auditExtraPatterns`/`@auditIgnore`.

**`explain`:** shows all definitions/sources/overrides + final resolved value of an item
(sensitive redacted) — debugging "why is this value what it is".

**Runtime leak prevention** (`@preventLeaks`, console/stream/response patching) is a
Node runtime feature (§ 8); `varlock run` redacts piped streams automatically.

### 7.5 Plugins

**Concept:** plugins extend varlock with **root decorators** (`@initOp(...)`),
**item decorators**, **data types** (`@type=opServiceAccountToken`) and **resolver
functions** (`op(op://...)`). They are loaded via the `@plugin()` root decorator and then
act globally across all `.env` files of the project (one `@plugin()` suffices; multiple
loads only at the same version; name conflict → error).

**Installation/manifest:** three sources — local path, `node_modules` resolution (JS
projects), npm download with **fixed version** (mandatory in standalone binary mode;
tarball download + unpacking into `~/.varlock/plugins-cache/` with `index.json`; npm
versions are immutable ⇒ usable offline). Manifest: the plugin package must have an
export `"./plugin"` in `package.json`; all official plugins are single-file CJS bundles.
Security prompt on the first download of a third-party plugin (TTY required), then cached.

**Plugin API:** registration methods `registerRootDecorator`, `registerItemDecorator`,
`registerDataType`, `registerResolverFunction`, `registerCodeGenerator`,
`registerProxyTransformScheme`, `registerTelemetryAttributes`; properties `name`,
`version`, `icon`, `cache` (scoped cache access, keys prefixed `plugin:{name}:`,
`getOrSet(key, ttl, producer)`), `ERRORS`, `standardVars` (expected env vars → warning
when not wired). Resolvers have a **two-phase lifecycle** (`process` = static schema
validation, `resolve` = value resolution); `addDep()` declares item dependencies.
Data type defs: `coerce`, `validate`, `serialize`, `coercedType` (for codegen),
`generatePlaceholder` (proxy placeholder!), `sensitive`.

**Init lifecycle:** e.g. `@initOp(token=$OP_TOKEN, allowAppAuth=forEnv(dev), account=…,
id=dev)` creates plugin instances (multiple instances per `id`, least-privilege
segmentation per environment); resolvers pick the instance by id. Sensitive inputs are
passed **as references to schema items** (`token=$OP_TOKEN`), never inline.

**Security model:** plugins are **trusted code, running in-process without sandbox**
(full Node privileges). Protection: confirmation prompt on third-party download, fixed
versions, cache isolation, collision errors instead of shadowing. Approval/grants exist
only in the proxy.

**Plugin list (18 packages + 1 built-in):**

| Plugin | Backend/function |
|---|---|
| 1password | `op(op://vault/item/field)`; local app (biometrics) or service account (`op inject` batches) |
| Bitwarden | secrets manager (REST, machine token) and password manager/vaultwarden via `bw` CLI |
| Dashlane | `dl://` refs via official `dcli` CLI; service device keys for CI |
| Keeper | secrets manager SDK, base64 config tokens, access by UID/title/`#field` |
| KeePass | KDBX-4.0 directly (WASM) or via `keepassxc-cli`; keyfile/password, bulk |
| Pass | unix `pass` CLI (GPG files in `~/.password-store`), auto-infer, bulk |
| Passbolt | self-hosted team PM; account kit + passphrase, OpenPGP, UUID |
| Proton Pass | `pass://vault/item/field` via official `pass-cli`; PAT |
| macOS Keychain | **built-in** (no npm package): `keychain()` resolver → Swift daemon, Touch ID |
| Doppler | service tokens, `doppler()` + bulk via `@setValuesBulk` |
| Infisical | machine identity (universal auth) or OIDC; projects/environments, tags, self-hosted |
| HashiCorp Vault | KV-v2, also OpenBao; token/appRole/JWT-OIDC/CLI detection, namespaces |
| Akeyless | REST API without SDK; API key or OIDC; static/dynamic/rotated secrets |
| AWS Secrets | Secrets Manager + SSM Parameter Store; zero-config auth, OIDC, JSON key extraction |
| Azure Key Vault | Key Vault + App Configuration (incl. KV references); managed identity/CLI/SP/OIDC; REST without SDK |
| Google Secret Manager | ADC / SA-JSON / OIDC WIF; versioned access |
| Kubernetes | **read-only** `get` on secrets & configmaps (kubeconfig / in-cluster SA); no write/watch |
| AWS SigV4 | transform scheme `aws-sigv4`: proxy re-signs with real keys (AWS + S3-compatible: R2, MinIO, B2) |
| Effect | codegen: Effect `Config` module from schema (Effect 3 & 4) |

### 7.6 Codegen / typegen

Codegen decorators (`@generateTsTypes`, `@generatePythonEnv`, `@generateRustEnv`,
`@generateGoEnv`, `@generatePhpEnv`, `@generateJavaEnv`, `@generateCsharpEnv`,
`@generatePwshEnv` + plugin generators) generate type definitions for target languages
from the schema — deterministic, without value resolution. `typegen` is the deprecated
alias.

### 7.7 Ecosystem

- **GitHub Action:** action lives in its own repo (`dmno-dev/varlock-action@v1.0.1`);
  loads + validates `.env.schema`/`.env.*` in workflows, exports as env vars or JSON
  blob; inputs `working-directory`, `show-summary`, `fail-on-error`, `output-format`.
- **VS Code extension** (`env-spec-language`): language `env-spec` for `.env`/`.env.*`
  with TextMate grammar (syntax highlighting of the decorators) + toggle line comment.
  Pure editor tooling, no resolution.
- **Docs MCP server:** MCP server (streamable HTTP + SSE) with RAG search over varlock
  docs (Cloudflare Worker); varlock can itself be used with MCP servers (local stdio
  servers via `varlock run`, remote via Node integration).
- **Website/prompt builder/LLMs.txt** for AI tooling; `varlock run` with coding CLIs.
- **Telemetry:** anonymous; command, framework integration, plugin names (third-party =
  SHA-256), plugin telemetry attributes (official only), schema feature signals,
  `graph_loaded` + coarse error category, versions, anonymous user/project/org IDs.
  **Never** config/env values/paths. Fire-and-forget (detached process, 10 s timeout, no
  disk writes). Opt-out: `telemetry disable`, `VARLOCK_TELEMETRY_DISABLED`,
  `DO_NOT_TRACK`, `.varlock/config.json`.
- **OIDC:** workload identity federation — auto-detected OIDC tokens from Vercel, GitHub
  Actions, GitLab CI, Fly.io, GCP Cloud Run; exchange against provider credentials (AWS
  AssumeRoleWithWebIdentity, Azure Federated Credential, GCP WIF, Vault JWT, Infisical,
  Akeyless); otherwise explicitly `oidcToken=$MY_OIDC_TOKEN` per plugin. Eliminates
  "secret zero".
- **Shell completion:** `varlock complete <shell>` generates scripts for
  zsh/bash/fish/powershell (subcommands + static flags only).
- **Integration concept (two levels):** (1) "drop-in" per language = **codegen emitter**
  (`@generateXyzEnv` generates self-contained, idiomatic modules: typed value object +
  loader reads the `__VARLOCK_ENV` blob + `SENSITIVE_KEYS` constant); there are no
  separate language packages. (2) JS framework integrations (`packages/integrations/`:
  astro, cloudflare, expo, nextjs, nuxt, vite) = npm packages that invoke the CLI at
  build/request time, inject the graph, provide the `ENV` object + process.env
  augmentation, log redaction and leak detection. Platform tooling: Docker image, GitHub
  Action, mise, direnv (docs-only).

## 8. Node/TS-specific parts (to be rethought for Go)

- **package.json integration:** `varlock.loadPath`/`varlock.filter`; npm
  overrides/resolutions for dotenv migration; `npx`-/pnpm prefixes in git hooks; plugin
  installation via npm/`node_modules` (`install-plugin`, `--vendor-plugins`,
  `@plugin()` auto-install); engines node ≥ 22.3 / bun ≥ 1.3.3; SEA standalone builds.
- **Runtime modules:** `import 'varlock/auto-load'` (synchronous subprocess call of
  `varlock load --format json-full`), `varlock/env` (ENV proxy), console/stdout
  patching, server response patching (leak prevention), framework integrations
  (Next.js/Vite/Astro/SvelteKit/TanStack/Cloudflare/Expo/Python).
- **UI/infra:** gunshi (CLI), `@clack/prompts`/`ansis` (UI), `@env-spec/parser` (own
  package), exit hook, WSL daemon bridging, detached telemetry sender.

**Transferable or to be replicated for the Go reimplementation:** XDG config paths, the
crypto specifications (AES-256-GCM `varlock:v1:` format, ECIES scheme, 64-hex keys), the
`.env` parsing/decorator semantics model, the frozen-file JSON structure and the cache
file format. Everything else (npm integration, JS runtime patching, framework adapters)
is ecosystem-specific and either drops out for Go or changes shape (e.g. the plugin
model).

## 9. Consequences for the Go reimplementation

> **Update (D1, 2026-12-19):** golock is built **clean-room / idiomatic Go** — own
> formats, no varlock compatibility ([ADR 0002](./adr/0002-clean-room-formate.md)).
> The following therefore describes conceptually what is adapted or rethought from the
> original — **not** as a byte/format compatibility goal. Migration old → new is backlog
> (E13).

### 9.1 Concepts that can be adopted from the original (language-independent)

- env-spec file format + decorator semantics (§ 4) — the format heart; must be
  reimplemented as a Go parser (hand parser recommended; the Peggy generator has no Go
  pendant).
- Env graph resolution with deps, topological resolution, coercion/validation (§ 5,
  § 4.10).
- Plugin contrib model (decorators/types/resolvers/codegen/proxy schemes/cache) — but
  with a different load mechanism (§ 9.2).
- Proxy policy semantics (attached/detached rules, egress modes, substitution targets,
  transforms, approvals/grants, audit) — Go's `crypto/x509`/`crypto/tls`/`httputil`
  covers the TLS layer natively, rather simpler than the original.
- scan/audit/explain/flatten/freeze behavior, OIDC platform detection, telemetry privacy
  rules.
- Crypto specifications: AES-256-GCM `varlock:v1:` blob, ECIES scheme (P-256/HKDF/
  AES-GCM), 64-hex keys, TOTP — all in the Go stdlib (`crypto/aes`, `crypto/cipher`,
  `crypto/ecdh`, `crypto/hkdf`, `crypto/rand`, `crypto/tls`).
- File formats: frozen-file JSON (`SerializedEnvGraph`), cache envelope,
  `__VARLOCK_ENV` blob (integration contract to the runtime).

### 9.2 The central problem: plugins

In the original, plugins are JS modules (`new Function`/`import()`, npm tarballs,
`node_modules` walk, require interception). Go has no dynamic module loading. Options:

- **(a) Compile plugin logic into the Go binary** (build tag/registry pattern; official
  plugins first-class) — closest to "few dependencies".
- **(b) Subprocess plugin protocol** (plugin as its own binary, JSON-RPC over
  stdin/stdout — fits well with the existing `process`/`resolve` two-phase schema of the
  resolver defs).
- **(c) WASM.**

The native encryption helpers (Rust `varlock-local-encrypt`, Swift `VarlockEnclave`) are
already standalone (JSON CLI + daemon socket) and usable from Go **unchanged** via
exec/socket — only the TS wrapper (backend selection, `encrypt`/`reveal`/`lock`,
`keychain()`) has to be ported.

### 9.3 Drops out or changes shape

- JS runtime features without a Go pendant: `varlock/auto-load`, `varlock/env` (ENV
  proxy), console/stream/response patching, framework integrations (Vite/Next/Nuxt/
  Astro/Cloudflare/Expo), dotenv-compat export. Still relevant for Go: CLI, generated
  module contract (`__VARLOCK_ENV`, `SENSITIVE_KEYS`), `run` redaction pipes, `scan`,
  `audit`, codegen emitters (the **Go emitter already exists** in the original and is
  directly reusable as a reference).
- `package.json` configuration (`loadPath`/`filter`), npm plugin installation, semver
  range validation, Iconify network fetch at codegen, Bun/SEA build mechanics,
  `VARLOCK_RUNTIME` detection from JS globals.
- CLI framework gunshi → Go: `alecthomas/kong` (D5,
  [ADR 0004](./adr/0004-cli-framework-kong.md)).
- npm-specific UI (`@clack/prompts`) → Go equivalent (stdlib TTY or a library).

### 9.4 JS semantics that must be replicated

See § 4.12 (auto-coerce number rules, `undefined` vs. `""`, JS RegExp semantics incl.
the lookbehind problem in Go RE2, WHATWG URL semantics, IANA time bank, CRLF remapping).

### 9.5 Go target (decisions so far)

- **Language/toolchain:** Go, latest stable (**1.27.5** as of the analysis date; user
  instruction 2026-12-19) → ADR 0001.
- **Dependencies:** as few as possible; stdlib-first per `go-guidelines` (every
  dependency needs a one-line justification; `golang.org/x/...` before obscure
  third-party packages) → tenet T1.
- Layout follows `go-guidelines`: `cmd/<app>/main.go`, `internal/`.
- Compatibility goal toward the original: decided (D1, 2026-12-19): **clean-room** —
  golock defines its own formats and crypto envelopes; see
  [ADR 0002](./adr/0002-clean-room-formate.md). Migration from varlock projects is a
  backlog feature ([E13](./epics.md)).

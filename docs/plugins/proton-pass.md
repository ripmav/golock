# The `proton-pass` plugin (first-party, CLI)

`protonpass(pass://vault/item/field)` resolves a reference from
[Proton Pass](https://proton.me/pass) by executing the official
[Proton Pass CLI](https://github.com/protonpass/pass-cli) (`pass-cli`) —
read-only surface (`item view` only), authenticated with a personal
access token (PAT), the CI-friendly non-interactive credential. The
plugin is a compiled-in first-party contribution
([ADR 0003](../adr/0003-plugin-strategie.md) direction (a)): no plugin
downloads, no `init()` magic, standard library only (T1). Clean-room
([ADR 0002](../adr/0002-clean-room-formate.md): varlock's Proton Pass
plugin is behavioral inspiration only).

**Resolver name:** the resolver is `protonpass(…)`, not `pass(…)` — the
unix-`pass` plugin (passwordstore) owns the bare `pass` resolver;
distinct names keep the compiled registry unambiguous.

## Quickstart

```sh
# .env.schema
# @plugin(proton-pass)
# @initProtonPass(token=$PROTON_PASS_TOKEN)

EMAIL=protonpass(pass://vault/db/password)
# the pass:// scheme is optional sugar — these are the same reference:
REDIS=protonpass(vault/cache/password)
```

```sh
export PROTON_PASS_TOKEN=$(cat ~/.proton-pass-token)   # the PAT lives in the environment
golock load   # EMAIL=<the field's secret>
```

`$PROTON_PASS_TOKEN` resolves before the main resolution — a process.env
value (the CI pattern: the token lives in the environment, the schema
holds only the reference) or another schema item works. `golock load`
fails loudly when the `pass-cli` CLI is missing from `PATH` (detected at
resolve time, not at load).

## Declaration and init

Activate the plugin project-globally with the root decorator
`@plugin(proton-pass)`, then configure it with the init decorator
`@initProtonPass(...)`:

| Argument | Meaning |
|---|---|
| `token=` | the personal access token — a `$ITEM` reference, never an inline literal (the validator enforces it); the `forEnv(...)` form is rejected (the gated value is the `"true"` flag, never a token). Required — the plugin has a single auth path. |
| `id=` | the instance id (the E10S2 lifecycle's segmentation; `forEnv(<env>)` gating works as usual). |

Any other argument is rejected by the plugin's validator. The PAT is
sensitive: the validator rejects inline literals. A `token=` `$ITEM`
reference resolving to an empty value fails loudly at resolve time (the
declaration catches the missing argument, the resolve the empty
resolution).

A `$ITEM` init reference resolves **before** the main resolution: the
referenced item's schema graph is resolved through the base resolvers
only. Process.env values, other schema items and `GOLOCK_*` builtins
work; plugin resolvers, `golock()` and `cache()` are unavailable in
init-argument values (the activation the lookup feeds is what they
read). An unknown or `--filter`-excluded reference fails loudly, naming
the item and the reference.

Instances are selected by `id` on the call
(`protonpass(<ref>, id=dev)`); without `id` the deterministic
current-environment default applies (zero or several matches — e.g. two
ungated instances — are loud errors naming the fix). Each instance
carries its own PAT, session and caches (two instances with different
tokens can coexist).

## Reference syntax

`protonpass(<ref>)` takes one positional reference argument plus an
optional named `id=` argument. The reference is `pass://vault/item/field`
— pass-cli's own secret-reference syntax: the `pass://` scheme plus
exactly three non-empty components (vault, item, field). The scheme is
optional sugar: the bare `vault/item/field` form is accepted and
canonicalized to `pass://…` before it reaches the CLI. The reference
may be a literal, a reference (`protonpass($REF)`) or any expansion;
vault and item names may contain whitespace (pass-cli supports names
with spaces); the reference reaches the `pass-cli` CLI as a single argv
entry either way.

Malformed references fail loudly at the static validation pass (literal
references) or at resolve time (evaluated references), naming the
reference: missing components, empty components or extra components
(pass-cli's section-qualified field form stays inside the field
component; anything past three slash-separated components is rejected).
`pass-cli` non-zero exits (unknown vault/item/field, auth required,
expired PAT) surface as located errors naming the reference and the
schema item — the failing command's stderr (clipped, PAT-redacted) is
included as the diagnostic; a failing read produces no secret.

## Auth: the PAT and the session model

The PAT handed over as `token=$ITEM` (the schema holds the reference,
the instance receives the value) travels to the `pass-cli` subprocess
through the **`PROTON_PASS_PERSONAL_ACCESS_TOKEN` environment
variable** — the CLI's documented mechanism for `pass-cli login`, the
form its own docs recommend for CI — never through argv (the CLI also
offers a `--personal-access-token` flag, but argv is world-visible in
the process list; the env form is the delivery).

pass-cli's PAT model is **session-based**: the PAT env var is consumed
by `pass-cli login`, which establishes a session (a PAT session lives
two hours and cannot be session-locked); every other command reads that
session. The plugin therefore runs one cached `pass-cli login` per
instance per load, then one cached `pass-cli item view` per unique
reference. The PAT rides the login invocation's env only — the reads
never see it.

Every invocation runs against a **scoped session directory**
(`PROTON_PASS_SESSION_DIR`, the CLI's documented override) created per
instance under the system temp directory. Without it, `login` would
collide with any pre-existing session — the CLI bails "Already
authenticated" — including the plugin's own previous run (the second
`golock load` would fail), and the PAT session would persist in the
user's default session store. The scoped directory leaves the user's
session store untouched; see *Known limitations* for its lifecycle.

### The auth surface the `pass-cli` child sees

Golock controls the child environment so the selected auth is the auth
the CLI uses: every ambient `PROTON_PASS_PERSONAL_ACCESS_TOKEN` and
`PROTON_PASS_SESSION_DIR` variable is stripped from every invocation —
an ambient value would replace the selected PAT session — and the
scoped session directory is then set on every invocation, the PAT on
the login invocation only. Pre-existing occurrences are removed, so the
child sees exactly the selected auth.

## Bounded reads

Resolution is invocation-bounded: one cached `pass-cli login` per
**instance** plus one cached `pass-cli item view` per **unique**
reference — a duplicate reference reuses the cached value (the plugin's
scoped cache, for the process). A load resolving N distinct references
across M instances costs at most N reads + M logins; never one spawn
per value.

pass-cli has no batch read form for per-item value resolution:
`item view` takes exactly one secret reference, while `run` and
`inject` resolve references into a child command's environment or a
template file — they return no values to the caller (they would mean
spawning golock itself or processing a template, not fetching one
secret). The per-unique-ref cache is therefore the bounded shape (the
pass decision-7 / 1password Option B precedent; invocation counts are
asserted in the tests).

## Value contract

`pass-cli item view <uri>` prints the field's value followed by exactly
one newline (the CLI's `println!` shape); the plugin trims exactly one
trailing newline — a secret's own trailing newline survives
byte-exact (a value ending in a newline is printed as two newlines and
the trim recovers the original). TOTP fields are a pass-cli behavior
worth knowing: a `totp` field resolves to the **current TOTP code** by
default (the raw `otpauth://` URI only with the CLI's `?totp=uri`
query parameter, passed through unchanged inside the field component).

## Errors and secret hygiene

- **Missing `pass-cli` CLI** — located error at resolve time
  (`exec.LookPath`), naming the item and the reference.
- **Parse failures / CLI non-zero exits** — located errors naming the
  reference (and the schema item); the failing command's stderr
  (clipped) is the diagnostic.
- **Secret hygiene** — a resolved secret appears only in the load's
  value contract (stdout / the `--agent`-redacted output). The PAT never
  appears in any error, warning or log line — it travels via the login
  child's env, and even a CLI diagnostic that echoed it is redacted
  before the stderr is clipped into an error (the clip boundary can
  split a token — redaction runs first). The error paths never dump the
  subprocess environment. The schema holds the token reference, not the
  literal.

## Security surface

- **Read-only** — the plugin execs `pass-cli item view` (and the
  session-establishing `login`) only; it never writes to the vault
  (`item create/update` and friends are out of scope).
- **No shell** — every argument (the reference included) is a single
  `exec` argv entry; there is no shell interpolation anywhere in the
  path.
- **PAT via env, never argv** — the token reaches the `pass-cli` child
  only through `PROTON_PASS_PERSONAL_ACCESS_TOKEN` in the login child's
  environment; the fixture tests assert it never appears in argv.
- **Closed stdin** — every `pass-cli` invocation runs with stdin
  closed: a prompt fails loudly, never hangs the load.
- **Scoped session** — the PAT session lives in a per-instance temp
  directory, not the user's default session store.

## Known limitations

- **Fixture-pinned CLI surface.** `pass-cli` is not installed on the
  development host: the CLI surface is pinned by a fake-`pass-cli`
  script fixture and verified against Proton's public documentation
  (the official docs at `protonpass.github.io/pass-cli` — the login
  command's PAT env mechanism, the session-directory override, the
  `item view` subcommand and the `pass://` secret-reference syntax —
  and the official CLI's public source at `github.com/protonpass/pass-cli`
  to pin the details the docs leave open: the PAT env is consumed by
  `login` alone, `login` bails against an existing session, the field
  output is the value plus one newline, and `PROTON_PASS_SESSION_DIR`
  relocates the session store). Re-verify against the live `pass-cli`
  before relying on a production endpoint. Two doc-vs-source
  discrepancies found during verification, neither on the plugin's
  path: the docs list a `read` alias for `item view` the source does
  not carry (the source carries `get`/`show`; the plugin uses the
  canonical `view`), and the docs contradict themselves on field-name
  case sensitivity (custom fields "case-insensitive" vs the rules
  "case-sensitive" — the plugin passes field names through unchanged).
- **Login-based PAT model.** The official CLI has no per-command token:
  the PAT establishes a session via `pass-cli login` (two-hour PAT
  session lifetime), and reads require that session. The plugin runs
  the login per instance per load; a session invalidated mid-load fails
  the load loudly (no silent re-auth).
- **The scoped session directory is not removed at load end.** The
  activation seam has no teardown hook, so the per-instance session
  directory (under the system temp directory) outlives the load and is
  reclaimed by the OS temp cleanup. The session material it holds is
  encrypted by the CLI's own key model (the default keyring provider
  keeps the key in the OS keyring; the filesystem provider writes a
  `0600` key file inside the directory).
- **Headless key storage.** On a host without a keyring backend (e.g. a
  container), pass-cli needs its documented
  `PROTON_PASS_KEY_PROVIDER=fs` configuration (Proton's configuration
  docs); the plugin does not select a key provider — the CLI's own
  defaults and documented overrides apply.
- **Three-component references only** — the plugin's pinned syntax is
  `pass://vault/item/field` (scheme optional); pass-cli's `?totp=` query
  parameter rides inside the field component unchanged.

## Tests

The plugin's tests run against a fake `pass-cli` CLI fixture (a shell
script recording its argv and the auth env — PAT and session directory —
per invocation, serving canned secrets byte-exact through the CLI's
value-plus-newline output shape, with exit-code, stdin-probe and
partial-stdout-on-failure knobs — the repo's fake-CLI pattern): no real
Proton Pass, no real `pass-cli`, no network, no real credentials.
Pipeline tests drive the real load/resolve path (declaration →
activation → resolution), asserting the bounded bulk invocation counts
(one login per instance, N unique reads, duplicates deduped), the PAT's
env-not-argv delivery (fixture-asserted), the ambient-auth stripping
and the scoped session directory, instance-scoped auth and session
selection, single-argv delivery of the reference, closed stdin,
byte-exact values, the `$ITEM` handoff and secret hygiene (resolved
secret and PAT absent from every error and warning channel, PAT
redaction from CLI diagnostics — including across the clip boundary).

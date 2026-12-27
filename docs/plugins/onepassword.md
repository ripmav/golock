# The `1password` plugin (first-party, CLI)

`op(op://vault/item/field)` resolves a reference from
[1Password](https://1password.com) by executing the `op` CLI — read-only
surface (`op read` only), both auth paths: the desktop app's biometric unlock
(`auth=app`, the default) and a service account (`auth=service-account`, the
CI story). The plugin is a compiled-in first-party contribution
([ADR 0003](../adr/0003-plugin-strategie.md) direction (a)): no plugin
downloads, no `init()` magic, standard library only (T1). Clean-room
([ADR 0002](../adr/0002-clean-room-formate.md): varlock's 1Password plugin is
behavioral inspiration only).

## Quickstart

```sh
# .env.schema — the local app path (default; the desktop app prompts)
# @plugin(1password)
# @init1password()

EMAIL=op(op://vault/db/password)
```

```sh
# .env.schema — the service-account path (CI: non-interactive)
# @plugin(1password)
# @init1password(auth=service-account, token=$OP_SERVICE_ACCOUNT_TOKEN)

EMAIL=op(op://vault/db/password)
```

```sh
golock load   # EMAIL=<the field's secret>
```

`$OP_SERVICE_ACCOUNT_TOKEN` resolves before the main resolution — a
process.env value (the CI pattern: the token lives in the environment, the
schema holds only the reference) or another schema item works. `golock load`
fails loudly when the `op` CLI is missing from `PATH` (detected at resolve
time, not at load) or the selected auth path is unavailable.

## Declaration and init

Activate the plugin project-globally with the root decorator
`@plugin(1password)`, then configure it with the init decorator
`@init1password(...)`:

| Argument | Meaning |
|---|---|
| `auth=` | `app` (the default — the desktop app's biometric unlock) or `service-account` — a literal or a `$ITEM` reference resolving to one. `forEnv(...)` gating is rejected: auth is not a boolean flag (the gated value is the `"true"` flag, never an auth name). |
| `token=` | the service-account token (the `OP_SERVICE_ACCOUNT_TOKEN` value) — a `$ITEM` reference, never an inline literal (the validator enforces it). Required when `auth=service-account`; an indirect `auth=` (a `$ITEM` reference) cannot be known at declaration time, so such a decorator must carry it too. Unused on the app path. |
| `id=` | the instance id (the E10S2 lifecycle's segmentation; `forEnv(<env>)` gating works as usual). |

Any other argument is rejected by the plugin's validator. The service-account
token is sensitive: the validator rejects inline literals (and the
`forEnv(...)` form, whose gated value is the `"true"` flag, never a token).
A `token=` `$ITEM` reference resolving to an empty value fails loudly at
resolve time (the declaration catches the missing argument, the resolve the
empty resolution).

A `$ITEM` init reference resolves **before** the main resolution: the
referenced item's schema graph is resolved through the base resolvers only.
Process.env values, other schema items and `GOLOCK_*` builtins work; plugin
resolvers, `golock()` and `cache()` are unavailable in init-argument values
(the activation the lookup feeds is what they read). An unknown or
`--filter`-excluded reference fails loudly, naming the item and the reference.

Instances are selected by `id` on the call (`op(<ref>, id=dev)`); without
`id` the deterministic current-environment default applies (zero or several
matches — e.g. two ungated instances — are loud errors naming the fix). Each
instance carries its own auth path and caches (a `dev` instance on the app
path and a `prod` instance on the service-account path can coexist).

## Reference syntax

`op(op://vault/item/field)` takes one positional reference argument — the
`op://` scheme plus exactly three non-empty components (vault, item, field) —
as a literal, a reference (`op($REF)`) or any expansion; an optional named
`id=` argument selects the instance. Item names may contain whitespace (op
supports it — `op://Work/work email/username`); the reference reaches the
`op` CLI as a single argv entry either way.

Malformed references fail loudly at the static validation pass (literal
references) or at resolve time (evaluated references), naming the reference:
a wrong scheme, missing components, empty components or extra components
(`op`'s optional section form `op://vault/item/section/field` is not
supported — the plugin's syntax is the three-component `vault/item/field`).
`op` non-zero exits (missing item/field, locked vault, auth required) surface
as located errors naming the reference and the schema item — the failing
command's stderr (clipped) is included as the diagnostic; a failing read
produces no secret.

## Auth paths

Both paths resolve through `op read`; the active path is selected by the
`auth=` init argument (default `app`).

### App (`auth=app`, the default)

No token: `op` uses the 1Password desktop app integration — the app's own
biometric prompt (Touch ID, Windows Hello, Linux system authentication) is
the unlock surface. The path is inherently interactive: golock closes stdin
on every `op` invocation, so anything `op` would prompt for fails loudly
instead of hanging the load (never a silent hang). The service account is the
non-interactive (CI) story.

### Service account (`auth=service-account`)

The token handed over as `token=$ITEM` (the schema holds the reference, the
instance receives the value) travels to the `op` subprocess through the
`OP_SERVICE_ACCOUNT_TOKEN` **environment variable** — op's documented
mechanism — never through argv (argv is world-visible in the process list).
Service accounts require `op` CLI 2.18.0 or later and are subject to
1Password's service-account request limits.

### The auth surface the `op` child sees

Golock controls the child environment so the selected path is the path `op`
uses: every ambient 1Password auth variable (`OP_SERVICE_ACCOUNT_TOKEN`,
`OP_CONNECT_HOST`, `OP_CONNECT_TOKEN`) is stripped from every `op`
invocation — an ambient service token would override the desktop-app path,
and op documents the Connect variables taking precedence over the service
token — and the service-account token is then set from the instance
configuration. Pre-existing occurrences are removed, so the child sees
exactly the selected auth.

## Bounded reads

Resolution is invocation-bounded (the pass plugin's decision-7 shape): one
cached `op read` per **unique** reference — a duplicate reference reuses the
cached value (the plugin's scoped cache, for the process). A load resolving
N distinct references costs exactly N invocations; never one spawn per value.

`op` has batch forms (`op inject` template substitution, `op run` env
injection), but neither maps to per-item value resolution, so the plugin
reads per unique reference instead:

- `op inject` rewrites **template text**: its own `--strict`/`--no-warning`
  flags exist because a secret value can change the structure of the output
  file (multi-line secrets are routine — keys, certificates). Batching N
  values would mean a synthetic template plus a marker protocol over
  arbitrary-byte output — a mis-delivery class per-reference reads do not
  have — and values evaluated at resolve time (`op($REF)`, expansions)
  cannot be collected into a static template at all.
- A failed `op inject` fails **every** item sharing the template at once:
  the engine would locate the error at the item that triggered the batch,
  not the item owning the failing reference. Per-reference reads locate
  errors exactly (the reference and its schema item).
- `op run` injects secrets as environment variables into a child command and
  returns no values — it would mean spawning golock itself.

The handout's "when a batch call exists" condition is therefore argued: the
batch forms exist but do not map to the consumption model; the per-unique-
ref cache is the bounded shape (duplicates deduped, invocation counts
asserted in the tests).

## Errors and secret hygiene

- **Missing `op` CLI** — located error at resolve time (`exec.LookPath`),
  naming the item and the reference.
- **Parse failures / op non-zero exits** — located errors naming the
  reference (and the schema item); the failing command's stderr (clipped) is
  the diagnostic.
- **Secret hygiene** — a resolved secret appears only in the load's value
  contract (stdout / the `--agent`-redacted output). The service token never
  appears in any error, warning or log line — it travels via the child's
  env, and even an op diagnostic that echoed it is redacted before the
  stderr is clipped into an error (the clip boundary can split a token —
  redaction runs first). The error paths never dump the
  subprocess environment. The schema holds the token reference, not the
  literal.

## Security surface

- **Read-only** — the plugin execs `op read` only; it never writes to the
  vault (`op item create/edit` and friends are out of scope).
- **No shell** — every argument (the reference included) is a single `exec`
  argv entry; there is no shell interpolation anywhere in the path.
- **Token via env, never argv** — the service token reaches the `op` child
  only through `OP_SERVICE_ACCOUNT_TOKEN` in the child environment; the
  fixture tests assert it never appears in argv.
- **Closed stdin** — every `op` invocation runs with stdin closed: a prompt
  fails loudly, never hangs the load.

## Known limitations

- **Fixture-pinned CLI surface.** `op` is not installed on the development
  host: the CLI surface is pinned by a fake-`op` script fixture and verified
  against op's public command reference (`op read <reference>` with
  `--no-newline`, the `OP_SERVICE_ACCOUNT_TOKEN` mechanism, the Connect
  precedence). Re-verify against the live `op` before relying on a
  production endpoint — the reference shape, the flag and the env mechanism
  are the surface to check. The `--no-newline` flag (byte-exact secrets —
  no trailing-newline trimming) is part of that surface.
- **The app path is inherently interactive** — the desktop app's biometric
  prompt is the unlock surface; a headless environment needs the
  service-account path.
- **Three-component references only** — op's optional section component
  (`op://vault/item/section/field`) is not supported (the plugin's pinned
  syntax); such references fail loudly naming the reference.
- **Service-account request limits** — op's documented limits apply; `op
  read` with name-based references costs 3 requests per call (op's docs:
  passing item/vault IDs reduces it to 1 — not expressible in the pinned
  `vault/item/field` syntax).

## Tests

The plugin's tests run against a fake `op` CLI fixture (a shell script
recording its argv and the auth env vars per invocation, serving canned
secrets byte-exact, with exit-code, stdin-probe and partial-stdout-on-
failure knobs — the repo's
fake-CLI pattern): no real 1Password, no real `op`, no network, no real
credentials. Pipeline tests drive the real load/resolve path (declaration →
activation → resolution) for both auth paths, asserting the bounded bulk
invocation counts (N unique references, duplicates deduped), the token's
env-not-argv delivery (fixture-asserted), the ambient-auth stripping,
instance-scoped auth selection, single-argv delivery of the reference,
closed stdin, byte-exact values, the `$ITEM` handoff and secret hygiene
(resolved secret and service token absent from every error and warning
channel, token redaction from op diagnostics).

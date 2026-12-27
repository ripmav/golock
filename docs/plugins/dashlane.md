# The `dashlane` plugin (first-party, CLI)

`dl(dl://<identifier>[/<field>])` resolves a reference from a
[Dashlane](https://www.dashlane.com) vault by executing the official
[Dashlane CLI](https://cli.dashlane.com) (`dcli`) — read-only surface
(`read` only), authenticated with a service device key (CI,
non-interactive) or the CLI's own interactive login. The plugin is a
compiled-in first-party contribution
([ADR 0003](../adr/0003-plugin-strategie.md) direction (a)): no plugin
downloads, no `init()` magic, standard library only (T1). Clean-room
([ADR 0002](../adr/0002-clean-room-formate.md): varlock's Dashlane
plugin is behavioral inspiration only).

**Interface:** the `dcli` CLI exec only — the official Dashlane CLI
(`github.com/Dashlane/dashlane-cli`, the `dcli` binary), verified
against Dashlane's official docs and the CLI's public source (see
*Known limitations*).

## Quickstart

CI (service device key — the non-interactive path):

```sh
# one-time, on a machine already logged into dcli:
#   dcli devices register "ci-server"
# prints DASHLANE_SERVICE_DEVICE_KEYS=dls_... — save it OUTSIDE the
# schema (a secure note or your CI secret store); it cannot be
# retrieved later.

# .env.schema
# @plugin(dashlane)
# @initDashlane(device_key=$DASHLANE_DEVICE_KEY)

EMAIL=dl(dl://918E3113-CA48-4642-8FAF-CE832BDED6BE/password)
NOTE=dl(dl://work notes)
```

```sh
export DASHLANE_DEVICE_KEY=$(security find-generic-password ...)  # the key lives outside the schema
golock load   # EMAIL=<the field's secret>
```

Interactive (the CLI's own login):

```sh
dcli sync   # one-time: email + 2FA + master password registers the CLI device

# .env.schema
# @plugin(dashlane)
# @initDashlane()

EMAIL=dl(dl://918E3113-CA48-4642-8FAF-CE832BDED6BE/password)
```

`$DASHLANE_DEVICE_KEY` resolves before the main resolution — a
process.env value (the CI pattern: the credential lives in the
environment, the schema holds only the reference) or another schema item
works. `golock load` fails loudly when the `dcli` CLI is missing from
`PATH` (detected at resolve time, not at load).

## Declaration and init

Activate the plugin project-globally with the root decorator
`@plugin(dashlane)`, then configure it with the init decorator
`@initDashlane(...)`:

| Argument | Meaning |
|---|---|
| `device_key=` | the service device key — the whole `dls_…` credential blob `dcli devices register` prints. A `$ITEM` reference, never an inline literal (the validator enforces it); the `forEnv(...)` form is rejected (the gated value is the `"true"` flag, never a credential). OPTIONAL — without it the instance runs the CLI's interactive local-credential path. |
| `id=` | the instance id (the E10S2 lifecycle's segmentation). |

Any other argument is rejected by the plugin's validator. Two notes on
the argument names, both verified against the binding sources:

- **`device_key`, not `device-key`** — the E10S2 init-argument grammar
  (`[a-zA-Z][a-zA-Z0-9_]*`) excludes hyphens (the bitwarden `client_id`
  precedent); the validator points the hyphenated form at `device_key=`.
- **No device-id argument** — the verified `dcli` surface has no
  device-id input: the `dls_…` blob carries the device identity (the
  access key plus a base64 payload with the login, the device secret key
  and the master password). A `device_id=` would be inert.

The device key is sensitive: the validator rejects inline literals. A
`device_key=` `$ITEM` reference resolving to an empty value fails loudly
at resolve time (the declaration catches the missing argument, the
resolve the empty resolution — an empty env value would silently drop
the CLI back to its interactive path).

A `$ITEM` init reference resolves **before** the main resolution: the
referenced item's schema graph is resolved through the base resolvers
only. Process.env values, other schema items and `GOLOCK_*` builtins
work; plugin resolvers, `golock()` and `cache()` are unavailable in
init-argument values (the activation the lookup feeds is what they
read). An unknown or `--filter`-excluded reference fails loudly, naming
the item and the reference.

Instances are selected by `id` on the call
(`dl(<ref>, id=dev)`); without `id` the deterministic
current-environment default applies (zero or several matches — e.g. two
ungated instances — are loud errors naming the fix). Each instance
carries its own device key and caches (a dev and a prod key can
coexist; the same reference under two instances resolves twice —
instance-scoped caches). The plugin declared without an `@initDashlane`
decorator fails loudly at resolve time (the resolver needs an
instance — declare the init decorator, even empty for the interactive
path).

## Reference syntax

`dl(<ref>)` takes one positional reference argument plus an optional
named `id=` argument. The reference is `dcli`'s own secret-reference
URI — the shape verified against Dashlane's official docs and the CLI's
source (`src/utils/secretPath.ts`'s `parsePath`):

```text
dl://<identifier>[/<field>][?<transformer>]
```

- The **identifier** is the secret's unique ID (a UUID — `dcli password
  <title> -o json` shows it in the `id` field) or its **title** (the
  CLI searches by title; duplicate titles resolve the first match).
  There is no vault component and no item path — the identifier is the
  only addressing the CLI offers.
- The **field** is OPTIONAL: without it `dcli` resolves the whole
  secret as JSON (the CLI's documented form). This relaxes the house
  field-required precedent — the verified CLI surface makes the field
  optional, and the plugin implements the verified shape (the
  empty-component rule still holds: `dl://id/` is a loud error).
- The optional **?transformer** query (`?otp`, `?otp+expiry`,
  `?otp_uri`, `?otp_uri+expiry`, `?json=<JSONPath>`) rides through to
  the CLI unchanged — the CLI owns the transformer grammar; an unknown
  transformer fails at the CLI and surfaces as a located error naming
  the reference.

The reference may be a literal, a reference (`dl($REF)`) or any
expansion; titles may contain whitespace (Dashlane titles support
spaces; an unquoted call argument cannot, so a spaced title rides an
item reference); the reference reaches the `dcli` CLI as a single argv
entry either way. The `dl://` scheme is required (the CLI's `parsePath`
rejects anything else).

Malformed references fail loudly at the static validation pass (literal
references) or at resolve time (evaluated references), naming the
reference: a missing scheme, an empty component or more than two
slash-separated components (a title cannot contain `/`). `dcli` non-zero
exits (unknown item, unknown field, wrong or expired device key, missing
vault) surface as located errors naming the reference and the schema
item — the failing command's stderr (clipped, device-key-redacted) is
included as the diagnostic; a failing read produces no secret.

## Auth: the service device key and the interactive login

Two paths, both the official CLI's:

- **Service device key (CI, non-interactive).** `dcli devices register
  "<name>"` — run once on a logged-in machine, it validates the
  registration with a second factor and prints the credential
  `DASHLANE_SERVICE_DEVICE_KEYS=dls_<deviceAccessKey>_<payload>` (the
  payload carries the login, the device secret key and the master
  password — save it; it cannot be retrieved later). The plugin hands
  that value over as `device_key=$ITEM` (the schema holds the reference,
  the instance receives the value) and delivers it to the `dcli`
  subprocess through the **`DASHLANE_SERVICE_DEVICE_KEYS` environment
  variable** — the CLI's documented mechanism (the CLI reads it at every
  startup; `dcli`'s own GitHub Action uses exactly this form in CI) —
  never through argv (argv is world-visible in the process list;
  fixture-asserted). The key rides **every** invocation's env: there is
  no login step that consumes it once.
- **Interactive (the CLI's own login).** Without `device_key=` the
  plugin runs `dcli read` against the CLI's local credential store —
  the device registered by a prior `dcli sync` (email + 2FA + master
  password). stdin stays closed on every invocation: an unauthenticated
  or locked CLI degrades to a prompt that fails loudly, never hangs the
  load. Headless CI uses the device-key path.

### The auth surface the `dcli` child sees

Golock controls the child environment so the selected auth is the auth
the CLI uses: every ambient `DASHLANE_SERVICE_DEVICE_KEYS` occurrence is
stripped from every invocation (an ambient device key would replace the
selected auth) and the instance's key is then set when configured — the
child sees exactly the selected auth, or none (the interactive path).
The CLI's other env inputs (e.g. its `DASHLANE_MASTER_PASSWORD`) are
neither set nor stripped by the plugin: the plugin's auth surface is the
service device key alone.

## Bounded reads

Resolution is invocation-bounded: one cached `dcli read` per **unique
reference** — a duplicate reference reuses the cached value (the
plugin's scoped cache, for the process). A load resolving N distinct
references costs N invocations; never one spawn per value (invocation
counts are asserted in the tests).

`dcli` has **no batch read form** for per-item value resolution: `read`
takes exactly one reference, while `exec` and `inject` resolve
references into a child command's environment or a template file — they
return no values to the caller (they would mean spawning golock itself
or processing a template, not fetching one secret), and `password`,
`note`, `secret` and `id` are interactive viewers (clipboard/text
output, filter arguments — not per-reference value reads). The
per-unique-ref cache is therefore the bounded shape (the pass
decision-7 / 1password Option B / proton-pass decision-6 / keepass
precedent). The device key rides the env on every invocation: no
re-prompting, no session state to establish — `dcli` has no
session-establishing command for env credentials (it reads the env at
every startup), so unlike the proton-pass plugin there is no login step
and no scoped session directory.

## Value contract

`dcli read <ref>` prints the resolved value followed by exactly one
newline (the CLI's winston console-transport shape); the plugin trims
exactly one trailing newline — a secret's own trailing newline survives
byte-exact (a value ending in a newline is printed as two newlines and
the trim recovers the original). Without a field component the value is
the **whole secret as JSON** (the CLI's documented form); with a
transformer query the value is the transformed output (e.g. `?otp`
resolves a one-time password). An unknown item or field fails at the
CLI (`No matching item found` / `No matching field found`) and surfaces
as a located error.

## Errors and secret hygiene

- **Missing `dcli` CLI** — located error at resolve time
  (`exec.LookPath`), naming the item and the reference.
- **Parse failures / CLI non-zero exits** — located errors naming the
  reference (and the schema item); the failing command's stderr
  (clipped) is the diagnostic.
- **Secret hygiene** — a resolved secret appears only in the load's
  value contract (stdout / the `--agent`-redacted output). The device
  key never appears in any error, warning or log line — it travels via
  the child's env, and even a CLI diagnostic that echoed it is redacted
  before the stderr is clipped into an error (the clip boundary can
  split a key — redaction runs first). The error paths never dump the
  subprocess environment. The schema holds the device-key reference,
  not the literal.

## Security surface

- **Read-only** — the plugin execs `dcli read` only; it never writes to
  the vault (`dcli backup`, device registration and the team commands
  are out of scope).
- **No shell** — every argument (the reference included) is a single
  `exec` argv entry; there is no shell interpolation anywhere in the
  path.
- **Device key via env, never argv** — the key reaches the `dcli` child
  only through `DASHLANE_SERVICE_DEVICE_KEYS` in the child environment;
  the fixture tests assert it never appears in argv.
- **Closed stdin** — every `dcli` invocation runs with stdin closed: a
  prompt fails loudly, never hangs the load.
- **Ambient auth stripped** — an ambient `DASHLANE_SERVICE_DEVICE_KEYS`
  never reaches the child; the selected auth is the declared one.

## Known limitations

- **Fixture-pinned CLI surface.** `dcli` is not installed on the
  development host: the CLI surface is pinned by a fake-`dcli` script
  fixture and verified against Dashlane's official docs (`cli.dashlane.
  com` — the source in `github.com/Dashlane/dashlane-cli`'s
  `documentation/pages`: the `read` command's `dl://` reference syntax
  with the optional field and transformer query, the `dcli devices
  register` service-device-key flow, the `DASHLANE_SERVICE_DEVICE_KEYS`
  env mechanism, the interactive `dcli sync` login) and the CLI's
  public source (`src/index.ts` — the `dcli` binary name and the env
  credentials read at startup; `src/utils/secretPath.ts` — the
  reference grammar; `src/utils/deviceCredentials.ts` — the `dls_…`
  blob format; `src/modules/crypto/keychainManager.ts` — the
  non-interactive device-credential path; `src/command-handlers/read.ts`
  + `src/modules/database/vaultContent.ts` + `src/logger.ts` — the read
  output shape and the not-found diagnostics). Two deviations from the
  binding sources found during verification, both implemented per the
  verified surface and flagged in the task report: the reference's field
  component is OPTIONAL in the CLI (the house precedent requires it —
  the plugin accepts the CLI's whole-secret JSON form), and there is no
  device-id input (the `dls_…` blob carries the device identity; the
  init argument is `device_key=` alone — and `device-key=` is not
  implementable at all: the E10S2 init-argument grammar excludes
  hyphens). Re-verify against the live `dcli` before relying on a
  production vault.
- **The CLI's stdout is not value-pure in every configuration.** The
  CLI logs through winston's console transport (stdout) — e.g. its
  hourly auto-sync during `dcli read` logs a success line before the
  value. The fixture pins the documented value-plus-one-newline shape;
  if the installed CLI emits extra stdout lines for your
  configuration, the resolved value carries them — verify against the
  installed CLI (the same re-verify note as above).
- **The service device key lifecycle is OUT OF SCOPE for E10S3** (the
  handout's requirement to document it): rotation and revocation of
  service device keys are operator actions outside the plugin — the
  plugin consumes the key exactly as declared. Revoking a device
  (`dcli devices remove`) or regenerating the credential changes what
  the schema's `device_key=$ITEM` must resolve to; the plugin neither
  rotates, revokes nor validates the key's format (the CLI rejects a
  malformed `dls_…` value loudly).
- **The CLI needs its local vault database.** `dcli read` resolves from
  the CLI's local (encrypted) vault store — on a fresh CI host the
  device-key path establishes it; an unauthenticated interactive path
  fails loudly (closed stdin), never hangs.
- **No auto-inference** — the plugin resolves exact references
  (`dl://<identifier>[/<field>]`); an unknown identifier or field is a
  loud CLI error, not a search (the handout does not require inference;
  the CLI's own title search is the first-match semantics above).

## Tests

The plugin's tests run against a fake `dcli` CLI fixture (a shell
script recording its argv and the service-device-key env per
invocation, serving canned secrets byte-exact through the CLI's
value-plus-one-newline output shape, with exit-code, stdin-probe and
partial-stdout-on-failure knobs — the repo's fake-CLI pattern): no real
Dashlane, no real `dcli`, no network, no real credentials. Pipeline
tests drive the real load/resolve path (declaration → activation →
resolution), asserting the bounded bulk invocation counts (N unique
references, duplicates deduped), the device key's env-not-argv delivery
(fixture-asserted), the ambient-auth stripping, the interactive
(no-device-key) path, instance-scoped auth and cache selection, the
field-less and transformer reference forms reaching the CLI unchanged,
single-argv delivery of the reference, closed stdin, byte-exact values,
the `$ITEM` handoff and secret hygiene (resolved secret and device key
absent from every error and warning channel, device-key redaction from
CLI diagnostics — including across the clip boundary).

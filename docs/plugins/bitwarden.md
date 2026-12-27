# The `bitwarden` plugin (first-party, REST + CLI)

`bitwarden(<cipher>/<field>)` resolves a reference from Bitwarden — the cloud
secrets manager or a Vaultwarden-compatible deployment — through **two
backends**: the secrets-manager REST API with a machine token (primary, the
default, CI-friendly) and the `bw` CLI (secondary, bw's own auth). The plugin
is a compiled-in first-party contribution ([ADR 0003](../adr/0003-plugin-strategie.md)
direction (a)): no plugin downloads, no `init()` magic, standard library only
(T1). Clean-room ([ADR 0002](../adr/0002-clean-room-formate.md): varlock's
Bitwarden plugin is behavioral inspiration only).

## Quickstart

```sh
# .env.schema
# @plugin(bitwarden)
# @initBitwarden(client_id=$BW_CLIENT_ID, client_secret=$BW_CLIENT_SECRET, organization=abc123)

DB_PASSWORD=bitwarden(Database Prod/password)
```

```sh
golock load   # DB_PASSWORD=<the cipher's password>
```

`$BW_CLIENT_ID`/`$BW_CLIENT_SECRET` resolve before the main resolution —
process.env values (the CI pattern: the credentials live in the environment,
the schema holds only the references) or other schema items work. `golock
load` fails loudly when the selected backend is unavailable.

## Declaration and init

Activate the plugin project-globally with the root decorator `@plugin(bitwarden)`,
then configure it with the init decorator `@initBitwarden(...)`:

| Argument | Meaning |
|---|---|
| `client_id=` | the machine-token client id — a `$ITEM` reference, never an inline literal (the validator enforces it). Required unless `backend=cli`. |
| `client_secret=` | the machine-token client secret — a `$ITEM` reference, never an inline literal. Required unless `backend=cli`. |
| `server=` | the REST base URL override for self-hosted / Vaultwarden-compatible deployments (optional; default `https://vault.bitwarden.com`). A literal or a `$ITEM` reference. Changes the host only — TLS verification is never disabled. An explicit `http://` URL is accepted: the machine-token exchange and the bearer tokens then travel in cleartext (legitimate for a local Vaultwarden development server; use `https://` for anything beyond it). |
| `backend=` | `rest` (the default) or `cli` — a literal or a `$ITEM` reference resolving to one. `forEnv(...)` gating is rejected: backend is not a boolean flag (the gated value is the `"true"` flag, never a backend name). |
| `organization=` | the secrets-manager organization the ciphers live in (optional). The REST title inference needs it (the organization listing is the title source); the CLI backend passes it as `bw list items --organizationid`. |
| `id=` | the instance id (the E10S2 lifecycle's segmentation; `forEnv(<env>)` gating works as usual). |

Any other argument is rejected by the plugin's validator. The machine-token
credentials are sensitive: the validator rejects inline literals (and the
`forEnv(...)` form, whose gated value is the `"true"` flag, never a
credential) — pass a `$ITEM` reference. The rest backend (also the default)
requires both credentials at declaration; an indirect `backend=` (a `$ITEM`
reference) cannot be known at declaration time, so such a decorator must
carry them too. `backend=forEnv(...)` is rejected at declaration: the gated
value is the `"true"` flag, never a backend name, and on the explicit `id=`
path a gated-off argument would silently fall back to the default.

A `$ITEM` init reference resolves **before** the main resolution: the
referenced item's schema graph is resolved through the base resolvers only.
Process.env values, other schema items and `GOLOCK_*` builtins work; plugin
resolvers, `golock()` and `cache()` are unavailable in init-argument values
(the activation the lookup feeds is what they read). An unknown or
`--filter`-excluded reference fails loudly, naming the item and the reference.

Instances are selected by `id` on the call (`bitwarden(<ref>, id=dev)`);
without `id` the deterministic current-environment default applies (zero or
several matches — e.g. two ungated instances — are loud errors naming the
fix). Each instance keeps its own access token and caches.

## Reference syntax

`bitwarden(<cipher>/<field>)` takes one positional reference — split at the
LAST `/`, so a title may contain `/` (a field may not) — plus an optional
named `id=` argument. The reference is a literal (`bitwarden(db/password)`),
a reference (`bitwarden($REF)`) or any expansion; a title containing
whitespace cannot be a literal call argument (the parser rejects unquoted
whitespace in call arguments — the E1S6 limitation the pass plugin shares),
so pass it through a `$ITEM` reference.

- `<cipher>` is a cipher **id** or an item **title**: an exact id match
  wins; otherwise every title containing the reference as a
  case-sensitive substring is a candidate. A **unique** candidate
  resolves; several candidates are an error listing them (never guess
  silently); zero candidates are an error. Both name the reference.
  Titles are NOT unique (duplicated/renamed items are routine), so an
  exact title is not special-cased: a reference matching several titles
  is an error even when one matches it exactly — the cipher id is the
  disambiguation.
- `<field>` is REQUIRED: `password`, `username`, or a custom field name
  (exact match). A missing field part or an empty component is a loud error
  naming the reference. A field that exists but is empty resolves to the
  empty value; an absent field is an error.

Both backends resolve the SAME reference syntax.

## Backends

### REST (the default)

The machine-token flow against the Bitwarden secrets-manager API
(`https://vault.bitwarden.com` by default, `server=` overrides it):

1. **Machine-token exchange** — `POST /identity/connect/token` with the
   `client_credentials` grant (client_id/client_secret from the `$ITEM`
   init references). The access token is cached in the plugin's scoped
   cache: **one exchange per resolve pass per instance, never per value**.
2. **Cipher resolution** — with `organization=`: one cached listing
   (`GET /api/ciphers/organizationid/<org>`, pagination followed) feeds the
   id/title inference, then one cached fetch per resolved cipher
   (`GET /api/ciphers/<id>`). Without `organization=` the reference is
   fetched directly as a cipher id (`GET /api/ciphers/<ref>`) — title
   matching needs the organization listing, and a 404 says so.
3. **Field extraction** — `password`/`username` read the cipher's login
   object; anything else matches a custom field name.

A rejected token exchange (HTTP 401/403) is a loud error pointing at the
`client_id`/`client_secret` credentials; other non-2xx responses report the
status only.

### CLI (`backend=cli`)

Execs `bw` with **bw's own auth** (a `bw login`/`bw unlock` session, or the
API-key configuration — golock manages no credentials for this path; an
unconfigured bw fails loudly at the listing). Resolution is invocation-
bounded, mirroring the pass plugin: one cached `bw list items` per instance
(`--organizationid <org>` when `organization=` is set) feeds the inference,
and one cached `bw get item <id>` per resolved item carries the value. Every
argument is a single `exec` argv entry (no shell interpolation); stdin stays
closed, so bw never prompts mid-load.

## Caching and bounded bulk

One load resolves one snapshot of the backend: the access token (REST), the
listing (both backends) and the per-cipher/per-item values live in the
plugin's scoped cache for the process. A load resolving N distinct ciphers
costs one token exchange + one listing + N value fetches (REST) or one
listing + N item fetches (CLI); repeated references to the same cipher reuse
the cached value.

## Errors and secret hygiene

- **Located errors naming the reference** — parse errors, HTTP non-2xx, bw
  non-zero exits, malformed JSON, a missing `bw` on PATH (detected at resolve
  time via `exec.LookPath`, not at load) and an unavailable selected backend
  all fail the load with an error naming the reference and the item.
- **Response bodies are never quoted** — an HTTP error reports the status,
  not the body (a failure body can echo credential material); a failing bw
  invocation's stderr surfaces clipped (~200 bytes), like the pass plugin's
  GPG diagnostics.
- **Secret hygiene** — a resolved secret appears only in the load's value
  contract (stdout / the `--agent`-redacted output). The client secret, the
  client id and the access token never appear in an error, a warning or a log
  line; the schema holds the `$ITEM` references, not the literals.

## Security surface

- **Read-only** — the plugin fetches ciphers/items; it never writes to
  Bitwarden (write operations are out of scope).
- **No shell** — every bw argument (the item id included) is a single `exec`
  argv entry; there is no shell interpolation anywhere in the path.
- **TLS verification always ON** — `server=` changes the host, never the
  verification; no `InsecureSkipVerify` exists in the plugin. An explicit
  `http://` server is accepted without rejection — there is then no TLS
  at all (nothing to verify): the machine-token credentials and the
  access tokens travel in cleartext, so use `https://` for anything
  beyond a local development server.
- **Credentials stay out of the schema** — the validator rejects inline
  literals for the machine-token credentials; errors never echo credential
  values.

## Known limitations

- **Fixture-pinned backend surfaces.** `bw` is not installed on the development
  host and no live Bitwarden/Vaultwarden instance is reachable from the tests:
  the CLI surface is pinned by a fake-`bw` script fixture and the REST surface
  by `httptest` fakes modelled on Bitwarden's public API docs (clean-room).
  Re-verify both against the live docs (`bw`'s own help/docs; the Bitwarden
  secrets-manager API docs) before relying on a production endpoint — the
  endpoint paths, the grant/scope shape and the item JSON field names are the
  surface to check.
- **Title inference is title-only** — substring matching applies to item
  titles, not cipher ids (an id must match exactly).
- **No OAuth refresh** — the machine-token grant only; the access token lives
  for the resolve pass (a load is short-lived, so expiry handling is out of
  scope).

## Tests

The plugin's tests run against an `httptest` fake of the REST surface (token
exchange, organization listing, cipher fetch — with status/body knobs,
request counters and adversarial error bodies) and a fake `bw` CLI fixture
(a shell script recording its argv and serving canned items, the repo's
fake-CLI pattern): no real Bitwarden, no Vaultwarden, no network, no real
credentials. Pipeline tests drive the real load/resolve path (declaration →
activation → resolution) for both backends, asserting the token-cache count
(N values, one exchange), bounded bulk invocations, instance isolation,
single-argv delivery, closed stdin, the `$ITEM` handoff and secret hygiene
(resolved value, client secret and access token absent from every error and
warning channel).

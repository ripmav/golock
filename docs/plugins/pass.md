# The `pass` plugin (first-party, CLI)

`pass(<entry>)` resolves a reference from the standard unix [pass](https://passwordstore.org)
password store — the GPG-encrypted file tree under `~/.password-store` by default — by
executing the `pass` CLI. The plugin is a compiled-in first-party contribution
([ADR 0003](../adr/0003-plugin-strategie.md) direction (a)): no plugin downloads, no
`init()` magic, standard library only (T1). Auth is the user's existing GPG keyring —
golock never handles key material, and decryption is `pass`'s job (clean-room,
[ADR 0002](../adr/0002-clean-room-formate.md): varlock's pass plugin is behavioral
inspiration only).

## Quickstart

```sh
# .env.schema
# @plugin(pass)
# @initPass(store=/home/u/.password-store)

EMAIL=pass(work/email)
```

```sh
golock load   # EMAIL=<the entry's secret>
```

Without `store=`, the resolution order is `PASSWORD_STORE_DIR` → `~/.password-store`.
`golock load` fails loudly when the `pass` CLI is not on `PATH` (detected at resolve
time, not at load).

## Declaration and init

Activate the plugin project-globally with the root decorator `@plugin(pass)`, then
configure it with the init decorator `@initPass(...)`:

| Argument | Meaning |
|---|---|
| `store=` | the store directory (optional). A literal path or a `$ITEM` reference — the schema holds the reference, the instance receives the resolved value. |
| `id=` | the instance id (the E10S2 lifecycle's segmentation; `forEnv(<env>)` gating works as usual). |

Any other argument is rejected by the plugin's validator (the GPG keyring is the auth —
there is no secret input; a future secret-carrying argument would be a `$ITEM`
reference, never a literal). The init decorator's argument list is comma-separated — a
store path containing a comma cannot be expressed literally; pass it through a `$ITEM`
reference instead.

A `store=` `$ITEM` reference resolves **before** the main resolution: the referenced
item's schema graph is resolved through the base resolvers only. Process.env values,
other schema items and `GOLOCK_*` builtins work; plugin resolvers, `golock()` and
`cache()` are unavailable in init-argument values (the activation the lookup feeds is
what they read). An unknown or `--filter`-excluded reference fails loudly, naming the
item and the reference.

Instances are selected by `id` on the call (`pass(<entry>, id=dev)`); without `id` the
deterministic current-environment default applies (zero or several matches — e.g. two
ungated instances — are loud errors naming the fix).

## Reference syntax and auto-inference

`pass(<entry>)` takes one positional entry argument — the entry path in the store
(`work/email`) — as a literal, a reference (`pass($ENTRY)`) or any expansion; an
optional named `id=` argument selects the instance.

Auto-inference is on by default (there is no opt-out flag yet):

1. **Exact match** — a store entry equal to `<entry>` wins.
2. **Substring match** — otherwise every store entry containing `<entry>` as a
   substring (case-sensitive) is a candidate. A **unique** candidate resolves.
3. **Loud errors** — several candidates: an error listing them all (never guess
   silently); zero candidates: an error. Both name the reference and the store.

## Bulk reads and caching

Resolution is invocation-bounded: one `pass ls` listing per store feeds inference for
many entries (cached in the plugin's scoped cache for the process), and one `pass show`
per resolved entry (also cached — a repeated reference to the same entry reuses the
value). A load resolving N distinct entries costs exactly one listing plus N shows.

## Errors and secret hygiene

- **Missing `pass` CLI** — located error at resolve time (`exec.LookPath`), naming the
  item and the reference.
- **GPG failure / locked store** — the failing command's stderr (clipped) surfaces in a
  located error naming the reference and the store; the store's entry never leaks (a
  failing `show` produces no value). `pass` runs with stdin closed: a locked store
  fails loudly instead of prompting mid-load.
- **Secret hygiene** — a resolved secret appears only in the load's value contract
  (stdout / the `--agent`-redacted output). It never appears in an error, a warning or
  a log line; the schema holds the reference, not the literal.

## Security surface

- **Read-only** — the plugin execs `pass show` / `pass ls` only; it never writes to the
  store (`pass insert` and friends are out of scope).
- **No shell** — every argument (the entry included) is a single `exec` argv entry;
  there is no shell interpolation anywhere in the path.
- **Store isolation** — the resolved store directory is exported to the `pass` child as
  `PASSWORD_STORE_DIR` (pre-existing occurrences replaced), so two instances with
  different `store=` values read different stores; their caches key apart.

## Tests

The plugin's tests run against a fake `pass` CLI fixture (a shell script recording its
argv and serving canned entries/secrets, the repo's fake-CLI pattern): no real store, no
GPG key, no network. Pipeline tests drive the real load/resolve path (declaration →
activation → resolution), asserting invocation counts for bulk reads, single-argv
delivery of the entry, store-directory resolution and secret hygiene.
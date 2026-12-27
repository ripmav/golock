# The `keepass` plugin (first-party, CLI)

`keepass(<entry-path>/<field>)` resolves a reference from a
[KeePass](https://keepassxc.org) (KDBX) database by executing
[keepassxc-cli](https://keepassxc.org/docs/) — read-only surface
(`show` only), authenticated with the database password and/or a key
file. The plugin is a compiled-in first-party contribution
([ADR 0003](../adr/0003-plugin-strategie.md) direction (a)): no plugin
downloads, no `init()` magic, standard library only (T1). Clean-room
([ADR 0002](../adr/0002-clean-room-formate.md): varlock's KeePass
plugin is behavioral inspiration only).

**Interface:** `keepassxc-cli` exec only. Direct KDBX-4.0 parsing is
out of scope (the binary-format + KDF effort — KDBX4 = KDBX3 + HMAC
block + inner header + compressed XML + Argon2/AES/KDF variants; the
handout's default: the CLI "suffices", WP E10S3 decision 3).

## Quickstart

```sh
# .env.schema
# @plugin(keepass)
# @initKeepass(db=$KC_DB, password=$KC_DB_PASSWORD)

EMAIL=keepass(Email/Google/google@example.com/password)
GIT_USER=keepass(Email/Google/google@example.com/username)
```

```sh
export KC_DB=~/secrets.kdbx
export KC_DB_PASSWORD=$(pass show secrets/db-password)   # the password lives outside the schema
golock load   # EMAIL=<the field's secret>
```

`$KC_DB` / `$KC_DB_PASSWORD` resolve before the main resolution — a
process.env value (the CI pattern: the credential lives in the
environment, the schema holds only the reference) or another schema item
works. `golock load` fails loudly when the `keepassxc-cli` CLI is
missing from `PATH` (detected at resolve time, not at load).

Key-file auth swaps the password for a key-file path:

```sh
# @initKeepass(db=$KC_DB, keyfile=$KC_KEYFILE)          # key file only
# @initKeepass(db=$KC_DB, password=$KC_DB_PASSWORD, keyfile=$KC_KEYFILE)   # both
```

## Declaration and init

Activate the plugin project-globally with the root decorator
`@plugin(keepass)`, then configure it with the init decorator
`@initKeepass(...)`:

| Argument | Meaning |
|---|---|
| `db=` | the database path — required, explicit, no implicit discovery. A literal path or a `$ITEM` reference (a path is not a secret). |
| `password=` | the database password — a `$ITEM` reference, never an inline literal (the validator enforces it); the `forEnv(...)` form is rejected (the gated value is the `"true"` flag, never a credential). |
| `keyfile=` | the key-file **path** — the same `$ITEM` enforcement (the handout hands both credentials over as references; the path in argv is fine — it is not the secret). |
| `id=` | the instance id (the E10S2 lifecycle's segmentation; `forEnv(<env>)` gating works as usual). |

At least one of `password=` / `keyfile=` is required at declaration —
the auth matrix: password-only, key-file-only or both. The CLI's
composite key needs at least one key, and a database without either is
not reachable through the declared credentials. Any other argument is
rejected by the plugin's validator.

An empty `password=` resolution is **passed through** — KeePassXC
supports databases without a password key (an empty password line rides
stdin); an empty `keyfile=` resolution is a loud error (an empty key-file
path would make the CLI skip the key file silently instead of failing).
An empty `db=` resolution is a loud error too (the declaration catches
the missing argument, the resolve the empty resolutions).

A `$ITEM` init reference resolves **before** the main resolution: the
referenced item's schema graph is resolved through the base resolvers
only. Process.env values, other schema items and `GOLOCK_*` builtins
work; plugin resolvers, `golock()` and `cache()` are unavailable in
init-argument values (the activation the lookup feeds is what they
read). An unknown or `--filter`-excluded reference fails loudly, naming
the item and the reference.

Instances are selected by `id` on the call
(`keepass(<ref>, id=dev)`); without `id` the deterministic
current-environment default applies (zero or several matches — e.g. two
ungated instances — are loud errors naming the fix). Each instance
carries its own auth and caches (a password-only and a key-file
instance can coexist; the same reference under two instances resolves
twice — instance-scoped caches).

## Reference syntax

`keepass(<ref>)` takes one positional reference argument plus an
optional named `id=` argument. The reference is
`<entry-path>/<field>` — the LAST slash-separated component is the
entry field (an attribute name: `password`, `username`, `url`, `notes`
or a custom attribute), everything before it is the entry path (the
group chain + the entry name — keepassxc's own path model, e.g.
`Email/Google/google@example.com`). The field is required (the
bitwarden precedent — no implicit password default); multiple slashes
in the entry path are the group hierarchy.

The reference may be a literal, a reference (`keepass($REF)`) or any
expansion; entry names may contain whitespace (KeePassXC titles
support spaces); the entry path reaches the `keepassxc-cli` CLI as a
single argv entry either way, and keepassxc's own `findEntryByPath`
defines its resolution semantics (a path containing `/` is anchored at
the root; a path without `/` matches the first entry with that title).

Malformed references fail loudly at the static validation pass (literal
references) or at resolve time (evaluated references), naming the
reference: a missing field part (no `/` at all) or an empty half
(leading/trailing slash). `keepassxc-cli` non-zero exits (missing
entry, unknown attribute, wrong password, missing key file, missing
database) surface as located errors naming the reference and the schema
item — the failing command's stderr (clipped, password-redacted) is
included as the diagnostic; a failing read produces no secret.

## Auth: the password and the key file

The credentials handed over as `password=$ITEM` / `keyfile=$ITEM` (the
schema holds the references, the instances receive the values) are
delivered to `keepassxc-cli` the way the CLI documents them — verified
against its public docs and source (see *Known limitations*):

- **The database password travels via the CLI's stdin mechanism —
  never argv.** `keepassxc-cli show` prompts "Enter password to unlock
  …" and reads exactly one line from stdin (its `Utils::getPassword`);
  there is no password flag and no password env var in the shipped CLI.
  The plugin writes the password line to the child's stdin; argv is
  world-visible in the process list, so it never carries the password
  (fixture-asserted). The password must be single-line: the CLI's stdin
  mechanism reads one line.
- **The key-file path rides the documented `--key-file <path>` flag**
  (short `-k`). A path is not the secret; the key-file CONTENTS are
  never read by the plugin — the CLI loads them from the path, so they
  cannot surface from the plugin.
- **`--no-password` deactivates the password key when no `password=`
  is configured.** The CLI's composite key hashes every key it holds
  (`CompositeKey::rawKey`), so an extra (empty) password key would
  corrupt key-file-only auth. With `--no-password` the CLI reads no
  stdin at all.

The auth matrix — all three work through the CLI (pipeline-tested):

| Instance auth | Invocation |
|---|---|
| `password=` only | `show --attributes <field> <db> <entry>` — the password line via stdin |
| `keyfile=` only | `show --attributes <field> --key-file <path> --no-password <db> <entry>` — no stdin read |
| both | `show --attributes <field> --key-file <path> <db> <entry>` — the password line via stdin |

### The auth surface the `keepassxc-cli` child sees

keepassxc-cli has **no auth env mechanism** — the only password env
read in its source belongs to AFL fuzz builds (`KEEPASSXC_AFL_PASSWORD`,
compiled only under `__AFL_COMPILER`), not the shipped CLI. Auth is
stdin + flags alone, so the plugin passes the process environment
untouched: there is no ambient auth to strip (unlike the pass,
proton-pass and 1password plugins, whose CLIs read auth env vars). The
child's stdin carries the password line and then closes; the CLI reads
exactly one line.

## Bounded reads

Resolution is invocation-bounded: one cached `keepassxc-cli show` per
**unique reference** (entry path + field) — a duplicate reference reuses
the cached value (the plugin's scoped cache, for the process). A load
resolving N distinct references costs N invocations; never one spawn per
value (invocation counts are asserted in the tests).

keepassxc-cli has **no persistent-session or bulk-value mode**: every
`show` invocation re-opens the database (the CLI's nature — even its
interactive `open` mode is a separate shell, not a value-returning
batch form). The bounded shape is therefore one cached invocation per
unique reference — the pass decision-7 / 1password Option B /
proton-pass decision-6 precedent. The password rides via stdin on every
invocation: no re-prompting. Two fields of one entry are two
invocations (each `show --attributes <field>` serves exactly one value;
a combined multi-attribute read would corrupt a line-split read for
multi-line field values such as `notes`).

## Value contract

`keepassxc-cli show --attributes <field> <db> <entry>` prints the
field's value followed by exactly one newline (the CLI's `endl` shape);
the plugin trims exactly one trailing newline — a secret's own trailing
newline survives byte-exact (a value ending in a newline is printed as
two newlines and the trim recovers the original). A protected attribute
(e.g. `password`) is shown **in clear text when requested explicitly
via `--attributes`** (the CLI's documented behavior); the default
summary without `--attributes` prints `PROTECTED` instead — the plugin
always requests the field explicitly. An unknown attribute or an
ambiguous (case-insensitive) match fails at the CLI with a diagnostic
surfaced as a located error.

## Errors and secret hygiene

- **Missing `keepassxc-cli` CLI** — located error at resolve time
  (`exec.LookPath`), naming the item and the reference.
- **Parse failures / CLI non-zero exits** — located errors naming the
  reference (and the schema item); the failing command's stderr
  (clipped) is the diagnostic. Wrong password, missing key file,
  missing entry, missing database all surface this way.
- **Secret hygiene** — a resolved secret appears only in the load's
  value contract (stdout / the `--agent`-redacted output). The database
  password never appears in any error, warning or log line — it travels
  via the child's stdin, and even a CLI diagnostic that echoed it is
  redacted before the stderr is clipped into an error (the clip boundary
  can split a password — redaction runs first). The key-file contents
  are never read by the plugin, so they cannot surface from it. The
  error paths never dump the subprocess environment. The schema holds
  the credential references, not the literals.

## Security surface

- **Read-only** — the plugin execs `keepassxc-cli show` only; it never
  writes to the database (add/edit/rm and friends are out of scope).
- **No shell** — every argument (the entry path and the field included)
  is a single `exec` argv entry; there is no shell interpolation
  anywhere in the path.
- **Password via stdin, never argv** — the password reaches the
  `keepassxc-cli` child only through its stdin mechanism; the fixture
  tests assert it never appears in argv.
- **Key-file contents never touch the plugin** — the CLI loads the key
  file from the path; the plugin only passes the path (not the secret).
- **Env untouched** — keepassxc-cli has no auth env mechanism, so the
  plugin neither strips nor sets environment variables; auth is stdin +
  flags alone.

## Known limitations

- **Fixture-pinned CLI surface.** `keepassxc-cli` is not installed on
  the development host: the CLI surface is pinned by a fake-`keepassxc-cli`
  script fixture and verified against KeePassXC's public documentation
  (the official man pages at `man.archlinux.org` / `manpages.debian.org`
  — generated from the CLI's own help: the `show [options] <database>
  <entry>` syntax, the `-k, --key-file <path>` and `--no-password`
  options, the `-a, --attributes <attribute>` selection — and the
  official source at `github.com/keepassxreboot/keepassxc` to pin the
  details the docs leave open: the password prompt + single-line stdin
  read (`src/cli/Utils.cpp`), the composite key hashing every key it
  holds (`src/keys/CompositeKey.cpp` — why `--no-password` is required
  for key-file-only auth), the `show` output shapes and error messages
  (`src/cli/Show.cpp`), the canonical invocation and value-plus-newline
  output (`tests/TestCli.cpp`), and the entry-path semantics
  (`src/core/Group.cpp`'s `findEntryByPath`)). Re-verify against the
  live `keepassxc-cli` before relying on a production database.
  Two surface notes found during verification: the handout guessed a
  `--key-file-file` flag — the CLI's actual flag is `--key-file` (the
  value name is `path`); and there is no `locate` subcommand in
  keepassxc-cli (the search command is `search` — the plugin needs
  neither: it resolves exact entry paths with `show`).
- **The database re-opens per invocation.** keepassxc-cli has no
  session mode for value reads — every `show` re-opens the database
  (KDF + decryption). The cache dedupes identical references; distinct
  references each pay one open (the CLI's nature).
- **Single-line database passwords.** The CLI's stdin mechanism reads
  exactly one line; a password containing a newline is truncated by the
  CLI (surfacing as a loud wrong-password error, never a silent
  mismatch).
- **No auto-inference** — the plugin resolves exact entry paths
  (`<entry-path>/<field>`); an entry-path the CLI cannot find is a loud
  error, not a search (the handout does not require inference).

## Tests

The plugin's tests run against a fake `keepassxc-cli` CLI fixture (a
shell script recording its argv and the stdin password line per
invocation, serving canned entries through the CLI's value-plus-newline
output shape, with auth-failure, missing-entry, missing-key-file,
missing-database and partial-stdout-on-failure knobs — the repo's
fake-CLI pattern): no real KeePassXC, no real `keepassxc-cli`, no
network, no real credentials. Pipeline tests drive the real load/resolve
path (declaration → activation → resolution), asserting the three-way
auth matrix (password-only, key-file-only, password+keyfile), the
bounded bulk invocation counts (N unique references, duplicates deduped;
the same entry's fields fetched per field), the password's stdin-not-argv
delivery (fixture-asserted), the `--no-password` key-file-only form,
instance-scoped auth and cache selection, single-argv delivery of the
entry path, byte-exact values, the `$ITEM` handoff and secret hygiene
(resolved secret absent from every error channel; database password and
key-file contents absent from every output channel; password redaction
from CLI diagnostics — including across the clip boundary).

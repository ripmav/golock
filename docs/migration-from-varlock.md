# Migrating from varlock

`golock migrate` is a one-time converter from a varlock project directory
(`.env.schema` + `.env.*` files) into the golock format. The converted
project passes `golock load`; varlock-encrypted values are re-encrypted
through varlock-CLI mediation or marked for re-entry.

```bash
# 1. Generate a golock key pair FIRST (re-encryption target).
golock generate-key

# 2. Preview every planned change — writes nothing.
golock migrate --dry-run .

# 3. Convert in place.
golock migrate .

# 4. Verify (resolves the project; placeholders prompt on this first load).
golock load .
```

`golock migrate [--dry-run] [dir]` — `dir` defaults to `.`. The
conversion is in place only (no `--output`): the originals are replaced
by the converted files, atomically per file, and only after a
verification pass (below).

## What is converted

| varlock input | golock output |
|---|---|
| `varlock("local:<payload>")` | `golock("local:<GLEN>")` — re-encrypted for the golock key store, or marked for re-entry (see below) |
| `varlock(<prompt>)` | `golock(<prompt>)` — the prompt bytes are preserved; the first `golock load` prompts for the value, then encrypts and writes it back |
| `VARLOCK_*` / `_VARLOCK_*` builtin references (`$VAR`, `${VAR…}`, `ref(…)`, in item values and decorator lines) | `GOLOCK_*` / `_GOLOCK_*` (D9 naming) |
| multi-line `"…"` / `` `…` `` / `'…'` values without escapes or `$` | the golock triple-quoted form (`"""…"""` / ``` ```…``` ```), content preserved raw |
| everything else | byte-for-byte preserved (items, decorators, comments, dividers, blank lines, post-comments, indentation, `export` prefixes, CRLF) |

Schema conversion keeps the document structure: the writer only replaces
the value regions of changed items and inserts the re-entry comments —
unchanged lines stay byte-identical.

## Encrypted values

Re-encryption needs two things; either missing means the value is marked
for re-entry (criterion 2 of [E13S1](tasks/E13S1.md)):

1. **Mediation** — varlock has no `decrypt` command; decryption happens
   at load time and the documented non-interactive single-value
   resolution is `varlock printenv <KEY> --path <DIR>` (functional
   analysis §3.1/§3.4 — the exact invocation the tool records in
   `internal/migrate/mediator.go`). The varlock CLI is a runtime
   dependency only (never a build dependency); when it is not on PATH,
   the value is marked. A varlock prompt can never hang the migration
   (stdin is `/dev/null`).
2. **A golock key** — the default key pair `golock-default`
   (`golock generate-key`). Without it, every encrypted value is marked.

A **re-entry mark** empties the value and inserts a
`# TODO(golock-migrate): re-encrypt <KEY>` comment above the item.
Items whose winning definition carries `@required` are reported with
the exact follow-up: run `golock encrypt` (stdin or prompt), then
replace the empty value with the printed `golock("local:<base64>")`
text. **Marks are final within the tool** — the varlock payload is
dropped when the value is emptied (the varlock side is migrated in
place too, so a re-run cannot recover it); re-enter the values from
your own records (password manager, `varlock reveal` before the
migration, git history). A key encrypted in **more than one file** is
also marked: varlock CLI mediation resolves by key, so it cannot
disambiguate per-file values.

**Recommended order: `golock generate-key` before `golock migrate`.**

## Safety and verification

- `--dry-run` reports every planned change and writes nothing (not
  even temp files).
- The converted content is verified **before** anything is written:
  every file is parsed with the golock grammar, the items merge in
  load-precedence order and the resolve engine runs with the same
  resolver wiring as the CLI — effectively a `golock load` of the
  converted project, in memory.
- **Criterion-3 interpretation (recorded 2026-12-26, WP E13S1):** a
  required item whose encrypted value had to be marked for re-entry
  cannot load until the user re-enters it — that is inherent to "marked
  for re-entry". Verification therefore passes when `golock load`
  succeeds **or** its only errors concern items that inherently need
  user input after migration (re-entry marks and `golock(prompt)`
  placeholders — each reported prominently). Any other error is a hard
  failure: the originals stay untouched and no temp file remains.
- Commit: temp files in the target directory → rename over the
  originals. Per-file atomic (temp + fsync + rename, the house
  pattern); a failure leaves the not-yet-renamed originals untouched
  and removes the temp files. The multi-file commit is a sequence of
  atomic renames, not one transaction.

## Hard errors (fail loudly, never silently drop)

Syntax the golock grammar cannot express aborts the migration with a
`file:line` report before any write:

- **varlock keys with `.`/`-`** (the golock key grammar is strict:
  `[A-Za-z_][A-Za-z0-9_]*`) — rename the key first.
- **multi-line quoted values containing `$` or escapes** — the
  triple-quoted form is raw; rewrite the value (e.g. one line with
  `\n` escapes).
- **`varlock()` calls nested inside expressions** and other unsupported
  `varlock()` shapes — restructure the item value.
- **values that do not parse** as env-spec expressions.

## File scope

`golock migrate` converts **one project directory**: `.env.schema` plus
the auto-loaded value/override files (`.env`, `.env.local`,
`.env.<env>`, … — the detection names golock uses, functional analysis
§5.2). Example and defaults files (`.env.example`, `.env.defaults`, …)
are not auto-loaded by varlock or golock — they are left untouched and
reported as skipped.

Files pulled in via `@import` from outside the directory are **not**
migrated; references to keys that only exist there fail the
verification pass. Migrate those directories too (`golock migrate
<dir>`), or flatten the import graph first (`golock flatten`).

## Known limitations (clean-room, ADR 0002)

- **Quote semantics differ.** golock keeps double/backtick quotes in
  the resolved value (`KEY="abc"` resolves to `"abc"` — pinned by the
  load golden tests); varlock strips them. Quoted values are preserved
  byte-for-byte and resolve per golock's rules — check quoted values
  after migrating.
- **`VARLOCK_RUNTIME` has no golock equivalent** (JS-specific in
  varlock). The reference is renamed to `GOLOCK_RUNTIME`, which is not
  a golock builtin — the verification pass fails on it; remove or
  replace the reference first.
- **`ref(…)` call form** is preserved (renamed when it references a
  builtin), but golock resolves references as `$VAR`/`${VAR}`; the
  verification pass surfaces call-form issues.
- **`$(cmd)` command text is never renamed** (opaque to the engine —
  shell-side names stay as they are).
- **varlock plugin resolvers** (`op(…)`, `awsSecret(…)`, …) are
  preserved byte-for-byte, but golock cannot resolve them — the
  verification pass fails; remove or replace them first.
- **Mediated plaintext loses trailing newlines**: `varlock printenv`
  prints the value on stdout; exactly one trailing newline (LF or CRLF)
  is trimmed, so a plaintext that itself ends in a newline is
  indistinguishable. Re-enter such values manually if it matters.
- **Verification resolves `$(cmd)` execs** (as `golock load` does) and
  reads the process environment; it never writes anything and never
  prompts.

After the migration, run `golock load .` — `golock(prompt)` placeholders
prompt for their values (then encrypt and write them back), encrypted
values decrypt with your golock key, and the project is a regular
golock project from then on. The varlock formats are read-only
behavioral inspiration (ADR 0002): golock keeps no permanent varlock
compatibility, and this tool is the only bridge.
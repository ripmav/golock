# 3. Plugin strategy: none for now; later an in-binary registry, then a subprocess protocol

Date: 2026-12-19

## Status

Accepted

## Context

D4 ([decisions-open.md](../decisions-open.md)): the original varlock loads plugins
dynamically as JS modules (npm tarballs, `new Function`/`import()`); Go has no dynamic
module loading. Plugins bring the secret backends (1Password, Vault, AWS, Kubernetes,
…), a large part of varlock's value. Options: (a) in-binary registry, (b) subprocess
protocol (JSON-RPC over stdin/stdout), (c) WASM, (d) no plugins for now.

User decision 2026-12-19: "D4: (d) for now; the backlog gets the proposed combination
(a)+(b), with (a) coming before (b)."

## Decision

- **Now (first delivery and M3): no plugin system (d).** Secret backends run through
  the core `exec()` resolver (works with any CLI tool — documented that way in the
  original too) and the core resolvers (`varlock("local:…")`; keychain possibly after
  D6).
- **Backlog (E10): (a) first, then (b).** First an in-binary registry for official
  plugins (compiled, registry pattern); afterwards — only if a third-party ecosystem is
  wanted — the subprocess plugin protocol (JSON-RPC, fitting the two-phase
  `process`/`resolve` schema of the original resolver defs).
- WASM (c) is not pursued.

## Consequences

- M1–M3 remain unchanged; E10 moves as an epic into the backlog milestone (M5).
- `exec()` is the documented path for all CLI-based backends until E10 is delivered.
- No `@plugin()` file/npm loading, no `install-plugin`, no plugin tarball cache (stays
  out of scope).
- When E10 starts, the contrib model (decorator/type/resolver registration) is built as
  an internal registry; public third-party loading only comes with (b).
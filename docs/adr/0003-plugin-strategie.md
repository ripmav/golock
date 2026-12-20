# 3. Plugin-Strategie: zunächst keine; später In-Binary-Registry, dann Subprocess-Protokoll

Date: 2026-12-19

## Status

Accepted

## Context

D4 ([decisions-open.md](../decisions-open.md)): das Original varlock lädt Plugins dynamisch
als JS-Module (npm-Tarballs, `new Function`/`import()`); Go hat kein dynamisches Modulladen.
Plugins bringen die Secret-Backends (1Password, Vault, AWS, Kubernetes, …), einen großen Teil
von varlocks Wert. Optionen: (a) In-Binary-Registry, (b) Subprocess-Protokoll (JSON-RPC über
stdin/stdout), (c) WASM, (d) zunächst keine Plugins.

User-Entscheidung 2026-12-19: „D4: zunächst (d), Ins Backlog kommt die vorgeschlagene
Kombination (a)+(b) wobei (a) vor (b) kommt."

## Decision

- **Jetzt (erste Lieferung und M3): kein Plugin-System (d).** Secret-Backends laufen über den
  core `exec()`-Resolver (funktioniert mit jedem CLI-Tool — so auch im Original dokumentiert)
  und die core-Resolvers (`varlock("local:…")`; Keychain ggf. nach D6).
- **Backlog (E10): (a) zuerst, dann (b).** Erst In-Binary-Registry für offizielle Plugins
  (kompiliert, Registry-Pattern); danach — nur falls ein Third-Party-Ekosystem gewünscht
  wird — das Subprocess-Plugin-Protokoll (JSON-RPC, passend zum zwei-phasen
  `process`/`resolve`-Schema der Original-Resolver-Defs).
- WASM (c) wird nicht verfolgt.

## Consequences

- M1–M3 bleiben unverändert; E10 wandert als Epic ins Backlog-Milestone (M5).
- `exec()` ist der dokumentierte Weg für alle CLI-basierten Backends, bis E10 geliefert ist.
- Kein `@plugin()`-File-/npm-Loading, kein `install-plugin`, kein Plugin-Tarball-Cache
  (bleibt out of scope).
- Bei E10-Start wird das Contrib-Modell (Decorator-/Typ-/Resolver-Registrierung) als
  interne Registry gebaut; öffentliches Third-Party-Loading erst mit (b).
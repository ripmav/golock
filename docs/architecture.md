# Architecture — golock

`golock` ist ein einzelnes statisches Binary ([`cmd/golock`](https://github.com/ripmav/golock/tree/main/cmd/golock))
ohne Daemon oder Netzwerk-Komponente — die gesamte Logik läuft lokal über die CLI. Designleitend:
**T1** ([stdlib-first](./tenets.md); als einzige Dependencies [kong](./adr/0004-cli-framework-kong.md)
+ [google/uuid](./adr/0006-uuid-validation.md)) und **T2** ([latest stable Go](./adr/0001-go-latest-stable.md)).
Das `.env.schema`-Format ist clean-room ([ADR 0002](./adr/0002-clean-room-formate.md)); Entscheidungen
sind in [`adr/`](./adr/) dokumentiert.

## Kern-Flow: Load → Resolve → Run

| Schritt | Package | Aufgabe |
|---|---|---|
| Parser | [`internal/envspec`](https://github.com/ripmav/golock/tree/main/internal/envspec) | `.env.schema` → AST (Items, Kommentare, Decorator-Zeilen, Divider). |
| Load | [`internal/load`](https://github.com/ripmav/golock/tree/main/internal/load) | Datei-Erkennung, Precedence, Imports, `@currentEnv`-Merging. |
| Resolve | [`internal/resolve`](https://github.com/ripmav/golock/tree/main/internal/resolve) | Expansion (`$VAR`, `${VAR:-default}`, `$(cmd)`), Referenzen, Calls; `golock()`-Resolver. |
| Validierung | [`internal/typeconv`](https://github.com/ripmav/golock/tree/main/internal/typeconv) | Type-Conversion + Validierung; Fehler als SchemaErrors. |
| Filter | [`internal/filter`](https://github.com/ripmav/golock/tree/main/internal/filter) | Key-Selektoren (Globs, Negation, Decorators) für `--filter`. |
| Fehler | [`internal/errs`](https://github.com/ripmav/golock/tree/main/internal/errs) | SchemaErrors + Secret-Scrubbing (`***`) in Error-Routen. |
| CLI | [`internal/cli`](https://github.com/ripmav/golock/tree/main/internal/cli) | `load`/`run`/`printenv`/`explain`/… (kong); Injektion in Child-Prozesse. |

## Secrets & Encryption

- **Sensitivity/Redaction** — [`internal/sensitivity`](https://github.com/ripmav/golock/tree/main/internal/sensitivity)
  (Werte per Default sensibel, ▒-Maske) + [`internal/streamredact`](https://github.com/ripmav/golock/tree/main/internal/streamredact)
  (Stream-Scrubbing bei `run`).
- **At rest** — `golock("local:…")`-Werte: ECIES (P-256 ECDH + HKDF + AES-256-GCM, Envelope `GLEN`),
  [`internal/encryption`](https://github.com/ripmav/golock/tree/main/internal/encryption) + Key-Store
  (File-Backend, Mode 0600) gem. [ADR 0005](./adr/0005-encryption-backend.md).
- **Blob** — Frozen-File + `__GOLOCK_ENV`-Blob: AES-256-GCM, symmetrischer Key aus `_GOLOCK_ENV_KEY`,
  Envelope `golock:blob:v1:`, [`internal/blobcrypto`](https://github.com/ripmav/golock/tree/main/internal/blobcrypto).

## Frozen Env & Blob-Transport

[`internal/freeze`](https://github.com/ripmav/golock/tree/main/internal/freeze): Build-Zeit-Auflösung →
`.golock-frozen-env` (Mode 0600); Runtime ohne CLI/`.env`/Resolver-Credentials. Aktivierung via
`--frozen` / `_GOLOCK_USE_FROZEN_ENV` (harter Fehler ohne Fallback); `__GOLOCK_ENV`-Blob für Serverless
+ verschachtelte `run`-Aufrufe mit Drift-Check.

## Cross-cutting

- **Config:** `.env.schema`-Decorators (`@sensitive`, `@public`, `@type`, `@required`, `@currentEnv`,
  `@internal`, …); Env-Vars `_GOLOCK_ENV_KEY`, `_GOLOCK_USE_FROZEN_ENV`, `_GOLOCK_USE_INJECTED_ENV`,
  `__GOLOCK_ENV`, `_GOLOCK_REDACT_STDOUT`, `_GOLOCK_FILTER`.
- **Secrets:** nie im Repo, in Logs oder Artefakten — Redaction (▒-Maske) + Error-Scrubbing (`***`);
  Encryption at rest + Blob-Verschlüsselung (s. o.).
- **Observability:** keine Telemetrie (D7); Status-/Fehlermeldungen auf stderr, Daten auf stdout.
- **Build/CI:** PR-Checks in [.github/workflows/test.yml](https://github.com/ripmav/golock/blob/main/.github/workflows/test.yml):
  `go fix -diff`, `gofmt -l`, `go vet`, `golangci-lint`, `govulncheck`, `go test -race -count=1`.
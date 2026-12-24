# golock

_Auch verfügbar in [English](README.md)._

Schemadatei-getriebene `.env`-Verwaltung — Validierung, Secrets und
Multi-Environment-Konfiguration in einer deklarativen `.env.schema`.

`golock` ist eine Clean-Room-Neuimplementierung in [Go](https://go.dev) des
Env-Var-Tools [varlock](https://github.com/dmno-dev/varlock). Inspiriert durch
varlocks Funktionsumfang, aber **ohne Wire-/Format-Kompatibilität**: eigenes
Schema-Format, eigene Envelopes, eigener Namensraum (`GOLOCK_*`).

[![CI](https://github.com/ripmav/golock/actions/workflows/test.yml/badge.svg)](https://github.com/ripmav/golock/actions/workflows/test.yml)
[![Go](https://img.shields.io/badge/go-1.27.5-00ADD8?logo=go\&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

## Features

- **Deklaratives Schema** — `.env.schema` mit Typen, Pflicht-/Optional-Policy,
  Defaults und Decorators (`@sensitive`, `@public`, `@type`, `@required`, `@docs`, …).
- **Werte-Auflösung** — Referenzen (`$VAR`, `${VAR:-default}`), Command-Expansion
  (`$(cmd)`) und der `golock()`-Resolver für Secrets.
- **Sensitivity & Redaction** — Werte sind per Standard sensibel; Redaction
  (▒-Maske) in `--agent`, `explain` und `run`.
- **Secrets at rest** — `golock("…")` fragt interaktiv ab, verschlüsselt (ECIES
  P-256) und schreibt den Wert atomar zurück in die Schema-Datei.
- **Multi-Environment** — `@currentEnv` + mergen mehrerer Env-Quellen.
- **Frozen Env** — Build-Zeit-Auflösung als verschlüsseltes `.golock-frozen-env`
  Artefakt; Runtime ohne CLI, `.env` oder Resolver-Credentials.
- **Blob-Transport** — `__GOLOCK_ENV`-Blob (AES-256-GCM) für Serverless und
  verschachtelte `run`-Aufrufe, mit Drift-Check.
- **Stdlib-first** — bewusst minimal: nur `alecthomas/kong` (CLI) und
  `google/uuid` (UUID-Validierung) als Dependencies.

## Installation

Aus dem Quellcode (benötigt Go ≥ 1.27.5):

```bash
git clone https://github.com/ripmav/golock.git
cd golock
go build -o golock ./cmd/golock
# optional ins PATH:
sudo mv golock /usr/local/bin/
```

Sobald Releases erscheinen, auch per `go install`:

```bash
go install github.com/ripmav/golock/cmd/golock@latest
```

## Quickstart

```bash
# 1. Verzeichnis onboarden: scannt .env-Dateien und erzeugt .env.schema
golock init

# 2. Schema prüfen und anpassen
$EDITOR .env.schema

# 3. Werte laden, auflösen und ausgeben
golock load

# 4. Command mit injizierten Variablen ausführen
golock run -- ./myapp
```

Beispiel-`.env.schema`:

```ini
# .env.schema

# @public — nicht sensibel, wird nie redigiert
APP_NAME="golock-demo"

# Standard ist @sensitive — wird in --agent/explain/run redigiert
DATABASE_URL=postgres://localhost:5432/app

# Fallback mit Default
GOLOCK_HOME=${HOME:-/tmp}

# Command-Expansion zur Build-/Load-Zeit
GIT_COMMIT=$(git rev-parse HEAD)

# Interaktiv abfragen, danach verschlüsselt in die Datei zurückschreiben
API_KEY=golock("API-Key eingeben")
```

## CLI-Commands

| Command | Zweck |
|---|---|
| `load [<path>]` | Schema laden, Werte auflösen, ausgeben (`--format`, `--agent`, `--filter`, `--frozen`). |
| `run <cmd> …` | Command mit aufgelösten Variablen ausführen (`--redact`, `--frozen`). |
| `printenv <key>` | Aufgelösten Wert eines einzelnen Keys ausgeben. |
| `explain <key>` | Erklären, woher ein Key kommt und wie er sich auflöst. |
| `init` | Verzeichnis onboarden: `.env`-Dateien scannen, `.env.schema` erzeugen. |
| `generate-key [<key-id>]` | P-256-Key-Paar erzeugen und im Key-Store ablegen. |
| `list-key` | Gespeicherte Key-Paare auflisten. |
| `delete-key [<key-id>]` | Key-Paar löschen (kein Undo). |
| `encrypt` | Wert verschlüsseln (stdin/Prompt) oder sensitive Werte einer Datei in-place. |
| `reveal [<path>]` | Sensible verschlüsselte Werte entschlüsseln ausgeben. |
| `lock` | Session invalidieren (No-Op auf dem File-Backend). |
| `freeze [<path>]` | Env-Graph zur Build-Zeit auflösen + Frozen-Artefakt schreiben. |
| `scan [<paths> …]` | Projektdateien nach aufgelösten sensiblen Werten durchsuchen (Exit 1 bei Leak; `--staged`, `--include-ignored`). |
| `cache status \| clear \| browse` | Disk-Cache verwalten: Speicherort/Größe/Einträge melden, den aktuellen Cache-Schlüssel leeren (unter der Storesperre; ohne Terminal ist `--yes` Pflicht) oder Einträge interaktiv durchsuchen (TTY). |

Jeder Command dokumentiert sich selbst: `golock <command> --help`.

Globale Cache-Flags (jeder Command außer `cache`): `--skip-cache` überspringt den
Cache für diesen Aufruf; `--clear-cache` leert die Cache-Datei des
aktuellen Cache-Schlüssels (`GOLOCK_CACHE_KEY`) vor dem Lauf.
Der Resolver `cache(<Ausdruck>, ttl=…, key=…)` cached den Wert eines
eingebetteten Resolvers (z. B. `cache($(cmd))` oder
`cache(golock(...))`): Bei einem Treffer wird der zwischengespeicherte
Wert geliefert, bei einem Miss wird unter einer Sperre pro Wert
abgerufen (gleichzeitige Prozesse warten, statt erneut abzurufen);
`ttl=` Standard ist `forever`; `key=` pinnt den Eintrag (das Ändern des
eingebetteten Ausdrucks invalidiert einen gepinnten Schlüssel nicht) —
sonst invalidiert das Ändern des Ausdrucks automatisch.
`cache(generateOtp(...))` wird abgelehnt — Einmal-Passwörter werden
niemals gecacht. `GOLOCK_CACHE_KEY` (256-Bit-Hexadezimal) setzt einen
dauerhaften Disk-Cache; ohne ihn ist der Cache nur im Speicher.
Der `cache`-Command verwaltet diesen Disk-Cache: `cache status` meldet
den Cache-Speicherort, Größe und Eintragszahl des aktuellen
Cache-Schlüssels sowie die Gesamtmenge aller Cache-Dateien;
`cache clear` entfernt die Cache-Datei des aktuellen Schlüssels unter
der Storesperre (ein gleichzeitiger Schreibvorgang kann gelöschte
Einträge nicht wiederherstellen) und räumt Crash-Reste auf — ohne
Terminal ist `--yes` Pflicht; ein bloßes `golock cache` öffnet den
interaktiven Browser (TTY), der die Einträge auflistet (die Werte
bleiben verschlüsselt) und einzelne löscht.

## Schema-Format

Das Schema ist eine `.env.schema`-Datei mit `KEY=value`-Items, Kommentarblöcken
und Decorator-Zeilen (`# @name`). Werte unterstützen Quotes, Expansion
(`$VAR`, `${VAR:-default}`, `$(cmd)`), Referenzen und Calls.

Vollständige Spezifikation: **[docs/spec/env-spec.md](docs/spec/env-spec.md)**.

## Secrets & Verschlüsselung

Zwei getrennte Krypto-Schemata (beides reine Go-Stdlib):

- **Local Encryption (at rest)** — `golock("local:<…>")`-Werte in der
  Schema-Datei: ECIES (P-256 ECDH + HKDF + AES-256-GCM), Envelope `GLEN`.
  Key-Verwaltung über `generate-key`/`list-key`/`delete-key` (File-Backend,
  Mode 0600). Details: Funktionsanalyse §6.4.
- **Blob-Verschlüsselung** — Frozen-File und `__GOLOCK_ENV`-Blob:
  AES-256-GCM mit symmetrischem 256-bit-Key aus `_GOLOCK_ENV_KEY`,
  Envelope `golock:blob:v1:`. Details: Funktionsanalyse §6.3 / §7.1.

Beide sind Clean-Room-Formate — **keine** Interoperabilität mit varlock.

## Dokumentation

| Dokument | Inhalt |
|---|---|
| [docs/spec/env-spec.md](docs/spec/env-spec.md) | Schema-Format-Spezifikation. |
| [docs/varlock-functional-analysis.md](docs/varlock-functional-analysis.md) | Funktionsanalyse des Originals (Verhaltens-Inspiration). |
| [docs/epics.md](docs/epics.md) | Umsetzungsplan (Epics/Stories). |
| [docs/adr/](docs/adr/) | Architekturentscheidungen (ADR 0001–0006). |
| [docs/tenets.md](docs/tenets.md) | Design-Prinzipien (T1 Stdlib-first, T2 latest Go). |

## Entwicklung

```bash
go build ./...        # bauen
go test ./...         # Tests (ohne -race; CI fährt es)
go vet ./...          # Statik
```

Die Version wird zur Build-Zeit injiziert:

```bash
go build -ldflags "-X github.com/ripmav/golock/internal/cli.Version=v0.1.0" ./cmd/golock
```

## Lizenz

[MIT](LICENSE) © 2026 Sebastian Burmester
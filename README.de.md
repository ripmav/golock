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
- **Internationalisierte Domains** — `@type=domain(idna)` (Opt-in) wandelt
  Unicode-Labels in Punycode (IDNA2008, ADR 0007); kanonischer Wert ist die
  konvertierte ASCII-Form. Einfaches `@type=domain` bleibt ASCII, der Wert
  wird roh durchgereicht.
- **Werte-Auflösung** — Referenzen (`$VAR`, `${VAR:-default}`), Command-Expansion
  (`$(cmd)`) und der `golock()`-Resolver für Secrets.
- **Sensitivity & Redaction** — Werte sind per Standard sensibel; Redaction
  (▒-Maske) in `--agent`, `explain` und `run`.
- **Secrets at rest** — `golock("…")` fragt interaktiv ab, verschlüsselt und
  schreibt den Wert atomar zurück in die Schema-Datei: ECIES (P-256) im
  File-Backend oder hardware-gestützt (TPM / Secure Enclave) über
  auto-erkannte varlock-Native-Helfer — ohne Envelope-Formatbruch.
- **Multi-Environment** — `@currentEnv` + mergen mehrerer Env-Quellen;
  `GOLOCK_*`-Builtins aus CI-Plattform-Erkennung (`GOLOCK_ENV`, `GOLOCK_BRANCH`, …).
- **Frozen Env** — Build-Zeit-Auflösung als verschlüsseltes `.golock-frozen-env`
  Artefakt; Runtime ohne CLI, `.env` oder Resolver-Credentials.
- **Blob-Transport** — `__GOLOCK_ENV`-Blob (AES-256-GCM) für Serverless und
  verschachtelte `run`-Aufrufe, mit Drift-Check.
- **Migration von varlock** — `golock migrate` konvertiert ein bestehendes
  varlock-Projekt (`.env.schema` + `.env.*`) in place: verschlüsselte Werte
  werden via varlock-CLI-Mediation neu verschlüsselt oder zur erneuten
  Eingabe markiert, `--dry-run` zeigt jede Änderung voraus, und das Ergebnis
  besteht `golock load`.
- **Stdlib-first** — bewusst minimal: nur `alecthomas/kong` (CLI),
  `google/uuid` (UUID-Validierung) und `golang.org/x/net` (IDNA für den
  `domain`-Typ, ADR 0007) als Dependencies.

## Installation

**Linux / macOS — Einzeiler** (lädt das neueste Release, prüft dessen
SHA256-Prüfsumme, installiert atomar; idempotent — ein erneuter Aufruf
ersetzt die Binärdatei; Zielverzeichnisstandard: `/usr/local/bin` falls
beschreibbar, sonst `~/.local/bin`, überschreibbar mit `INSTALL_DIR`):

```bash
curl -fsSL https://raw.githubusercontent.com/ripmav/golock/main/install.sh | sh
```

Das Skript ist POSIX-sh und gibt einen PATH-Hinweis aus, wenn das
Zielverzeichnis nicht im PATH liegt. **Windows:** das Archiv
`golock_<version>_windows_<arch>.zip` von der
[Releases-Seite](https://github.com/ripmav/golock/releases) laden, `golock.exe`
daraus in den PATH legen (das Installationsskript ist bewusst nur für
POSIX-Systeme).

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

Von varlock gewechselt? `golock migrate --dry-run .` zeigt die einmalige
Konvertierung deiner `.env.schema` + `.env.*`-Dateien voraus — siehe
[docs/migration-from-varlock.md](docs/migration-from-varlock.md).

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
| `lock` | Biometrie-Session des Encryption-Helpers invalidieren (nichts zu tun, wenn kein Daemon läuft). |
| `freeze [<path>]` | Env-Graph zur Build-Zeit auflösen + Frozen-Artefakt schreiben. |
| `scan [<paths> …]` | Projektdateien nach aufgelösten sensiblen Werten durchsuchen (Exit 1 bei Leak; `--staged`, `--include-ignored`; `--install-hook` installiert den Pre-Commit-Hook). |
| `flatten [<path>]` | Den `@import`-Graphen strukturell in ein Verzeichnis flatten (`--out-dir`, `--include-local`; keine Wertauflösung). |
| `codegen [--path PFAD]` | Führt die Codegen-Dekoratoren (`@generateGoEnv`, `@generateTsTypes`, `@generatePythonEnv`, `@generateRustEnv`, `@generatePhpEnv`, `@generateJavaEnv`, `@generateCsharpEnv`, `@generatePwshEnv`) aus den Schema-Headern aus und schreibt die erzeugten Dateien (nur Schema-Definitionen; Keys nur in `.env` werden ignoriert + gemeldet). |
| `typegen` | Veralteter Alias von `codegen` (warnt). |
| `migrate [--dry-run] [<dir>]` | Einmalige Konvertierung eines varlock-Projektverzeichnisses ins golock-Format (in place; verschlüsselte Werte via varlock-CLI-Mediation neu verschlüsselt oder zur erneuten Eingabe markiert; Verifikation vor dem Commit). |
| `proxy run <cmd> …` | Command unter dem Credential-Broker-Proxy ausführen: das Kind erhält Platzhalter statt Secrets; echte Werte werden nur an der Netzwerkgrenze in verifizierte öffentliche TLS-Hosts injiziert (flüchtige In-Memory-CA, Zertifikate pro Host; `--redact`). Schreibt eine dauerhafte Session + Audit-Log; bindet an einen laufenden Daemon fürs Verzeichnis, wenn einer existiert. `--sandbox=auto\|sandbox-exec\|docker\|podman` führt das Kind unter einer OS-Jail aus (Verfügbarkeit wird gemeldet, nie angenommen — ein fehlender Backend ist ein klarer Fehler); `--expose[=ADDR]` stellt den Proxy für entfernte Sandboxes über den authentifizierten WebSocket-Tunnel bereit; `--persist-ca` persistiert die CA (Schlüssel + Zertifikat, 0600) für stabiles Vertrauen über Runs hinweg — das dokumentierte Security-Tradingoff gegen den flüchtigen Default. |
| `proxy start [--path PATH]` | Den Hintergrund-Daemon für ein Verzeichnis starten (dauerhafte Session, Audit-Log, standing grants; `--persist-ca`, `--expose[=ADDR]` gehen an den Daemon durch). |
| `proxy stop [--path PATH]` | Den Daemon stoppen (Session beendet, State bereinigt). |
| `proxy status [--path PATH]` | Session-/Daemon-Status anzeigen (Egress, Reload-Modus, Schema-Fingerprint). |
| `proxy audit [--path PATH]` | Das Session-Audit-Log anzeigen (Koordinaten + Entscheidungen, niemals Werte; `--tail`, `--json`). |
| `proxy reload [--path PATH]` | Den Daemon hot-reloaden — nur von einem menschlichen Terminal (Agent-Reloads werden abgelehnt und protokolliert); der Schema-Fingerprint muss unverändert sein. |
| `proxy grant add/list/revoke` | Stehende Freigabe-Grants verwalten (Lebensdauern `once`/`session`/`duration`, Granularität host/endpoint/request, begrenzt durch das `maxDuration` der Regel). |
| `proxy schemes` | Die registrierten Transform-Schemes anzeigen (`hmac-sha256`, `hmac-sha512`, `http-basic`; Plugin-Schemes über `RegisterProxyTransformScheme`). Transforms sind schema-gesteuert: `transform={scheme=…}` auf einer `@proxy`-Regel verbraucht das Credential an der Netzwerkgrenze — die Signatur deckt die endgültige ausgehende Anfrage ab, das Kind hält nur den Platzhalter. |
| `proxy token issue\|show` | Das Data-Plane-Token ausstellen (0600, verweigert stille Rotation) und einsehen, das den `--expose`-Tunnel authentifiziert. Das Token erscheint nie in `proxy status` und erreicht nie eine Kind-Umgebung. |
| `proxy tunnel --server URL` | Den Tunnel-Forwarder auf der Sandbox-Seite ausführen: ein lokaler Listener, der Kind-Verbindungen über den authentifizierten WebSocket-Tunnel an einen freigestellten Proxy bridged (`--token-stdin` oder `GOLOCK_PROXY_TUNNEL_TOKEN` — nie als Kommandozeile). |
| `cache status \| clear \| browse` | Disk-Cache verwalten: Speicherort/Größe/Einträge melden, den aktuellen Cache-Schlüssel leeren (unter der Storesperre; ohne Terminal ist `--yes` Pflicht) oder Einträge interaktiv durchsuchen (TTY). |
| `complete <shell>` | Shell-Completion-Skript aus der CLI-Grammatik erzeugen (`zsh`/`bash`/`fish`/`powershell`) — Subcommands inkl. verschachtelter Gruppen + statische Flags (lang + kurz); versteckte Einträge ausgeschlossen. |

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

## Shell-Completion

`golock complete <shell>` gibt ein Completion-Skript für zsh, bash, fish
oder powershell aus — Subcommands (inkl. verschachtelter Gruppen und
Aliases) und statische Flags (lang + kurz), erzeugt aus der CLI-Grammatik.
Das Skript nach einem golock-Upgrade neu erzeugen.

**zsh** — auf ein Verzeichnis des `fpath` als `_golock` legen (benötigt
`compinit`):

```zsh
golock complete zsh > "${fpath[1]}/_golock"
# oder aus der .zshrc nach compinit sourcen:
#   source <(golock complete zsh)
```

**bash** — aus der `~/.bashrc` sourcen oder ins
bash-completion-Verzeichnis legen:

```bash
golock complete bash >> ~/.bashrc
# oder: golock complete bash > ~/.local/share/bash-completion/completions/golock
```

**fish** — ins Completions-Verzeichnis legen:

```fish
golock complete fish > ~/.config/fish/completions/golock.fish
```

**PowerShell** — aus dem Profil dot-sourcen:

```powershell
golock complete powershell >> $PROFILE
```

## Schema-Format

Das Schema ist eine `.env.schema`-Datei mit `KEY=value`-Items, Kommentarblöcken
und Decorator-Zeilen (`# @name`). Werte unterstützen Quotes, Expansion
(`$VAR`, `${VAR:-default}`, `$(cmd)`), Referenzen und Calls.

Vollständige Spezifikation: **[docs/spec/env-spec.md](docs/spec/env-spec.md)**.

## Plugins
golock liefert First-Party-Secret-Backend-Plugins als fest einkompilierte
Contributions (In-Binary-Registry —
[ADR 0003](docs/adr/0003-plugin-strategie.md) Richtung (a): keine Plugin-Downloads,
kein `init()`). Aktiviert wird ein Plugin im Schema mit
`# @plugin(<name>)` plus seinem Init-Dekorer; Referenzen lösen dann zur
Load-Zeit auf:

- **1password** — [1Password](https://1password.com): `op(op://vault/item/field)`
  löst über die `op`-CLI auf — die biometrische Entspernung der Desktop-App
  (`auth=app`, Standard) oder ein Service-Account (`auth=service-account`,
  das Token läuft über die `OP_SERVICE_ACCOUNT_TOKEN`-Env-Variable, nie
  argv), mit begrenzten Reads pro eindeutiger Referenz.
  Details: **[docs/plugins/onepassword.md](docs/plugins/onepassword.md)**.
- **bitwarden** — [Bitwarden](https://bitwarden.com) und Vaultwarden-kompatible
  Secret-Manager: `bitwarden(<cipher>/<field>)` löst über die
  Secret-Manager-REST-API (Machine-Token, Standard) oder die `bw`-CLI
  (`backend=cli`) auf.
  Details: **[docs/plugins/bitwarden.md](docs/plugins/bitwarden.md)**.
- **dashlane** — [Dashlane](https://www.dashlane.com):
  `dl(dl://<identifier>[/<field>])` löst über die offizielle `dcli`-CLI
  auf — ein Service-Geräteschlüssel (`device_key=$ITEM`, über den
  dokumentierten `DASHLANE_SERVICE_DEVICE_KEYS`-Env-Mechanismus der CLI
  übergeben, nie argv) für CI oder das interaktive Login, mit
  begrenzten Reads pro eindeutiger Referenz. Das Feld ist optional:
  ohne es löst das gesamte Secret als JSON auf.
  Details: **[docs/plugins/dashlane.md](docs/plugins/dashlane.md)**.
- **keepass** — [KeePass](https://keepassxc.org)-Datenbanken (KDBX):
  `keepass(<entry-path>/<field>)` löst über die `keepassxc-cli` auf —
  Datenbank-Passwort (`password=$ITEM`) und/oder Key-Datei
  (`keyfile=$ITEM`), das Passwort über den stdin-Mechanismus der CLI
  übergeben (nie argv), mit begrenzten Reads pro eindeutiger Referenz.
  Details: **[docs/plugins/keepass.md](docs/plugins/keepass.md)**.
- **pass** — der unix [pass](https://passwordstore.org) Password-Store:
  `pass(<entry>)` liest Entries über die `pass`-CLI (read-only), mit
  Auto-Inference des Entries und begrenzten Bulk-Reads.
  Details: **[docs/plugins/pass.md](docs/plugins/pass.md)**.
- **proton-pass** — [Proton Pass](https://proton.me/pass):
  `protonpass(pass://vault/item/field)` löst über die offizielle
  `pass-cli` auf — ein persönliches Zugriffstoken (`token=$ITEM`, über
  den dokumentierten Env-Mechanismus der CLI übergeben, nie argv), mit
  begrenzten Reads pro eindeutiger Referenz. Das `pass://`-Schema ist
  optionaler Zucker: auch `protonpass(vault/item/field)` funktioniert.
  Details: **[docs/plugins/proton-pass.md](docs/plugins/proton-pass.md)**.

## Secrets & Verschlüsselung

Zwei getrennte Krypto-Schemata:

- **Local Encryption (at rest)** — `golock("local:<…>")`-Werte in der
  Schema-Datei: ECIES (P-256 ECDH + HKDF + AES-256-GCM), Envelope `GLEN`,
  dispatcht über ein Backend-Byte. Das **File-Backend** (reines Go, Key-Paare
  als JSON Mode 0600, `generate-key`/`list-key`/`delete-key`) und das
  auto-erkannte **Hardware-Backend** (varlock-Native-Helfer: TPM auf
  Linux/Windows, Secure Enclave auf macOS) teilen den Envelope — bestehende
  Werte bleiben lesbar, und ein Hardware-Wert ohne seinen Helper scheitert
  laut statt still zurückzufallen. Helfer werden vom Nutzer installiert
  (golock bündelt sie nie und lädt sie nie herunter): Installation über
  varlock (dessen `install.sh` / npm-Pakete platzieren `varlock-local-encrypt`
  bzw. `VarlockEnclave`), danach erkennt golock sie automatisch — Details zu
  Erkennung, Helper-Aufrufen und Biometrie-Flows siehe
  [docs/architecture.md](docs/architecture.md#encryption-backends-hybrid-e14s1).
  Details: Funktionsanalyse §6.4.
- **Blob-Verschlüsselung** — Frozen-File und `__GOLOCK_ENV`-Blob:
  AES-256-GCM mit symmetrischem 256-bit-Key aus `_GOLOCK_ENV_KEY`,
  Envelope `golock:blob:v1:`. Details: Funktionsanalyse §6.3 / §7.1.

Beide sind Clean-Room-Formate — **keine** Interoperabilität mit varlock.

## Dokumentation

| Dokument | Inhalt |
|---|---|
| [docs/spec/env-spec.md](docs/spec/env-spec.md) | Schema-Format-Spezifikation. |
| [docs/varlock-functional-analysis.md](docs/varlock-functional-analysis.md) | Funktionsanalyse des Originals (Verhaltens-Inspiration). |
| [docs/migration-from-varlock.md](docs/migration-from-varlock.md) | Migration eines varlock-Projekts mit `golock migrate`. |
| [docs/epics.md](docs/epics.md) | Umsetzungsplan (Epics/Stories). |
| [docs/adr/](docs/adr/) | Architekturentscheidungen (ADR 0001–0007). |
| [docs/tenets.md](docs/tenets.md) | Design-Prinzipien (T1 Stdlib-first, T2 latest Go). |

## Entwicklung

```bash
go build ./...        # bauen
go test ./...         # Tests (ohne -race; CI fährt es)
go vet ./...          # Statik
```

Die Version wird zur Build-Zeit injiziert (der Release-Pfad leitet sie aus
dem Git-Tag ab und streift das führende `v`: Tag `v0.1.0` wird zu `0.1.0`):

```bash
go build -ldflags "-X github.com/ripmav/golock/internal/cli.Version=0.1.0" ./cmd/golock
```

## Lizenz

[MIT](LICENSE) © 2026 Sebastian Burmester
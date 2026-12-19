# Funktionsanalyse: varlock

> Analyse des Originals [github.com/dmno-dev/varlock](https://github.com/dmno-dev/varlock)
> als Grundlage für die Go-Neuimplementierung **golock**.
>
> Stand: 2026-12-19 · analysierte Version: varlock `1.26.0` (Default-Branch-Stand am Analysetag)
> · Sprache des Originals: TypeScript (Node ≥ 22.3 / Bun ≥ 1.3.3) · Lizenz: MIT
>
> Hinweis: Alle im Fließtext zitierten Quellpfade (`packages/…`, `src/…`) beziehen sich auf das
> Original-Repo [github.com/dmno-dev/varlock](https://github.com/dmno-dev/varlock) (Branch `main`),
> nicht auf dieses Repo.

---

## 1. Was ist varlock?

Varlock ist ein universelles Tool für **Konfiguration, Secrets und Environment-Variablen**, gebaut
auf der [@env-spec](https://github.com/dmno-dev/env-spec)-Spezifikation — einem DSL, das die
gewöhnliche `.env`-Syntax um strukturierte Metadaten erweitert (`@decorator`-Kommentare à la JSDoc
plus Funktionsaufrufe für Werte). Kernidee:

- **`.env.schema` als Single Source of Truth** — ersetzt `.env.example`: Namen, Typen,
  Validierungsregeln und Beschreibungen der Variablen sind team- und AI-geteilt versioniert,
  ohne jemals echte Secret-Werte zu enthalten.
- **Schema-geführte Auflösung** — ein varlock-enabled Loader liest Schema + Werte-Dateien
  (`.env`, `.env.local`, `.env.<env>` …), merged sie mit der Prozess-Umgebung, expandiert
  Referenzen, löst Werte über Plugins/Encryption/externe Quellen auf und wendet
  Coercion + Validierung an.
- **AI-safe** — Agents lesen Schema-Kontext statt Secrets; `varlock scan` erkennt geleakte
  Secrets in KI-generiertem Code.
- **Sprachunabhängig** — obwohl selbst in TypeScript, für jedes Ökosystem nutzbar
  (Drop-in-Integrationen für JS/TS, Python, Go, Rust, Java, PHP, C#, PowerShell …;
  für alles andere `varlock run -- <cmd>`).

## 2. Source-Basis und Monorepo-Architektur

Das Original ist ein Bun/TypeScript-Monorepo (Turborepo). Pakete unter `packages/`:

| Paket | Zweck |
|---|---|
| `varlock` | Haupt-CLI (v1.26.0, **null Runtime-Dependencies**), Entry `bin/cli.js` |
| `env-spec-parser` | Parser/Resolver für das @env-spec-Dateiformat (nur Parsing, kein Loading) |
| `plugins/` | 18 Secret-Backend-Plugins (1Password, AWS, Azure, GCP, Vault, Infisical, Kubernetes, …) |
| `integrations/` | Drop-in-Integrationen pro Sprache/Framework |
| `encryption-binary-rust`, `encryption-binary-swift` | nativ verschlüsselte Encryption-Helfer (hardware-backed Keys) |
| `native-helpers` | native Helfer (u. a. Keychain-Zugriff) |
| `varlock-github-action` | GitHub Action |
| `varlock-docs-mcp` | MCP-Server für varlock-Docs |
| `vscode-plugin` | VS-Code-Extension (Schema-Support) |
| `varlock-website` | Docs-Website (varlock.dev, Astro/Starlight) |
| `utils`, `tsconfig`, `ci-env-info` | interner Tooling-Kram |

Wichtige Quellbereiche im Hauptpaket `packages/varlock/src/`:

- `cli/` — Kommando-Registry (`cli-executable.ts`, Framework: **gunshi**, strict) und ein
  File-Paar (`*.command-spec.ts` + `*.command.ts`) pro Kommando
- `env-graph/lib/` — Kern der Load-Pipeline: `loader.ts` (Entry/Cache-Modus),
  `data-source.ts` (Datei-Erkennung, Auto-Load, Imports, Precedence), `env-graph.ts`
  (Resolution, Serialisierung), `config-item.ts` (Decorator-Precedence, Coercion, Validierung)
- `lib/` — `load-graph.ts`, `flatten.ts`, `frozen-env-file.ts`, `build-frozen-env.ts`,
  `injected-env-reuse.ts`, `local-encrypt/` (ECIES + Backends), `cache/`, `audit.ts`, …
- `runtime/` — Node-Runtime-Integration (auto-load, console/Response-Patching, Krypto)

## 3. CLI-Oberfläche

### 3.1 Kommando-Inventar

Registrierte Kommandos: `init, load, run, printenv, encrypt, lock, reveal, explain, flatten,
freeze, help, telemetry, scan, audit, codegen, typegen, install-plugin, generate-key, cache,
keychain, proxy`.

- **Nicht existierend:** `doctor`, `login`, `plugin` (nur Dateien, nicht registriert);
  **`decrypt` gibt es nicht** — Entschlüsselung passiert automatisch beim Load,
  Klartext-Ansicht ist `reveal`.
- Gruppen laut Doku: Load/Run (`load`, `run`, `printenv`, `explain`), Project (`init`, `scan`,
  `install-plugin`, `flatten`, `telemetry`, `help`), Encryption (`encrypt`, `reveal`, `lock`,
  `audit`, `generate-key`), Cache/Codegen (`cache`, `codegen`), Proxy (`proxy`).

Globales Fehlerverhalten: CLI-/Env-Fehler → formatierte Meldung auf stderr, Exit 1; unbekannte
Subcommands werden abgelehnt (strict); `--version` gibt die Versions-ID aus.

### 3.2 Gemeinsame Optionen

- `--path` / `-p` `<path>`: Einstiegspunkt (`.env`-Datei oder Verzeichnis), mehrfach
  verwendbar, spätere Pfade gewinnen. Bei `scan`/`audit`: Schema-Einstiegspunkt.
- `--env <env>`: Environment-Fallback (wird von `@currentEnv` im Schema **overridet**).
- `--clear-cache` / `--skip-cache`: Cache-Verhalten pro Aufruf.
- `--filter` (bei `load`/`run`): Item-Filter (siehe 3.3).
- Konfiguration via `package.json`-Schlüssel `varlock` (`loadPath`, `filter`, nur cwd) —
  Node-spezifisch, in Go durch Flags/Env-Vars zu ersetzen (§ 8).

### 3.3 Filter-Sprache

`--filter`, `pick`/`omit` auf `@import()` und `filter=` bei Codegen-Decorators teilen eine
Selektor-Sprache: Key-Namen/Globs (`STRIPE_*`, `?`), Negation (`!selector`),
Decorator-Selektoren (`@sensitive`, `@required`, `@dynamic`), Tag-Selektoren (`#tagname`,
via `@tag(tag)`). Semantik: **Vereinigung** aller nicht-negierten Selektoren **minus**
Vereinigung aller negierten; keine Interessen. Filter wirkt **auch auf Auflösung und
Validierung**: nur selektierte Items (plus transitive Abhängigkeiten) werden aufgelöst;
Resolver nicht selektierter Items laufen nie. `@internal`-Items bleiben versteckt
(Ausnahmen: `pretty`-Output zeigt sie, `--agent` zeigt sie redacted, `json-full`/`run`
nur mit `--include-internal`). Ersatz-Setzes: Env-Var `_VARLOCK_FILTER`, dann
`package.json` `varlock.filter` (nur mit `loadPath`). Filter, die nichts treffen →
Warnung auf stderr, Erfolg mit leerer Ausgabe.

### 3.4 Kommandos im Detail

| Kommando | Zweck | Wichtigste Optionen/Verhalten |
|---|---|---|
| `load` | Schema laden, validieren, Werte auflösen, ausgeben | `--format pretty\|json\|env\|shell\|json-full` (default pretty), `--agent` (redacted, impliziert JSON), `--compact`, `--show-all`, `--include-internal` (json-full), `--defer-boot-required`, `--frozen [pfad]`, `--filter`, `--env`, `--path` (mehrfach), `--summary-stderr`, `--summary-file`, Cache-Flags. Bei `--frozen`/`_VARLOCK_USE_FROZEN_ENV`: kein Schema-/`.env`-Reading, `--path/--filter/Cache-Flags` abgelehnt. `json-full` schreibt JSON (inkl. `errors`) auf stdout, dann Exit 1 |
| `run` | Child-Prozess mit injizierten, aufgelösten Variablen starten | `varlock run -- <cmd>` (ohne `--` Fehler). `--redact-stdout/--no-redact-stdout` (per-stream auto: TTY durch, Pipe/Redirect → Redaction), `--inject all\|vars\|blob`, `--frozen`, `--include-internal`, `--filter`, `--path`, Cache-Flags. Reuse: `__VARLOCK_ENV`-Blob oder Frozen-File → keine Neuauflösung. Signal-Weiterleitung (SIGTERM/INT/HUP/QUIT), Exit-Code-Propagation (Signal-Tod → 128+N), optional SIGKILL-Eskalation |
| `printenv` | Einzelnen Wert auflösen und ausgeben | `varlock printenv <VAR>`; löst nur Item + transitive Deps auf. `--template/-t` (+`--escape json`), `--path`, Cache-Flags |
| `explain` | Zeigt alle Definitionen/Quellen/Overrides + finalen Wert eines Keys | `varlock explain <VAR>`; sensitive Werte redacted; `--env`, `--path` |
| `encrypt` | Device-local encryption at rest | Interaktiver Hidden-Prompt oder stdin; `--key KEY` (gibt `KEY=varlock("local:…")`-Zeile aus), `--file` (Batch: `@sensitive`-Items mit Plaintext in-place verschlüsseln), `--key-id` (hidden, default `varlock-default`). `--key`+`--file` together → Fehler |
| `reveal` | Plaintext **nur** von `@sensitive`-Items anzeigen | Ohne Arg interaktiver Picker; Alternate-Screen, Taste blendet aus; `--copy` (Clipboard, Auto-Clear 10 s); nicht-sensible Keys → Fehler (Hinweis auf `printenv`) |
| `lock` | Biometrie-Session-Cache des Encryption-Daemons invalidieren | Ohne Biometrie-Backend: Meldung + Exit 0 |
| `scan` | Leak-Scanning: sucht Plaintext-Vorkommen aufgelöster `@sensitive`-Werte in Dateien | Targets: Pfade/Globs (umgehen Git-Filtering) oder Default: nicht-gitignorete Dateien im cwd; `--staged`, `--include-ignored`, `--install-hook` (husky/lefthook/`.git/hooks`), `--path`. Exit 0 clean / 1 Leak |
| `audit` | Code-vs-Schema-Drift: Regex-Scan (`process.env.X`, `os.getenv` …) gegen Schema-Keys | „Missing in schema" / „Unused in schema"; Execution-Plumbing (`PATH`, `HOME`, `npm_*`) ausgenommen; `--ignore` mehrfach; feste Datei-Endungsliste, >1 MB skip, `.git`/`node_modules`/… immer skip. Exit 0 sync / 1 drift |
| `flatten` | `@import`-Graphen strukturell in ein Verzeichnis flattenen | **Keine** Wertauflösung, keine Plugin-Ausführung; `--out-dir` (default `.env-flat`), `--include-local`, `--vendor-plugins`; Dateien außerhalb gespiegelt unter `.env-imports/`, Import-Pfade umgeschrieben; Artefakt gitignen |
| `freeze` | Graph zur Build/Deploy-Zeit auflösen + als Artefakt serialisieren | `--out/-o` (default `.varlock-frozen-env`, `-` = stdout), `--allow-plaintext`, Cache-Flags, `--path` (mehrfach); kein `--filter`; Exit-Fehler wenn `_VARLOCK_ENV_KEY` unset ohne `--allow-plaintext` |
| `cache` | Disk-Cache verwalten | `status` (Location, Größe, Entries), `clear --plugin <name> --yes` (ohne TTY `--yes` Pflicht); ohne Subcommand interaktiver Browser (TTY) |
| `codegen` | Codegen-Decorators ausführen (`@generateTsTypes`, `@generateGoEnv`, `@generatePythonEnv`, … + Plugin-Generatoren) | Nur Schema-Definitionen (deterministisch); Keys nur in `.env`/`.env.local` werden ignoriert + gemeldet; `--path` |
| `typegen` | Deprecated Alias von `codegen` | Warnt |
| `init` | Interaktives Onboarding | Scannt `.env`-Dateien, erzeugt `.env.schema` (aus `.env.example`/`.env.sample`), installiert varlock als Dependency; `--agent` = non-interaktiv, deterministische Defaults |
| `keychain` | macOS-only: Keychain-Verwaltung für sensitive Werte | `list`, `fix-access`, `set`, `import` (migriert Plaintexts in Keychain); `--write-to`, `--force` |
| `generate-key` | 256-bit Key als 64-Hex-Zeichen erzeugen | `--plain` = nur Key auf stdout (für Pipes, z. B. `vercel env add`) |
| `install-plugin` | npm-Plugin in lokalen Plugin-Cache laden | `<name@version>`, exakte Version Pflicht |
| `telemetry` | Telemetry enable/disable | Schreibt `$XDG_CONFIG_HOME/varlock/config.json`; Opt-out via `VARLOCK_TELEMETRY_DISABLED`, `DO_NOT_TRACK` |
| `help` | Alias für `--help` | `varlock <sub> --help` für Details |
| `proxy` | Secret-Proxy mit Sessions, Rules, Sandboxing | Subcommands: `run`, `start`, `rules`, `env`, `token`, `status`, `audit`, `reload`, `stop`, `prune`; Bind-Flags `--port`, `--cert-dir`, `--persist-ca`, `--expose`, `--url`+`--token`, `--sandbox[=docker\|podman]` (Details § 7.2) |

## 4. Schema-Sprache (.env.schema / @env-spec)

Architektur-Grundsatz des Originals: **Parser und Loader sind strikt getrennt**
(`@env-spec/parser` erzeugt nur einen typisierten Knotenbaum + Expansion; alle Funktionen
`ref`, `exec`, … werden vom Parser nur geparst, nie ausgeführt). Resolution, Validierung,
Coercion und Codegen leben im varlock-Loader. Für golock heißt das: eigene Parser-Implementierung
(Handparser oder Generator) + eigene Semantik-Schicht.

### 4.1 Dateiformat

Eine Datei ist eine Sequenz von genau vier Knotentypen: **ConfigItem**, **Divider**,
**CommentBlock**, **BlankLine**.

- **Config Item:** `KEY=value` — Schlüssel, optionaler Wert, optional vorangehende Kommentare,
  optionaler Post-Value-Kommentar. Ein `export`-Präfix (`export KEY=…`) wird toleriert
  (fremde `.env`-Files lesbar).
- **Keys:** Docs: Start `[a-zA-Z_]`, dann `[a-zA-Z0-9_]`. Die Grammatik ist permissiver
  (erlaubt auch `.` und `-` nach dem ersten Zeichen) → für golock festlegen: restriktive
  Validierung loader-seitig (offene Frage, s. `decisions-open.md`).
- **Kommentare:** Einleitung mit `#`; eigene Zeilen oder Post-Value (`FOO=val # comment`).
  Eine Kommentar**zeile** darf **nicht eingerückt** sein (Syntaxfehler); Items dürfen
  eingerückt sein. Eine Kommentarzeile, deren Inhalt mit `@` beginnt, ist eine
  **Decorator-Zeile** (mehrere Decorators pro Zeile erlaubt). Normale Kommentarzeilen
  werden zur Item-Beschreibung (für Codegen), außer Zeilen, die wie auskommentierte Items
  aussehen (`# KEY=value`).
- **Anbindung:** Kommentarzeilen direkt über einem Item werden dessen `preComments`;
  Post-Value-Kommentar an `postComment`. **Leerzeile oder Divider bricht die Anbindung ab.**
- **Document-Header:** Alle CommentBlocks vor dem ersten ConfigItem bilden den Header —
  dort gelten **Root-Dekoratoren**. BlankLines/Dividers unterbrechen die Header-Sammlung
  nicht; nur ein ConfigItem endet sie.
- **Divider:** Kommentar beginnend mit `---` oder `===` (`# ---`, `# ===`); alles danach
  ignoriert. Divider enden CommentBlocks und brechen die Anbindung ans nächste Item;
  konventionelles Ende des Headers.
- **Line Endings/Encoding:** `\n` und `\r\n` gleichwertig (CRLF wird normalisiert,
  Fehlerpositionen auf Originaltext zurückgemappt); implizit UTF-8.

### 4.2 Dekorator-Syntax

- Formen: `@name` (≙ `@name=true`), `@name=value` (single-use), `@func(args)` (bare
  Funktionsaufruf, wiederholbar, Argumente akkumulieren — z. B. mehrfaches `@docs(...)`).
- Wert kann sein: Funktionsaufruf (`@type=string(minLength=3)`), Objekt-Literal
  (`@sensitive={preventLeaks=false}`), Array-Literal, quoted/unquoted String.
- Dekorator-Werte durchlaufen **Expansion** (wie Item-Werte).
- Unquoted Dekorator-Werte dürfen keine Leerzeichen, kein `#`, keinen Newline enthalten.
- Dekorator-Name: Grammatik permissiv, strikte Validierung downstream
  (`[a-zA-Z][a-zA-Z0-9_]*`, sonst Warnung).

### 4.3 Werteregeln (gelten für Item-Werte, Dekorator-Werte, Funktionsargumente)

**Unquoted (Item-Wert):** führend/abschließend Whitepace wird getrimmt; leer nach Trim →
`undefined` (`ITEM=`). **Auto-Coercion:** exakt `true`/`false` → Boolean; Zahlen nur bei
Round-Trip-Sicherheit (`String(num) === original`), keine Leading-Zeros, keine Exponent-
Schreibweise, kein `+`, kein Hex, Safe-Integer-Grenze — sonst String (`.5`, `-0`, `1.50`,
`1e5`, `01` bleiben Strings). `null` wird bewusst **nicht** gecoercet. Kann als
Funktionsaufruf geparst werden, sonst String. Darf kein `#` enthalten, aber Leerzeichen.
Ein Wert, der wie ein Funktionsaufruf aussieht aber nicht parst (z. B. `fn(foo bar)`), ist
laut Docs ein **Fehler**, kein String.

**Quoted (alle Kontexte):** immer String; Stile `'`, `"`, Backtick beliebig; escaptes
Matching-Quote ok. Escape-Semantik: `\<quote>` → Quote (alle Stile); `\$` → `$` und
`\n` → Newline **nur** bei `"` und Backtick. **Single-quoted: keine Expansion, kein
`\$`-Unescape.** Keine rohen Newlines in einzeiligen quoted Strings.

**Unquoted (Dekorator-Wert):** wie oben, zusätzlich keine Leerzeichen.
**Unquoted (Funktionsargument):** darf `#` enthalten, aber nicht ` `, `,`, `)`, Newline —
Argumente mit Leerzeichen müssen quoten.

**Mehrzeilige Werte** (nur Item-Werte): `'…'`, `"…"` (mehrzeilig), `"""…"""`,
``` ```…``` ``` (Triple-Backticks empfohlen). Expansion gilt (außer bei `'`).

**Objekt-/Array-Literale:** `{key=value, …}` (Keys = Identifier, **`=` nicht `:`**),
`[v1, v2, …]`; nestelbar; als Item-Wert implizieren sie den Typ (`record`/`array`);
nicht-parsebare `{`/`[`-Werte fallen auf String zurück. Trailing Comma erlaubt. Mehrzeilig
mit `#`-Kommentaren (Item-Kontext: echte Newlines; Dekorator-Kontext: `#` pro
Fortsetzungszeile).

### 4.4 Datentypen (`@type`)

Pipeline: Raw-Wert → **Coercion** → **Validierung**. Alle Typen außer `string` trimmen vor
der Validierung; Whitespace-only zählt als empty. **Empty-Werte überspringen die
Typ-Validierung komplett** (nur `@required`/`@optional` entscheiden). Default ohne `@type`:
Inferenz wo möglich (statische `123`→number, `true`→boolean; `eq()`→boolean; `concat()`→string),
sonst `string`; Quotes erzwingen String. **Dynamische Typ-Optionen** erlaubt
(`minLength=if(eq($APP_ENV, production), 32, 8)`); der ganze Typ kann dynamisch sein
(`@type=if(…, url, string)`), aber generierte Typen dürfen nicht pro Environment variieren.

| Typ | Optionen (Auswahl) | Besonderheiten |
|---|---|---|
| `string` (Default) | `minLength`, `maxLength`, `isLength`, `startsWith`, `endsWith`, `matches` (RegExp via `regex()`), `trim`, `toUpperCase`, `toLowerCase`, `allowEmpty` | Whitespace bleibt Default |
| `number` | `min`, `max` (inklusive), `coerceToMinMaxRange` (Clamping), `isDivisibleBy`, `isInt`, `precision` | String→Number; Precision-Rundung |
| `boolean` | — | True: `t/true/yes/on/1` (auch als String); False: `f/false/no/off/0`; sonst invalid |
| `url` | `prependHttps`, `allowedProtocols` (default http/https, `*`=alles), `allowNoHost`, `allowedDomains`, `noTrailingSlash`, `matches` | Whitespace/Control rejectet; Host-Checks (Backslash, percent-codierter Host, IPv4-Shorthand, Hyphen-Labels);Checks aktuell Warnings, im nächsten Major Errors |
| `domain` | `allowWildcard`, `allowSingleLabel`, `allowIp`, `allowIpV6`, `normalize`, `matches` | Bloßer Hostname, kein Protokoll/Port/Pfad |
| `enum` | Member: positionale Werte oder `$REF`-Arrays | Einziger Typ ohne Member **ungültig** (Schemafehler); Coercion der Member |
| `email` | `normalize`, `allowedDomains` | — |
| `port` | `min` (default 0), `max` (default 65535) | Integer 0–65535 |
| `ip` | `version` (4\|6), `normalize` | IPv6 akzeptiert IPv4-mapped |
| `semver` | — | RFC-semver |
| `isoDate` | — | ISO 8601, optional Zeit + ms |
| `timeZone` | — | IANA-Zone, case-sensitiv; Go: `time.LoadLocation`/embedded tzdata |
| `uuid` | `version` (1–8) | RFC 9562, inkl. NIL/MAX |
| `md5` | — | 32 Hex; wird lowercase normalisiert |
| `duration` | `output` (ms\|seconds\|minutes\|hours\|days\|weeks), `min`/`max` | Human-Strings (`1h`, `30m`, `500ms`, `2days`) oder nackte Zahl = ms; gleicher Parser wie `cache(ttl=…)` |
| `array` | Elementtyp (1. positionales Arg, nestelbar), `separator` (default `,`), `format` (`separator`\|`json`), `minLength` (**default 1**), `maxLength`, `isLength`, `unique` | 3 Eingabeformen: Literal, separator-gejointer String, JSON-Array; **Fehler pro Element**; empty Input → `undefined` (nie leeres Array; `[]` nur mit `minLength=0`) |
| `record` | Werttyp (1. positionales Arg), `keyType`, `entriesMinLength` (**default 1**), `entriesMaxLength`, `entriesIsLength` | JSON-Objekt-Strings ok; **Fehler pro Entry** |
| `simpleObject` | — | Deprecated Alias von `record` |

Plugins können eigene Datentypen registrieren (npm-spezifisch, für Go s. § 9).

### 4.5 Builtin-Funktionen

Der Parser parst Funktionen, nie ausführt. Semantik lebt im Loader. Pflicht für jedes
Spec-Tool sind die vier **Expansions-Funktionen** `ref`/`concat`/`exec`/`fallback`.

**Core:**

| Funktion | Verhalten |
|---|---|
| `ref(ITEM)` | ≙ `${ITEM}`/`$ITEM` — Referenz auf anderes Item |
| `concat(…)` | Verkettet zu String; verschachtelte `concat`-Args werden beim Expansion-Recursion geflacht |
| `exec(cmd)` | ≙ `$(cmd)` — Subprozess, Output getrimmt; Kind-Env = resolved + ambient |
| `fallback(a, b, …)` | Erster Wert ≠ undefined und ≠ `""`; sonst undefined |
| `remap(wert, match, result, …, default)` | (match, result)-Paare; ungerades Rest-Arg = trailing default; Match-Wert: String, `undefined` oder `regex()`; kein Match + kein default → Originalwert |

**Utilities:** `ifs()` (cond/value-Paare, erster truthy, sonst default/undefined),
`regex(pattern, flags)` (Flags `d g i m s u v y`; Pattern **ohne** umgebende Slashes;
deprecated: blinde `/re/`-Strings), `forEnv(a, b, …)` (bool, ob aktuelle Env in Liste;
require `@currentEnv`), `eq(a,b)`, `if(cond, a, b)`, `not()` (falsy = `false`,`""`,`0`,`undefined`),
`and()`/`or()` (≥2 Args, **short-circuit** für Funktionsaufrufe, aber Referenzen werden
trotzdem aufgelöst), `isEmpty()`, `domainFromUrl()` (Host extrahieren, lowercase + Punycode,
inferierter Typ `domain`; unparsecbar → Resolution-Fehler), `jsonKey(src, "db.host")`
(Dot-Pfad; exakter Top-Level-Key mit Punkt im Namen hat Vorrang; Objekt/Array-Ergebnis →
JSON-Text; invalides JSON/fehlender Pfad = Fehler mit verfügbaren Keys).

**Random-Generatoren** (kryptografisch sicher → Go: `crypto/rand`): `randomNum()` (Integer
default; 1 Arg = 0…max inkl., 2 Args = min…max inkl.; `precision=N` → Float), `randomUuid()`
(v4), `randomHex(n)` (default n = Zeichen, `bytes=true` → Bytes), `randomString(n)`
(default 16, `A-Za-z0-9`, `charset=`).

**`generateOtp()`** (TOTP): Shared Secret (Base32 oder komplette `otpauth://`-URI);
Optionen `digits` (6–10, default 6), `period` (default 30 s), `algorithm`
(SHA1\|SHA256\|SHA512, default SHA1), `encoding` (base32\|hex\|ascii); URI-Parameter werden
nutzt, explizite Optionen overrideen; **`cache(generateOtp(...))` = Fehler**.

**`cache()`**: 1. Arg = zu cachelnder Resolver; `ttl=D` (default `forever`; Duration-Strings
`ms/s/m/h/d/w`, nackte Zahl = ms); `key=S` (expliziter Key); Auto-Invalideierung bei
Änderung des gewrapten Ausdrucks.

**Encryption:** `varlock("local:<payload>")` (Decrypt at rest), `varlock(prompt)`
(interaktiv abfragen → verschlüsseln → **Write-back in die Quelldatei**), `keychain(…)`
(nur macOS, Swift-Daemon).

**Plugin-Resolvers** (`op(...)`, `awsSecret(...)`, `vaultSecret(...)` etc.) kommen aus
Plugins — npm-Ökosystem, für Go eigenes Konzept (§ 7.5, § 9).

### 4.6 Item-Dekoratoren

Defaults pro Item erben aus Root-Defaults (`@defaultRequired`, `@defaultSensitive`,
`@defaultDynamic`).

| Dekorator | Semantik |
|---|---|
| `@required` / `@optional` | required fails bei `undefined` **oder** leerem String; dynamisch via `forEnv()`/`eq()` |
| `@sensitive` | redigiert Output (`▒`), Leak-Detection; **Options-Objekt:** `enabled`, `preventLeaks`, `redact`, `allowShortValue`. Plausibilitätsprüfung: kurze Werte, Booleans/Zahlen, currentEnv-Item, Secrets in public Werten werden gemeldet |
| `@public` | ≙ `@sensitive=false` |
| `@internal` | nur varlock-intern: resolviert/referenzierbar, aber ausgeschlossen aus injizierten Env-Vars, Blob, generierten Typen, Integrationen; `run` strippt internal Items auch aus ambient env |
| `@dynamic` / `@static` | Runtime- statt Build-Time-Resolution; **`@dynamic=boot`**: pro-instance bei Process-Start gebundene Werte (nur relevant unter `freeze`; Restrictions s. 4.9) |
| `@type` | s. 4.4 |
| `@example` | Beispielwert für Tooling |
| `@docs(url)` / `@docs(desc, url)` | Doku-URL für generierte Typen; wiederholbar |
| `@tag(name, …)` | Tags für `--filter`, `pick`/`omit`, Codegen-`filter=`; wiederholbar; ungültiger Name = Schemafehler |
| `@icon` | Iconify-ID für generierte Typen |
| `@deprecated` | bool oder Message; nur Markierung (CLI Strike-Through, JSDoc) |
| `@auditIgnore` | unterdrückt „unused in schema“ für dieses Item |
| `@placeholder` | expliziter Placeholder für Credential-Proxy |
| `@proxy` | Item-Wert über Credential-Proxy routen (Child sieht nur Placeholder); **impliziert `@sensitive`**; Funktionsform: `domain`, `path`, `method`, `block`, `approval`, `keys`, `substituteIn`, `rules`, `transform`; Wertform: `passthrough`\|`omit` |
| `@docsUrl` | deprecated → `@docs(url)` |

### 4.7 Root-Dekoratoren (im Header)

Wichtig: **Built-in-Defaults ohne Dekorator sind `@defaultRequired=true` und
`@defaultSensitive=true`** — `varlock init` schreibt aber `@defaultRequired=infer` und
`@defaultSensitive=false`.

**Environments & Defaults:**

| Dekorator | Semantik |
|---|---|
| `@currentEnv=$FLAG` | Environment-Flag; muss einfache Referenz auf ein Item sein (eigenes File oder `@import`); steuert `.env.<env>`-Loading + `forEnv()`; **overrideet `--env`**; nur in `.env.schema` |
| `@envFlag` | deprecated → `@currentEnv=$X` |
| `@defaultRequired` | `true` (Default bei Abwesenheit) / `false` / `"infer"` (Items mit Wert im selben File required). **Pro File** |
| `@defaultSensitive` | `true` (Default) / `false` / `inferFromPrefix(PUBLIC_)`. Pro File |
| `@defaultDynamic` | `inferFromSensitive` (Default) / `true` / `false`; `boot` als Default ungültig |
| `@disable` | `true` ⇒ Datei wird nicht geladen; typisch mit `forEnv()` |

**Schema-Komposition:**

| Dekorator | Semantik |
|---|---|
| `@import(path, …)` | wiederholbar; Datei oder Directory (trailing `/`); `~` = Home; `enabled=<expr>`, `allowMissing`, `pick`/`omit` (Selektor-Sprache, bei Import-Ketten Intersektion); lokale Definition gewinnt |
| `@setValuesBulk(dataResolver, …)` | Bulk-Werte aus externer Quelle (`opLoadEnvironment(...)`, `exec(...)`) als Definitionen injizieren; `format` `json`/`env` (Auto-Detect via führendem `{`), `createMissing` (default false, nicht in generierten Typen), `enabled`, `pick`/`omit`; Priorität: process.env > höhere Files > bulk > Schema-Defaults |
| `@plugin(identifier)` | lädt Plugin (npm-Paket); registriert Decorators, Resolver, Typen, Generators |

**Loading & Runtime-Schutz:**

| Dekorator | Semantik |
|---|---|
| `@cache` | `auto`\|`memory`\|`disk`\|`disabled`; `auto`: disk bei nativem Encryption-Backend außerhalb CI, sonst disk mit `_VARLOCK_CACHE_KEY`, sonst memory |
| `@redact` | bool oder `{console, stdout}`; Log-Redaction; hieß bis v1.22 `@redactLogs` (beide im selben Schema = Fehler) |
| `@preventLeaks` | Leak-Detection: scannt ausgehende HTTP-Responses (nur JS-Runtime-Integrationen) |
| `@encryptInjectedEnv` | encryptet injizierten Env-Blob (AES-256-GCM) mit `_VARLOCK_ENV_KEY`; default false |
| `@disableProcessEnvInjection` | keine process.env-Injection (muss statisch sein) |
| `@injectUndefinedAsEmpty` | undefined als `""` injizieren (dotenv-kompatibel); default false; statisch |

**Audit-Decorators:** `@auditIgnorePaths(...)` (Verzeichnis-/Pfad-Ausnahmen),
`@auditIgnoreKeys(...keys)` (exakte Keys/Globs), `@auditExtraPatterns(...regex(), fileTypes)`
(eigene Scan-Muster; erste Capture-Group = Env-Key; erkannte Default-Extensions:
`.js .mjs .cjs .jsx .ts .mts .cts .tsx .vue .svelte .astro .mdx .py .go .rb .php .rs .java .cs`).

**Proxy-Root-Form:** `@proxyConfig={egress?: "permissive"|"strict", reload?: "off"|"manual"|"auto"}`;
`@proxy(...)` im Header = detached Regel.

**Codegen-Dekoratoren** (alle wiederholbar, je 1 Output-File; Common-Args `path`, `auto`
(default true), `executeWhenImported`, `filter`): `@generateTsTypes()` (+`exposeEnv`,
`processEnv`, `importMetaEnv`, `icons`), `@generatePythonEnv()`, `@generateRustEnv()`
(serde), **`@generateGoEnv()`** (`Env`-Struct, `Load()`, `SensitiveKeys`-Map),
`@generatePhpEnv()` (PHP 8.1+), `@generateJavaEnv()` (Java 17+, Jackson),
`@generateCsharpEnv()` (.NET 6+), `@generatePwshEnv()` (PS 7.4+); `@generateTypes()` ist der
deprecated TS-only-Alias.

### 4.8 Variable-Expansion / Interpolation

Erfindet **im Parser** statt und gilt für Item-Werte, Dekorator-Werte und Funktionsargumente
(rekursiv, auch in Literalen). Nicht-String-Werte und **single-quoted Strings werden nie
expandiert**.

| Syntax | Wird zu |
|---|---|
| `$ITEM_NAME` | `ref(ITEM_NAME)` (Regex ohne Dots) |
| `${ITEM_NAME}` | `ref(ITEM_NAME)` (Punkte erlaubt) |
| `pre${ITEM}post` | `concat("pre", ref(ITEM), "post")` |
| `${ITEM:-default}` und `${ITEM-default}` | `fallback(ref(ITEM), "default")` — Operator wird **nicht** unterschieden; default = String-Slice bis zum ersten `}` |
| `$(cmd)` | `exec("cmd")` — balanced parentheses + Quote-Awareness, `\$(` = escape |
| Escaping | `\$` verhindert Expansion; in `"`/Backtick-Strings wird `\$` zu `$` |

Durchlauf-Reihenfolge: **execs → simple refs (`$VAR`) → bracketed refs (`${VAR}`)**.
Bekannter Defekt des Originals: ein `$VAR` **innerhalb** eines `:-`-Defaults
(`${FOO:-$BAR}`) wird im Simple-Ref-Pass zerschnitten → kein korrektes `fallback`;
nested Defaults werden nicht unterstützt (Doku empfiehlt direkt `fallback(ref(FOO), ref(BAR))`).
**Zirkel-Erkennung fehlt im Parser** — sie muss loader-seitig kommen (tut sie: `findGraphCycles`).

### 4.9 Builtin- und Reserved-Variablen

**Builtin `VARLOCK_*`** (opt-in: existieren nur wenn referenziert oder leer deklariert):
`VARLOCK_ENV` (`development|preview|staging|production|test`; Erkennungs-Priorität: Test →
Plattform-Env → Branch-Inferenz in CI → CI-Fallback `preview` → lokal `development`),
`VARLOCK_IS_CI`, `VARLOCK_BRANCH`, `VARLOCK_PR_NUMBER`, `VARLOCK_COMMIT_SHA`/`_SHORT`,
`VARLOCK_PLATFORM`, `VARLOCK_BUILD_URL`, `VARLOCK_REPO`, `VARLOCK_RUNTIME`
(JS-spezifisch), `VARLOCK_OS`. Eingebaute Plattformer: GitHub Actions, GitLab CI, Vercel,
Netlify, Cloudflare, AWS Amplify/CodeBuild, Azure Pipelines, Bitbucket, Buildkite, CircleCI,
Jenkins, Railway, Render, Travis, Google Cloud Run, Deno Deploy, Zeabur, Firebase App
Hosting, Fly. u. a.; Dev-Sandboxes (CodeSandbox, StackBlitz, Codespaces, Gitpod, Replit)
werden als Platform gemeldet aber `VARLOCK_IS_CI=false`.

**Reserved-Namespace:** `VARLOCK_*` (0 Underscore) = von varlock berechnet; `_VARLOCK_*`
(1) = **Benutzer-Konfiguration**; `__VARLOCK_*` (2) = varlock-intern.
Schema-Items mit `_VARLOCK_`-Präfix sind reserviert (aus Blob/Typen/Provenance ausgeschlossen
+ Warning).

Konfig-Variablen: `_VARLOCK_ENV_KEY` (Blob/Frozen-Decrypt-Key),
`_VARLOCK_ALLOW_PLAINTEXT_FROZEN_ENV`, `_VARLOCK_CACHE_KEY`, `_VARLOCK_REDACT_STDOUT`,
`_VARLOCK_FILTER`, `_VARLOCK_DYNAMIC_BUILD_ACCESS_MODE`, `_VARLOCK_THROW_ON_LOAD_ERROR`,
`_VARLOCK_ALLOW_EMPTY_CONFIG`, `_VARLOCK_USE_INJECTED_ENV`, `_VARLOCK_USE_FROZEN_ENV`.
Aliass-Regel: Plattformen ohne führende `_` (AWS Lambda) akzepten Namen ohne Underscore;
bei beiden Formen gewinnt `_VARLOCK_*`.

Interne: `__VARLOCK_ENV` (serialisierter Env-Graph), `__VARLOCK_RUN` (Recursions-Schutz),
`__VARLOCK_REDACTED_STREAMS`, `__VARLOCK_CLI_CHILD`, `__VARLOCK_EXECUTION_PHASE`.

### 4.10 Validierungs- und Fehlerverhalten

- `ITEM=` → `undefined`; `ITEM=""` → expliziter leerer String — **beide unterscheiden sich
  beim Mergen mehrerer Definitionen**. Empty überspringt Typ-Validierung; nur `@required`
  entscheidet (fails bei `undefined` **oder** `""`). Whitespace-only = empty (außer `string`).
- **Schemafehler** (Beispiele): `enum()` ohne Member; ungültiger `@tag`-Name;
  `@redactLogs`+`@redact` gleichzeitig; Boot-Key-Verstöße; „looks-like-call“-Werte, die nicht
  parsen; Parse-Fehler mit Position (line/column, CRLF-remapped).
- **Granulare Validierungs-Fehler:** array pro Element (`[1] …`), record pro Entry.
- **Warnings (im nächsten Major Errors):** URL-Checks/Protocol-Default, blinde `/regex/`-Strings,
  deprecated Decorators/Syntaxen, Short-Values <3 Zeichen (bei `@defaultSensitive`),
  `VARLOCK_ENV`-CI-Fallback.
- **Nicht schützbare sensitive Werte** werden gemeldet: <3 Zeichen (Error bei explizitem
  `@sensitive`), Booleans/Zahlen, currentEnv-Item, Secrets in unsensitive Werten.

### 4.11 Identifizierte Diskrepanzen / Öffentliche Punkte für den Go-Port

1. **Key-Zeichen:** Grammatik erlaubt `.`/`-`; Docs verbieten `BAD-KEY` → Ziel-Validierung
   festlegen (offene Frage D2 in `decisions-open.md`).
2. **Divider-Genauigkeit:** Grammatik-Zeichenklasse `[-=*#]` vs. gedokumentetes `---`/`===` →
   Doc-Verhalten implementieren.
3. **Eingerückte Kommentarzeilen = Syntaxfehler** (Items dürfen eingerückt sein) — explizit
   behandeln.
4. **„Looks-like-call“-Fallback:** Rohgrammatik fällt auf String zurück, Docs verlangen
   Fehler → Loader-Prüfung nachziehen.
5. **Expansion-Reihenfolge** erzeugt bei `$VAR` in `:-`-Defaults Garbage; nested Defaults
   unsupported → gleiche Warn-/Fehlerstrategie wählen.
6. **`simpleResolver` ist Test-Code** — nicht als Semantikvorlage verwenden.
7. **README (alt) vs. reference.mdx (neu):** reference.mdx + Code sind maßgeblich.
8. **Gemischte Funktions-Args** (positional + named): Original wirft bei Vereinfachung →
   Go-API sollte geordnete Liste getrennt führen.
9. **`export`-Präfix** wird toleriert — beim Round-Trip-Wegschreiben beachten.

### 4.12 JS-Semantik, die in Go bewusst nachgebildet werden muss

- **Auto-Coerce-Zahlenregeln** (Round-Trip, Safe-Integer-Grenzen, `null` bewusst nicht) —
  Go: `strconv` mit expliziten Grenzen; Float-Formatierung weicht ab.
- **`undefined` vs. `""`** als Merge-/Inject-Semantik — Go: Pointer/nil oder Sentinel.
- **JS-RegExp-Semantik** (`regex()`-Flags `d g i m s u v y`); Expansion nutzt Lookbehind
  `(?<!\\)` — Go RE2 (`regexp`) unterstützt **keine** Lookarounds → manuell implementieren.
- **WHATWG-URL-Semantik** für `url`/`domain`/`domainFromUrl` — Go `net/url` weicht ab; die
  dokumentierten Zusatzregeln sind die eigentliche Spezifikation.
- **IANA-Zeitbank** → `time.LoadLocation` oder embedded tzdata.
- **AES-256-GCM** — in Go direkt verfügbar (`crypto/aes`, `crypto/cipher`).
- **CRLF-Normalisierung + Offset-Remapping** bei Fehlerpositionen.

## 5. Load-Pipeline, Environments, Import

### 5.1 Entry-Point-Auflösung

1. `--path` (wiederholbar) → 2. `package.json` → `varlock.loadPath` (nur cwd) → 3. cwd.
2. Existenz-Check aller Pfade (Fehler = Exit 1).
3. Ein Pfad: Verzeichnis (trailing `/`) → Directory-DataSource; Datei → Datei-DataSource.
   Mehrere Pfade: alle werden geladen, spätere Pfade = höhere Precedence.
4. Nach Load: interne Resolvers registrieren sich (`varlock()`/`varlock(...)`,
   `keychain()`); `process.env` gilt immer als Override-Ebene.

### 5.2 Datei-Erkennung und Auto-Load-Reihenfolge

Dateinamen-Muster `.env[.<env>][.<suffix>]`; Suffix-Klassifikation: `schema` → Schema,
`sample|example` → Beispiel, `default|defaults` → Defaults, `local|override` → Overrides,
sonst Werte; übriger Teil = Env-Qualifier (`applyForEnv`). Explicit imports/roots sind nie
env-specific.

Auto-Load eines Verzeichnisses:

1. `.env.schema`, dann `.env`, dann `.env.local` (ohne Import-Verarbeitung).
2. Current-Env aus eigenem `@currentEnv` early-resolve (Fallback `--env` bewusst **nicht**
   zuerst — ein Import könnte das echte Flag liefern).
3. Wenn Env gesetzt: `.env.<env>` + `.env.<env>.local` laden.
4. Imports aller Kinder in Reverse-Reihenfolge (ältestes zuerst) verarbeiten.
5. Env-Flag erneut prüfen (Import kann es liefern/setzen) → ggf._env-Dateien nachladen.

### 5.3 Precedence (aufsteigende Dominanz)

- Innerhalb eines Verzeichnisses: `.env.schema` < `.env` < `.env.local` < `.env.<currentEnv>`
  < `.env.<currentEnv>.local`
- Imports: späterer Import überschreibt früheren; **importierende Datei überschreibt
  importierte Dateien**.
- **`process.env`-Overrides immer am höchsten.**
- Multi-Path: spätere Pfade höher.
- Diamond-Imports werden dedupliziert (gleiche Quelle nur einmal geladen).

### 5.4 Current-Env / `@currentEnv`

Root-Decorator `@currentEnv=$FLAG` (Flag-Item muss im selben Schema oder via `@import`
definiert sein). Wert wird per Early-Resolve **vor allem anderen** aufgelöst und steuert
welche `.env.<env>`-Dateien geladen werden. `--env` ist nur Fallback und wird von
`@currentEnv` overridet. Built-in `$VARLOCK_ENV` auto-detekt CI/Deploy-Plattform.
Flag-Propagation reicht die Import-Kette nach oben, solange der Key durch alle Import-Filter
sichtbar ist. Zirkuläre Imports → Fehler mit Chain-Angabe.

### 5.5 Auflösung (Resolution)

Nach dem Laden (finishLoad): Builtins registrieren, Reserved-Key-Warnungen, Root-Decorator-
Process-Phase, `@cache`-Policy, Item-Processing (Resolver/Decorators/`@type`-Plan/Tags),
Zyklen-Check, Boot-Item-Check, Root-Decorator-Execute-Phase, Settings-Decorators,
Scrubbing sensibler Werte aus Fehlermeldungen. Danach parallele **topologische Auflösung**
(Dep-Graph aus Value-Resolvers + Decorator-Deps): pro Item erst Metadaten
(required/sensitive/dynamic), dann Value-Resolver, dann **Coercion** (z. B. String→number/bool),
dann **Validierung** (mit Warnungen). Sensitivitäts-Plausibilität: Werte < 3 Zeichen → Error
(wenn explizit `@sensitive`) bzw. Warning; < 12 → Warning; booleans/numbers nie sensitive;
currentEnv-Item nie sensitive. Empty/undefined → Short-Circuit (composite: auch `''` →
undefined) mit `@required`-Check (außer `deferBootRequired` bei `@dynamic=boot`).

### 5.6 Woher Werte kommen (Sources, geordnet)

1. `process.env`-Override (immer highest).
2. Dateiwerte: Plaintext, `varlock("local:<ct>")` (device-local decrypt), `keychain(...)`
   (macOS), Plugin-Resolver (`op(...)` etc.), `exec(...)`, `cache(...)`.
3. `varlock(prompt)`-Placeholder → interaktiver Prompt → Encrypt → **Write-back** in die
   Quelldatei.
4. `@setValuesBulk()` (Bulk-Injection auf Precedence-Level der Datei).
5. Builtins.

Prompts/Decrypts werden gebatcht (Prompts vor Decrypts), Cancellation bricht den Batch ab.

### 5.7 Import (`@import()`)

- Quellen: nur lokale `.env`-Dateien (Name muss mit `.env.` beginnen); Pfad muss mit `./`,
  `../`, `/` oder `~/` beginnen. Verzeichnis-Import nur mit trailing `/` (lädt das komplette
  Verzeichnis inkl. Schema + env-spezifische Dateien; Flag wird geerbt, außer das
  Verzeichnis hat ein eigenes `@currentEnv`). HTTP/npm-Imports: „not supported yet".
- Partial: `pick=[...]`/`omit=[...]` (Selektor-Sprache wie `--filter`, aber ohne
  Decorator-Selektoren — Filter greift beim Laden vor Resolution); nicht kombinierbar;
  bei Import-Ketten werden alle Filter **geschnitten** (intersect).
- `enabled=<bool-expr>`: bedingtes Laden; `allowMissing=true`: fehlender Pfad wird still
  übersprungen.
- Item ohne Wert (`ITEM=`) wird beim Values-Suchen übersprungen, kann aber Decorators/
  Description bringen. `@disable` in importierter Datei skippt sie komplett.

### 5.8 Environments und Monorepos

- Environment-Definition: `@currentEnv=$FLAG` im Schema; Auswahl: process.env > Schema-Default;
  `--env` nur Fallback.
- `.env.local`-Skipping im `test`-Env ist **nicht** Default (Vite-Verhalten); opt-in via
  `@disable=forEnv(test)`.
- Monorepos: ein `.env.schema` pro Paket, Resolution immer aus **cwd** (kein Wandern nach
  oben); Sharing via `@import(../../, pick=[...])` oder Tag-basiert (`@tag(web)` +
  `pick=[#web]`); `package.json` `loadPath`/`filter` als Alternative ohne eigene Schema;
  Turborepo: Env-Flags in `turbo.json` `env`/`globalEnv` deklarieren; `flatten` für
  partielle Build-Kontexte (z. B. Docker).

## 6. Secrets: Sensitivity, Redaction, Encryption

### 6.1 Sensitivity-Modell

Default ist `@sensitive=true`. Determinations-Reihenfolge: explizites `@sensitive`/`@public`
(bzw. `@sensitive={enabled=…, preventLeaks=…, redact=…, allowShortValue=…}`) → Data-Type-Default
→ Root `@defaultSensitive=<bool>` bzw. Präfix-Inferenz (`P`-Präfix = nicht sensitive) →
Default true. Resolver `varlock()`/`keychain()` implysensitiv (respektiert explizites
`@sensitive=false`, sonst Warnung). `@proxy`-managed Items werden **erzwungen** sensitive.
Plausibilitätsregeln (short values, booleans, numbers, Composite-Nicht-String, currentEnv-Item,
Secret-in-public-Value) → Warning (bei `@defaultSensitive`) bzw. Error (bei explizitem
`@sensitive`).

### 6.2 Redaction

Maske behält die ersten 2 Zeichen + `▒` (`my▒▒▒▒▒`); Nicht-String-Sensitive → `[REDACTED]`.
Orte: `--agent`-Output, `explain`, Error-Scrubbing. `run`: per-stream Redaction bei
Pipe/Redirect (100 ms Chunk-Holdback, Split-Warnung, max. 2 s Drain nach Child-Exit).
Node-Runtime patches zusätzlich `console`, stdout/stderr und Server-Responses (Leak-Prevention
via `@preventLeaks`) — Node-spezifisch (§ 8). `reveal` = bewusste Plaintext-Anzeige.

### 6.3 Blob-Verschlüsselung (`varlock:v1:`)

**AES-256-GCM**, 12-Byte Random-IV, 16-Byte AuthTag; Format
`"varlock:v1:" + base64(iv ‖ ciphertext ‖ tag)`; Key = 64-Hex-Zeichen (256 bit) aus
`_VARLOCK_ENV_KEY` (Alias `VARLOCK_ENV_KEY` auf Plattformen ohne `_`-Namen). Verwendung:
Frozen-File, `__VARLOCK_ENV`-Blob, Framework-Build-Output. `generate-key` = 32 Random-Bytes
als Hex.

### 6.4 Local Encryption (at rest in `.env`-Dateien)

Value-Format `varlock("local:<ciphertext>")`, Placeholder `varlock(prompt)`.
Krypto: **ECIES** — P-256 ECDH, HKDF-SHA256 (Salt `"varlock-ecies-v1"`, Info
`ephemeralPub‖recipientPub`), AES-256-GCM (12-Byte-Nonce); Payload
`version(0x01) ‖ ephemeralPub(65 B uncompressed) ‖ nonce(12) ‖ ciphertext ‖ tag(16)` —
wire-kompatibel zum Swift Secure-Enclave-Helper.

Backends (Auto-Detect): macOS Secure Enclave (Swift-Binary, Touch ID), Windows NCrypt TPM
(Fallback DPAPI), Linux TPM2/Secret Service, Datei-Fallback (reines ECIES, alle Plattformen;
P-256-KeyPairs als JSON unter `<userDir>/local-encrypt/keys/<keyId>.json`, Mode 0600).
`userDir` = `$XDG_CONFIG_HOME/varlock` → legacy `~/.varlock` → `~/.config/varlock`.
Encrypt braucht nur den Public Key; Decrypt läuft über Daemon-Client (Session-Caching,
`varlock lock` invalidiert) oder One-shot. **Es gibt kein `.env.enc`-Dateiformat** —
verschlüsselte Werte liegen inline in normalen `.env`-Dateien.

### 6.5 Related flows

`varlock encrypt` (stdin/Prompt → Ciphertext; `--file` Batch in-place) ↔ automatischer Decrypt
beim Load; `varlock(prompt)` → Prompt → Encrypt → Write-back; `varlock reveal`;
`varlock lock`; `generate-key` → `_VARLOCK_ENV_KEY` (deploy-seitig, unabhängig von
local-encrypt).

## 7. Weitere Feature-Bereiche

### 7.1 Frozen Env

- **Zweck:** kompletten Graph einmalig zur Build/Deploy-Zeit auflösen + validieren, als
  Artefakt mitschiffen; Runtime ohne CLI/`.env`/Resolver-Credentials; atomarer Rollback.
- **Dateiformat:** `.varlock-frozen-env` (default), Inhalt = serialisierter Env-Graph als JSON
  (`blobFormatVersion`, `varlockVersion`, `basePath`, `sources[]` mit `contentHash`,
  `absentSourcePaths`, `settings`, `config{key: {value, isSensitive, isDynamic, boot, …}}`,
  `frozen: true`), optional als `varlock:v1:`-AES-GCM-Blob (default Pflicht;
  `--allow-plaintext` für Key-lose Schemas mit Warnung). Datei Mode **0600**, geschrieben via
  temp+rename.
- **Nutzung nur explizit:** `_VARLOCK_USE_FROZEN_ENV` = unset/`0`/`false` → nie; `1`/`true` →
  Default-Pfad; sonst Pfadwert. Geforderte aber fehlende/falsch verschlüsselte Datei =
  **harter Fehler, nie Fallback**. `_VARLOCK_FILTER` + frozen → Fehler.
- **Boot keys** (`@dynamic=boot`): im Payload als `boot={type,typeArgs,required}` recorded;
  beim Boot überschreibt der process.env-Wert (gesetzt auch wenn leer) den Default und wird
  gegen Typ/required geprüft; Nothing may reference boot keys; Type muss builtin/non-composite
  sein; kein `@internal`; currentEnv darf nicht boot sein.
- **Alternativ-Transport:** `freeze --out -` → `__VARLOCK_ENV`-Blob +
  `_VARLOCK_USE_INJECTED_ENV=1` + `_VARLOCK_ENV_KEY` (Serverless-tauglich; Size-Limits
  128 KB/4 KB). Reuse-Logik mit Drift-Check via `contentHash`.

### 7.2 Proxy (Credential-Broker)

**Zweck:** Credential-Broker für AI-Agents/untrusted Children. Das Child sieht **Placeholders**
statt Secrets; echte Werte werden nur an der Netzwerkgrenze in die Verbindung zu verifizierten
Upstreams injiziert (`varlock proxy run -- claude`). Secrets nur im Speicher.

**Rules** (`@proxy` Item-Decorator = attached rule; im Header = detached policy rule):

- `domain` (Pflicht, Globs), `path` (Glob auf kanonisiertem Pfad), `method`, `block=true`
  (gewinnt immer), `keys=[…]` (weitere Items injecten), `rules=[…]` (Grouping pro Domain),
  `substituteIn` (`header` default / `header:<name>` / `path` / `query[:param]` /
  `body:<path>` / `body:*`; eine Substitution pro Target, sonst 403; Never-Substitute-Header:
  cookie, host, x-forwarded-*, …), `approval=true|{each=host|endpoint|request, maxDuration}`,
  `transform={scheme=…}`.
- `@proxyConfig={egress="permissive"|"strict", reload="off"|"manual"|"auto"}` im Header;
  `strict` = nur gematchte Rules erlaubt.
- **Transforms:** `hmac-sha256`, `hmac-sha512`, `http-basic` eingebaut; Plugin-Schemes
  (aws-sigv4) via `registerProxyTransformScheme`. Transform-Credential wird *consumed*
  (Child kann nie gültige Anfrage produzieren), Signatur über finalen Outbound-Request.
- **Placeholders:** explizit `@placeholder=…` → typbasiert generiert (`generatePlaceholder`
  der DataType) → generisch `vlk_placeholder_<KEY>_…` (Warnung). Modi pro Item:
  `@proxy=passthrough` / `@proxy=omit`; sensitive Items ohne Rule → Placeholder.
- **TLS:** ephemere In-Memory-CA pro Run, Per-Host-Zertifikate (3 Tage, auto-re-minted),
  Injection nur auf verifizierten Public-TLS-Hosts; MITM nur HTTP/1.1; Response-Scrubbing
  nur kleine/unkomprimierte Text-Bodies (Defense-in-Depth).
- **Running:** Sessions (durable Records), Attach an Daemon per Verzeichnis, `--expose` +
  WebSocket-Tunnel + Data-Plane-Token für Remote-Sandboxes; Child-Wiring via
  `HTTP(S)_PROXY`, `NO_PROXY`, CA-Env-Vars; Stdout-Redaction pro Stream; Schema-Fingerprint-
  Check + Hot-Reload nur von humainem Terminal (Agent-Reload verweigert + geloggt);
  Audit-Log pro Session (host/method/path/hash/rule/decision/keynames, nie Werte).
- **Sandboxing:** `--sandbox` = macOS sandbox-exec Jail (loopback-only egress, Deny auf
  varlock-Dir/Keychain); `--sandbox=docker|podman` = `--internal`-Netz + Forwarder-Container;
  Third-Party-Rezepte (smolvm, Fence, MXC …).
- **Approvals/Grants:** `ApprovalRequest` an exakte Anfrage gebunden (method + verifizierter
  Host + Pfad + bodyHash + nonce + expiresAt), `ApprovalLifetime` = `once|session|duration`,
  Provider muss fail-closed sein; Standing-Grants mit `grantKey` (ruleId + `each`-Granularität
  host/endpoint/request) und schema-maxDuration.

### 7.3 Caching

- Generischer KV-Store (nicht nur Env-Werte) für Plugins (`cacheTtl`) und `cache(fn, ttl=…)`;
  typsicher (JSON-Envelope `{k, v}` bindet Ciphertext an seinen Key — Swap-Schutz).
- Ort: Disk `~/.config/varlock/cache/<keyId>.json`, eine Datei pro Encryption-Key; Keys sind
  Plaintext-Strukturen, nur **Values** verschlüsselt (local-encrypt bzw. `_VARLOCK_CACHE_KEY`,
  256-bit Hex); pro-user, projektübergreifend geteilt.
- Modi (`@cache` + Auto-Policy): `auto` → disk wenn nativer Backend und nicht CI, sonst disk
  wenn `_VARLOCK_CACHE_KEY` gesetzt, sonst memory; explizit `memory`/`disk`/`disabled`.
- Entry `{v: encrypted, c: createdAt, e: expiresAt}`; `forever` ≈ 100 Jahre; TTL-Parse
  `ms|s|m|h|d|w` (+ Langformen), bare numbers = ms, `0` abgelehnt.
- Invalidation: TTL (lazy), `cache clear`, Key-Rotation, `--clear-cache`.
- Concurrency: per-value Lock-Verzeichnisse (atomic mkdir, Owner-JSON mit pid/host/token,
  Liveness-Check, Stale-Reclaim, Heartbeat, fail-open bei Timeout) → kein Stampede,
  keine doppelten Biometrie-Prompts.

### 7.4 Scan / Audit / Leak-Prevention

**`scan` (Leak-Scanning):** lädt Env-Graph, resolved alle Items, sammelt alle resolveden,
nicht-leeren String-Werte von `@sensitive`-Items, durchsucht Projektdateien per
**Substring-Match** (Zeile für Zeile, ein Finding pro Zeile; Report mit Datei:Zeile:Spalte,
Keyname, redacteter Zeile). Zusätzlich: unverschlüsselte `.varlock-frozen-env`-Dateien werden
per Name geflaggt. Exit 0 = clean, **1 = Leak** (CI-Gate). Datei-Auswahl: Default via
`git ls-files --cached --others --exclude-standard` (respektiert gitignore); `--staged`;
`--include-ignored` (Walk mit SKIP_DIRS + Binary-Extension-Skip); explizte Pfade/Globs umgehen
alle Filter. `--install-hook` schreibt/ergänzt `.git/hooks/pre-commit` (achtet auf
`core.hooksPath`/Worktrees; erkennt husky/lefthook und gibt Instructions statt selbst zu
schreiben).

**`audit` (Code-vs-Schema-Drift):** scannt Quellcode nach Env-Var-Referenzen (Regex
`process.env.X`, `os.getenv` …) und diffed gegen Schema-Keys; Steigerung via
`@auditIgnorePaths`/`@auditIgnoreKeys`/`@auditExtraPatterns`/`@auditIgnore`.

**`explain`:** zeigt alle Definitionen/Sources/Overrides + final resolved value eines Items
(sensitive redacted) — Debugging „warum ist dieser Wert was er ist“.

**Runtime-Leak-Prevention** (`@preventLeaks`, console-/stream-/response-Patching) ist ein
Node-Runtime-Feature (§ 8); `varlock run` redigiert gepipete Streams automatisch.

### 7.5 Plugins

**Konzept:** Plugins erweitern varlock um **Root-Decorators** (`@initOp(...)`),
**Item-Decorators**, **Data-Typen** (`@type=opServiceAccountToken`) und
**Resolver-Funktionen** (`op(op://...)`). Sie werden per `@plugin()`-Root-Decorator geladen
und wirken dann global über alle `.env`-Dateien des Projekts (ein `@plugin()` genügt;
Mehrfachladen nur bei gleicher Version; Namenskonflikt → Fehler).

**Installation/Manifest:** drei Quellen — lokaler Pfad, `node_modules`-Auflösung (JS-Projekte),
npm-Download mit **fester Version** (Pflicht im Standalone-Binary-Modus; Tarball-Download +
Entpacken in `~/.varlock/plugins-cache/` mit `index.json`; npm-Versionen sind immutable ⇒
offline nutzbar). Manifest: Plugin-Package muss in `package.json` einen Export `"./plugin"`
haben; alle offiziellen Plugins sind single-file CJS-Bundles. Sicherheits-Prompt beim ersten
Download eines Third-Party-Plugins (TTY nötig), dann cached.

**Plugin-API:** Registration-Methoden `registerRootDecorator`, `registerItemDecorator`,
`registerDataType`, `registerResolverFunction`, `registerCodeGenerator`,
`registerProxyTransformScheme`, `registerTelemetryAttributes`; Properties `name`, `version`,
`icon`, `cache` (scopesierter Cache-Zugriff, Keys `plugin:{name}:`-präfixiert,
`getOrSet(key, ttl, producer)`), `ERRORS`, `standardVars` (erwartete Env-Vars → Warnung wenn
nicht verdrahtet). Resolvers haben einen **Zwei-Phasen-Lifecycle** (`process` = statische
Schema-Validierung, `resolve` = Wertauflösung); `addDep()` deklariert Item-Abhängigkeiten.
Data-Type-Defs: `coerce`, `validate`, `serialize`, `coercedType` (für Codegen),
`generatePlaceholder` (Proxy-Placeholder!), `sensitive`.

**Init-Lifecycle:** z. B. `@initOp(token=$OP_TOKEN, allowAppAuth=forEnv(dev), account=…,
id=dev)` legt Plugin-Instanzen an (Mehrfach-Instanzen per `id`, Least-Privilege-Segmentierung
pro Umgebung); Resolver wählen die Instance per id. Sensible Inputs werden **als Referenzen
auf Schema-Items** übergeben (`token=$OP_TOKEN`), nie inline.

**Sicherheitsmodell:** Plugins sind **Trusted Code, laufen in-process ohne Sandbox** (volles
Node-Recht). Schutz: Bestätigungsprompt bei Third-Party-Download, feste Versionen,
Cache-Isolation, Kollisions-Fehler statt Shadowing. Approval/Grants existieren nur im Proxy.

**Plugin-Liste (18 Packages + 1 built-in):**

| Plugin | Backend/Funktion |
|---|---|
| 1password | `op(op://vault/item/field)`; lokale App (Biometrie) oder Service Account (`op inject`-Batches) |
| Bitwarden | Secrets Manager (REST, Machine-Token) und Password Manager/Vaultwarden via `bw`-CLI |
| Dashlane | `dl://`-Refs via offiziellem `dcli`-CLI; Service-Device-Keys für CI |
| Keeper | Secrets-Manager-SDK, base64-Config-Tokens, Zugriff per UID/Titel/`#field` |
| KeePass | KDBX-4.0 direkt (WASM) oder via `keepassxc-cli`; Keyfile/Passwort, Bulk |
| Pass | unix `pass` CLI (GPG-Files in `~/.password-store`), Auto-Infer, Bulk |
| Passbolt | Self-hosted Team-PM; Account-Kit + Passphrase, OpenPGP, UUID |
| Proton Pass | `pass://vault/item/field` via offiziellem `pass-cli`; PAT |
| macOS Keychain | **built-in** (kein npm-Package): `keychain()`-Resolver → Swift-Daemon, Touch ID |
| Doppler | Service-Tokens, `doppler()` + Bulk via `@setValuesBulk` |
| Infisical | Machine-Identity (Universal Auth) oder OIDC; Projects/Environments, Tags, Self-hosted |
| HashiCorp Vault | KV-v2, auch OpenBao; Token/AppRole/JWT-OIDC/CLI-Detection, Namespaces |
| Akeyless | REST-API ohne SDK; API-Key oder OIDC; static/dynamic/rotated Secrets |
| AWS Secrets | Secrets Manager + SSM Parameter Store; Zero-Config-Auth, OIDC, JSON-Key-Extraktion |
| Azure Key Vault | Key Vault + App Configuration (inkl. KV-References); Managed Identity/CLI/SP/OIDC; REST ohne SDK |
| Google Secret Manager | ADC / SA-JSON / OIDC WIF; versionierter Zugriff |
| Kubernetes | **read-only** `get` auf Secrets & ConfigMaps (kubeconfig / in-cluster SA); kein Write/Watch |
| AWS SigV4 | Transform-Scheme `aws-sigv4`: Proxy signiert mit echten Keys neu (AWS + S3-kompatibel: R2, MinIO, B2) |
| Effect | Codegen: Effect-`Config`-Modul aus Schema (Effect 3 & 4) |

### 7.6 Codegen / Typegen

Codegen-Decorators (`@generateTsTypes`, `@generatePythonEnv`, `@generateRustEnv`,
`@generateGoEnv`, `@generatePhpEnv`, `@generateJavaEnv`, `@generateCsharpEnv`,
`@generatePwshEnv` + Plugin-Generatoren) erzeugen Typ-Definitionen für Zielsprachen aus dem
Schema — deterministisch, ohne Wertauflösung. `typegen` ist der deprecated Alias.

### 7.7 Ökosystem

- **GitHub Action:** Action lebt in eigenem Repo (`dmno-dev/varlock-action@v1.0.1`); lädt +
  validiert `.env.schema`/`.env.*` in Workflows, exportiert als Env-Vars oder JSON-Blob;
  Inputs `working-directory`, `show-summary`, `fail-on-error`, `output-format`.
- **VS Code Extension** (`env-spec-language`): Language `env-spec` für `.env`/`.env.*` mit
  TextMate-Grammar (Syntax-Highlighting der Decorators) + Toggle-Line-Comment. Reines
  Editor-Tooling, keine Resolution.
- **Docs-MCP-Server:** MCP-Server (Streamable HTTP + SSE) mit RAG-Search über varlock-Docs
  (Cloudflare Worker); varlock kann selbst mit MCP-Servern genutzt werden (lokale stdio-Server
  via `varlock run`, Remote via Node-Integration).
- **Website/Prompt-Builder/LLMs.txt** für AI-Tooling; `varlock run` mit Coding-CLIs.
- **Telemetry:** anonym; Kommando, Framework-Integration, Plugin-Namen (third-party = SHA-256),
  Plugin-Telemetrie-Attribute (nur official), Schema-Feature-Signale, `graph_loaded` + grobe
  Error-Kategorie, Versionen, anonyme User/Project/Org-IDs. **Niemals** Config/Env-Werte/Pfade.
  Fire-and-forget (detacher Prozess, 10 s Timeout, keine Disk-Writes). Opt-out: `telemetry
  disable`, `VARLOCK_TELEMETRY_DISABLED`, `DO_NOT_TRACK`, `.varlock/config.json`.
- **OIDC:** Workload-Identity-Federation — auto-detected OIDC-Token von Vercel, GitHub Actions,
  GitLab CI, Fly.io, GCP Cloud Run; Exchange gegen Provider-Credentials (AWS
  AssumeRoleWithWebIdentity, Azure Federated Credential, GCP WIF, Vault JWT, Infisical, Akeyless);
  sonst explizit `oidcToken=$MY_OIDC_TOKEN` pro Plugin. Eliminiert „secret zero“.
- **Shell-Completion:** `varlock complete <shell>` generiert Scripts für zsh/bash/fish/
  powershell (nur Subcommands + statische Flags).
- **Integrations-Konzept (zwei Ebenen):** (1) „Drop-in“ pro Sprache = **Codegen-Emitter**
  (`@generateXyzEnv` erzeugt self-contained, idiomatische Module: typed Value-Object + Loader
  liest `__VARLOCK_ENV`-Blob + `SENSITIVE_KEYS`-Konstante); es gibt keine separaten Sprach-
  Packages. (2) JS-Framework-Integrationen (`packages/integrations/`: astro, cloudflare, expo,
  nextjs, nuxt, vite) = npm-Packages, die beim Build/Request die CLI aufrufen, Graph injizieren,
  `ENV`-Objekt + process.env-Augmentation, Log-Redaction und Leak-Detection bereitstellen.
  Plattform-Tooling: Docker-Image, GitHub Action, mise, direnv (docs-only).

## 8. Node/TS-spezifische Teile (für Go neu zu denken)

- **package.json-Integration:** `varlock.loadPath`/`varlock.filter`; npm-Overrides/Resolutions
  für dotenv-Migration; `npx`-/pnpm-Präfixe in Git-Hooks; Plugin-Installation via npm/
  `node_modules` (`install-plugin`, `--vendor-plugins`, `@plugin()`-Auto-Install);
  engines node ≥ 22.3 / bun ≥ 1.3.3; SEA-Standalone-Builds.
- **Runtime-Module:** `import 'varlock/auto-load'` (synchroner Subprozess-Aufruf von
  `varlock load --format json-full`), `varlock/env` (ENV-Proxy), console-/stdout-Patching,
  Server-Response-Patching (Leak-Prevention), Framework-Integrationen (Next.js/Vite/Astro/
  SvelteKit/TanStack/Cloudflare/Expo/Python).
- **UI/Infra:** gunshi (CLI), `@clack/prompts`/`ansis` (UI), `@env-spec/parser` (eigenes
  Paket), exit-hook, WSL-Daemon-Bridging, Detached-Telemetry-Sender.

**Für die Go-Neuimplementierung übertragbar bzw. nachzubilden:** XDG-Konfigpfade, die
Krypto-Spezifikationen (AES-256-GCM `varlock:v1:`-Format, ECIES-Schema, 64-Hex-Keys),
das `.env`-Parsing-/Decorator-Semantik-Modell, die Frozen-File-JSON-Struktur und das
Cache-Dateiformat. Alles andere (npm-Integration, JS-Runtime-Patching, Framework-Adapter)
ist Ökosystem-spezifisch und für Go entfällt oder ändert die Form (z. B. Plugin-Modell).

## 9. Konsequenzen für die Go-Neuimplementierung

> **Update (D1, 2026-12-19):** golock wird **clean-room / go-idiomatisch** gebaut — eigene
> Formate, keine varlock-Kompatibilität ([ADR 0002](./adr/0002-clean-room-formate.md)).
> Das Folgende beschreibt daher konzeptionell, was am Original adaptiert bzw. neu gedacht
> wird — **nicht** als Byte-/Format-Kompatibilitätsziel. Migration alt → neu ist Backlog (E13).

### 9.1 Konzepte, die vom Original übernommen werden können (sprachunabhängig)

- env-spec-Dateiformat + Decorator-Semantik (§ 4) — das Format-Herz; muss als Go-Parser neu
  implementiert werden (Handparser empfohlen; Peggy-Generator hat kein Go-Pendant).
- Env-Graph-Resolution mit Deps, topologische Auflösung, Coercion/Validierung (§ 5, § 4.10).
- Plugin-Contrib-Modell (Decorators/Types/Resolvers/Codegen/Proxy-Schemes/Cache) — aber mit
  anderem Load-Mechanismus (§ 9.2).
- Proxy-Policy-Semantik (attached/detached rules, egress modes, substitution targets,
  transforms, approvals/grants, audit) — Go's `crypto/x509`/`crypto/tls`/`httputil` deckt die
  TLS-Schicht nativ ab, eher einfacher als das Original.
- scan/audit/explain/flatten/freeze-Verhalten, OIDC-Plattform-Erkennung, Telemetry-Privacy-Regeln.
- Krypto-Spezifikationen: AES-256-GCM `varlock:v1:`-Blob, ECIES-Schema (P-256/HKDF/AES-GCM),
  64-Hex-Keys, TOTP — alles in Go-Stdlib (`crypto/aes`, `crypto/cipher`, `crypto/ecdh`,
  `crypto/hkdf`, `crypto/rand`, `crypto/tls`).
- Dateiformate: Frozen-File-JSON (`SerializedEnvGraph`), Cache-Envelope, `__VARLOCK_ENV`-Blob
  (Integrations-Vertrag zur Runtime).

### 9.2 Das zentrale Problem: Plugins

Plugins sind im Original JS-Module (`new Function`/`import()`, npm-Tarballs, `node_modules`-
Walk, require-Interception). Go hat kein dynamisches Modulladen. Optionen:

- **(a) Plugin-Logik ins Go-Binary kompilieren** (Build-Tag/Registry-Pattern; offizielle
  Plugins first-class) — am nächsten an „wenig Abhängigkeiten“.
- **(b) Subprocess-Plugin-Protokoll** (Plugin als eigenes Binary, JSON-RPC über stdin/stdout —
  passt gut zum bestehenden `process`/`resolve`-Zwei-Phasen-Schema der Resolver-Defs).
- **(c) WASM.**

Die nativen Encryption-Helfer (Rust `varlock-local-encrypt`, Swift `VarlockEnclave`) sind
bereits standalone (JSON-CLI + Daemon-Socket) und von Go aus **unverändert** per Exec/Socket
nutzbar — nur der TS-Wrapper (Backend-Auswahl, `encrypt`/`reveal`/`lock`, `keychain()`) muss
portiert werden.

### 9.3 Entfällt oder ändert die Form

- JS-Runtime-Features ohne Go-Pendant: `varlock/auto-load`, `varlock/env` (ENV-Proxy),
  console/stream/response-Patching, Framework-Integrationen (Vite/Next/Nuxt/Astro/Cloudflare/
  Expo), dotenv-compat-export. Für Go bleibt relevant: CLI, Generated-Module-Vertrag
  (`__VARLOCK_ENV`, `SENSITIVE_KEYS`), `run`-Redaction-Pipes, `scan`, `audit`, Codegen-Emitters
  (der **Go-Emitter existiert bereits** im Original und ist direkt als Referenz wiederverwendbar).
- `package.json`-Konfiguration (`loadPath`/`filter`), npm-Plugin-Installation, Semver-Range-
  Validierung, Iconify-Network-Fetch bei Codegen, Bun/SEA-Build-Mechanik, `VARLOCK_RUNTIME`-
  Erkennung aus JS-Globals.
- CLI-Framework gunshi → Go: `alecthomas/kong` (D5, [ADR 0004](./adr/0004-cli-framework-kong.md)).
- npm-spezifische UI (`@clack/prompts`) → Go-Äquivalent (Stdlib-TTY oder eine Library).

### 9.4 JS-Semantik, die nachgebildet werden muss

Siehe § 4.12 (Auto-Coerce-Zahlenregeln, `undefined` vs. `""`, JS-RegExp-Semantik inkl.
Lookbehind-Problematik in Go RE2, WHATWG-URL-Semantik, IANA-Zeitbank, CRLF-Remapping).

### 9.5 Go-Target (Beschlüsse bis hier)

- **Sprache/Toolchain:** Go, latest stable (**1.27.5** zum Analysedatum; User-Anweisung
  2026-12-19) → ADR 0001.
- **Abhängigkeiten:** so wenige wie möglich; stdlib-first gemäß `go-guidelines` (jede
  Dependency braucht One-Line-Begründung; `golang.org/x/...` vor obskuren Third-Party-
  Packages) → Tenet T1.
- Layout folgt `go-guidelines`: `cmd/<app>/main.go`, `internal/`.
- Kompatibilitätsziel zum Original: entschieden (D1, 2026-12-19): **clean-room** — golock
  definiert eigene Formate und Krypto-Envelopes; siehe
  [ADR 0002](./adr/0002-clean-room-formate.md). Migration aus varlock-Projekten ist
  Backlog-Feature ([E13](./epics.md)).
# Epics & Stories — golock

`golock` ist die Go-Neuimplementierung des Env-Var-Tools [varlock](https://github.com/dmno-dev/varlock):
schemadatei-getriebene `.env`-Verwaltung (`.env.schema` als Single Source of Truth), mit
Validierung/Coercion, Multi-Environment-Loading, Secrets (device-local Encryption, Redaction,
Leak-Scanning) und `varlock run`-Artefakten (Frozen Env, injizierter Env-Blob). Grundlage ist
die [Funktionsanalyse des Originals](./funktionsanalyse-varlock.md); designleitende Prinzipien:
[tenets.md](./tenets.md) (T1 stdlib-first, T2 latest stable Go); offene Entscheidungen:
[decisions-open.md](./decisions-open.md).

---

## Milestones

- **M1 — Core** → `.env.schema` parsen, laden, auflösen, validieren, ausgeben — das Herz von varlock (Funktionsanalyse §4, §5)
- **M2 — Secrets & Security** → sensitive Werte, Encryption at rest, Frozen Env (Funktionsanalyse §6, §7.1)
- **M3 — Ökosystem-Features** → Scan/Audit, Flatten/Codegen, Caching, Proxy (Funktionsanalyse §7.2–§7.4)
- **M4 — Distribution** → ein statisches Binary, Release, Completion, Onboarding (Funktionsanalyse §3, §9)
- **M5 — Backlog** → Plugins ((a)+(b) gem. D4/[ADR 0003](./adr/0003-plugin-strategie.md), E10),
  Hardware-Encryption-Backends (Hybrid gem. D6/[ADR 0005](./adr/0005-encryption-backend.md), E14)
  und Konvertierungswerkzeug varlock → golock (E13; gem. D1/[ADR 0002](./adr/0002-clean-room-formate.md))

**Erste Lieferung gem. D3 (2026-12-19): M1+M2.** M3-Epics danach in offener
Prioritätsreihenfolge; M4 (Distribution) sowie das Backlog-Milestone M5 (E10, E13, E14)
zeitlich nicht fixiert.

> Assumption: golock wird unter der latest stable Go-Version gebaut und veröffentlicht
> (T2, [ADR 0001](./adr/0001-go-latest-stable.md)).

> Entscheidung D1 (2026-12-19): golock ist **clean-room / go-idiomatisch** — eigene Formate,
> keine varlock-Kompatibilität; siehe [ADR 0002](./adr/0002-clean-room-formate.md).
> Migration aus varlock-Projekten ist Backlog-Feature ([E13](#epic-e13--migration-varlock--golock)).
> Die in den Epics genannten varlock-Namen/Dateinamen sind Platzhalter; finaler Name: **`golock`**
> (D8 bestätigt 2026-12-19, siehe Cross-cutting).

---

## Milestone 1 — Core

### Epic E1 — env-spec Parser
**Why:** Ohne Parserkeinerlei — das `.env.schema`-Dateiformat ist das Fundament; der Original-Parser (`@env-spec/parser`) ist TypeScript und muss in Go neu.

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E1S1** Datei-Struktur parsen | den Kern-Parser für ConfigItems, Kommentare, Decorator-Zeilen, Divider, BlankLines und den Document-Header | eigene Spec definiert die umstrittenen Punkte selbst (Key-Zeichen, Divider-Varianten, `looks-like-call`-Fallback, `${FOO:-$BAR}`-Handling — Diskrepanz-Punkte aus Funktionsanalyse §4.11 als Design-Input, gem. [ADR 0002](./adr/0002-clean-room-formate.md)); golden-Tests für jede Knotenart; Fehler mit Zeile/Spalte (CRLF-Remapping); eingerückte Kommentarzeilen = Fehler; Header-Regeln (alle Blöcke vor erstem Item) | in progress ([PR #2](https://github.com/ripmav/golock/pull/2)) |
| **E1S2** Werte parsen | Wertformen: unquoted/quoted (drei Stile)/mehrzeilig (`"""`, Triple-Backticks), Auto-Coercion (JS-kompatibel: `true`/`false`, Zahlen-Round-Trip, Safe-Integer) — Objekt-/Array-Literale + Funktionsaufrufe siehe E1S6 | Tabellen-Tests pro Regel aus Funktionsanalyse §4.3; `null` wird nicht gecoercet; `'`-Quotes expandieren nicht; Auto-Coercion-Grenzfälle (`.5`, `-0`, `1.50`, `1e5`, `01`) bleiben Strings | in progress ([PR #4](https://github.com/ripmav/golock/pull/4)) |
| **E1S3** Decorators parsen | `@name`, `@name=value`, `@func(args)`, Wiederholbarkeit (bare Calls akkumulieren), Anbindung an Items (preComments/postComment, Leerzeile/Divider bricht ab), Header-Zuordnung für Root-Decorators | Tests je Dekorator-Form; Namensvalidierung (`[a-zA-Z][a-zA-Z0-9_]*`, sonst Warnung); Mehrfach-`@docs(...)` akkumuliert; gem. Funktionsanalyse §4.2 | in progress ([PR #5](https://github.com/ripmav/golock/pull/5)) |
| **E1S4** Expansion implementieren | `$VAR`, `${VAR}`, `:-default`/`-default`, `$(cmd)`, `\$`-Escaping → Expression-AST (Ref/Concat/Fallback/Exec); keine Expansion in single-quoted Strings | Tests je Transform aus Funktionsanalyse §4.8; der bekannte Defekt `${FOO:-$BAR}` wird **clean-room korrekt geparst** (Single-Pass-AST statt varlocks 3-Pass — kein Defekt repliziert; siehe WP E1S4 Abweichung 1) | in progress ([PR #6](https://github.com/ripmav/golock/pull/6)) |
| **E1S5** Spezifikations-Suite | die eigene Format-Spezifikation (Grammatik + Semantik) vollständig abdecken | eigene Spec als Doku (`docs/spec/`); Golden-Test-Suite covering alle Grammatik-/Wert-/Decorator-Regeln (inkl. E1S6) sowie alle in der Funktionsanalyse §4 dokumentierten Edge-Cases (als Verhaltens-Inspiration, **keine** Kompatibilitäts-Anspruch gem. [ADR 0002](./adr/0002-clean-room-formate.md)); Suite grün in CI. *Scope-Notiz: E1S5 = Kern (Spec `docs/spec/env-spec.md` 10 Kapitel + 8 Goldens + mehrzeilige Literale via `scanLiteral`; Bug-Fix-Round: document-killer-Regression single-line `#`, `\#`-Escape, Fehlermeldung); nach E3S6 nachgeholt (im Stapel übersprungen); `Config.Items`-Sorting + E1S2-Backslash-Unescape sind separate Follow-ups.* | in progress ([PR #20](https://github.com/ripmav/golock/pull/20)) |
| **E1S6** Objekt-/Array-Literale + Funktionsaufrufe parsen | die Wertformen aus §4.3, die über Simple-Values hinausgehen: `{key=value, …}`/`[v1, v2, …]` (nestelbar, Trailing-Comma erlaubt, Fallback auf String bei nicht-parsebaren Literalen) und Funktionsaufrufe (positional + named, gemischt) als AST-Knoten — Auflösung erst in E2 | Tests pro Literal-/Call-Regel aus §4.3 (eintelig); Funktionsaufrufe sind Critical Path für die M2-Resolvers (`exec()`, `varlock()`, `keychain()`); E1S5-Suite deckt diese Regeln mit ab. *Scope-Notiz: mehrzeilige Literale (über Zeilen + `#`-Kommentare) als `shortcut:` vertagt → E1S5/Follow-up* | in progress ([PR #7](https://github.com/ripmav/golock/pull/7)) |

### Epic E2 — Load-Pipeline
**Why:** Das Laden ist der zweite Kern: Datei-Erkennung, Precedence, Imports, Auflösung, Coercion, Validierung — das Verhaltens-Herz von varlock (Funktionsanalyse §5).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E2S1** Data-Source-Erkennung & Auto-Load | Verzeichnis-/Datei-Quellen finden und in der richtigen Reihenfolge laden (`.env.schema` → `.env` → `.env.local` → currentEnv auflösen → `.env.<env>` → `.env.<env>.local` → Imports) | Tests je Schritt + Datei-Klassifikation (`schema`/`sample`/`example`/`default`/`local`/`override`/Werte, Env-Qualifier); Reihenfolge gem. Funktionsanalyse §5.2. *Scope-Notiz: E2S1 liefert Basis-Auto-Load (`.env.schema` → `.env` → `.env.local` + Precedence); currentEnv (`.env.<env>`, E2S3) + Imports (E2S2) sind Hooks* | in progress ([PR #8](https://github.com/ripmav/golock/pull/8)) |
| **E2S2** Imports | `@import()` für Dateien und Verzeichnisse (trailing `/`), `pick`/`omit` (Selektor-Sprache), `enabled=`, `allowMissing=`, Precedence (späterer Import < importierende Datei), Zyklus-Erkennung, Diamond-Dedup | Tests je Semantik aus Funktionsanalyse §5.7; Fehlermeldungen mit Import-Chain bei Zyklen. *Scope-Notiz: einfache pick/omit-Key-Listen + `enabled=`-Literal/Truthy; volle Selektor-Sprache (Folge-Thread), `enabled=`-Expr (E2S4), currentEnv-Zwei-Pass (E2S3) vertagt.* | in progress ([PR #9](https://github.com/ripmav/golock/pull/9)) |
| **E2S3** Current-Env | `@currentEnv=$FLAG` (early-resolve, Propagation durch Imports), `--env` als Fallback, Built-in `$VARLOCK_ENV`-Auto-Detect (CI-Plattform-Erkennung) | Tests: Flag aus Schema/Import, Override durch process.env, `--env` wird overridet, Fehler wenn Flag nirgends definiert; Plattformerkennteile gem. Funktionsanalyse §4.9. *Scope-Notiz: Resolve-Prio process.env > Flag-Item > VARLOCK_ENV-Auto-Detect; volle §4.9-Prio-Kette, `.env.schema`-Begrenzung + Warning (E2S6) und Env-Unload sind Follow-ups.* | in progress ([PR #10](https://github.com/ripmav/golock/pull/10)) |
| **E2S4** Resolution-Engine | topologische Auflösung über den Dep-Graph (Werte + Decorator-Deps), Basis-Resolvers (`ref`, `concat`, `exec`, `fallback` + Utilities `ifs`, `eq`, `if`, `not`, `and`, `or`, `isEmpty`, `regex`, `forEnv`, `remap`, `domainFromUrl`, `jsonKey`), Random-Generatoren (`crypto/rand`), `generateOtp` (TOTP), process.env-Override als höchste Ebene | Tests je Resolver inkl. Short-Circuit bei `and`/`or`; Zyklus-Fehler (`findGraphCycles`); `exec` trailing newline getrimmt; exit-Code-Propagation. *Scope-Notiz: E2S4 = Kern (Engine + Basis-Resolvers `ref`/`concat`/`exec`/`fallback` + process.env-Override + Rekursions-Cap); Utility-Resolvers + Random-Generatoren + generateOtp + named-arg-Disambiguation als Follow-up (additiv ins Registry-Schema).* | in progress ([PR #11](https://github.com/ripmav/golock/pull/11)) |
| **E2S5** Typen: Coercion + Validierung | alle 17 builtin Datentypen mit Optionen (string, number, boolean, url, domain, enum, email, port, ip, semver, isoDate, timeZone, uuid, md5, duration, array, record) inkl. dynamischer Typ-Optionen | Tabellen-Tests pro Typ aus Funktionsanalyse §4.4; Fehler pro Element/Entry bei array/record; Empty-Werte überspringen Validierung; URL-/RegExp-Semantik gem. §4.12 (RE2-Limit dokumentiert). *Scope-Notiz: E2S5 = Kern (Type-System + 10 gängige Scalar-Typen + einfache Optionen; `string` nicht getrimmt gem. §4.4, `number` lehnt NaN/Inf ab); specialized Scalar-Typen (semver/isoDate/timeZone/md5/duration) + Composite (array/record) + volle dynamische Optionen als Follow-up.* | in progress ([PR #12](https://github.com/ripmav/golock/pull/12)) |
| **E2S6** Fehlermodell | SchemaErrors, ValidationErrors, CoercionErrors, ResolutionErrors, Warnings; Scrubbing sensibler Werte aus Fehlermeldungen; `json-full` liefert Errors im JSON bei Exit 1 | Tests je Fehlerklasse mit Location; sensitive Werte tauchen in keinen Fehlermeldungen/Ausgaben auf (T: funktionsanalyse §6.2). *Scope-Notiz: E2S6 = Fehlermodell (Error-Klassen + Scrubbing in `internal/errs`, additiv; Cause-Kette rekursiv gescrubt); Wiring der Bestands-Pakete vertagt (WP Item 3, inkrementelles Follow-up); `json-full`-Output ist E3S2-Domain.* | in progress ([PR #13](https://github.com/ripmav/golock/pull/13)) |

### Epic E3 — Core-CLI
**Why:** Ohne CLI kein Tool: `load`/`run`/`printenv`/`explain` + Filter-Sprache sind die sichtbare Oberfläche von M1 (Funktionsanalyse §3).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E3S1** CLI-Gerüst | Kommando-Registry mit strict-Flags, `--help`/`--version`, konsistenten Exit-Codes (Fehler → stderr, Exit 1); Framework: kong ([ADR 0004](./adr/0004-cli-framework-kong.md)) | Tests: unbekannter Flag/Subcommand → Fehler; `golock` ohne Argument → Hinweis; Registry-Struktur erlaubt lazy Kommando-Registrierung. *Scope-Notiz: E3S1 = CLI-Gerüst (kong v1.17.0, Registry lazy, Exit-Codes, `App.Run` panic-frei via safeRun+parse-Convert); E3S2-Forward-Compat (kong `checkMissingChildren` macht den missing-command-Hint bei registrierten Commands tot) ist E3S2-Follow-up.* | in progress ([PR #14](https://github.com/ripmav/golock/pull/14)) |
| **E3S2** `load` | alle Ausgabeformate (`pretty`, `json`, `env`, `shell`, `json-full`), `--agent` (redacted), `--compact`, `--show-all`, `--include-internal`, `--summary-*`, `--defer-boot-required`; env-Format-Quoting-Regeln, shell-Format-Exportzeilen | golden-Tests je Format inkl. Quoting-Escaping (`'`, `"`, `\n`, `\$`), undefined→`KEY=` im env-Format, Skip im shell-Format; `--agent`-Redaction gem. §6.2. *Scope-Notiz: E3S2 = Kern (`load`-Command + `env`/`json`-Formate + `--agent`-Redaction via errs.Scrubber + Forward-Compat root-Run-Marker); `pretty`/`shell`/`json-full` + extra Flags + typeconv-Integration sind Follow-ups; §6.2-Maske → E4S2; Backslash-Round-Trip → E1S2.* | in progress ([PR #15](https://github.com/ripmav/golock/pull/15)) |
| **E3S3** `run` | Child-Prozess mit injizierten Variablen starten; Injektionsmodi (`all`/`vars`/`blob`), `--filter`/`--include-internal` strippen Keys auch aus ambient env, Signal-Weiterleitung, Exit-Code-Propagation (128+N), Redaction-Pipe für stdout/stderr | Subprozess-Tests: Exit-Codes, Signal-Forwarding, Redaction bei Pipe vs. TTY; `__VARLOCK_RUN=1` gesetzt; Filter-excluded Keys nicht im Child. *Scope-Notiz: E3S3 = Kern (`run` + Child-Prozess + all-Modus-Env-Injektion + Exit-Code-Propagation 128+N + Redaction-Pipe + `__VARLOCK_RUN=1`); vars/blob-Modi, echtes Signal-Forwarding, --filter/--include-internal (E3S5), TTY-Redaction, stdin, timeout vertagt; Chunk-Grenzen-Redaction-Limitation dokumentiert (Follow-up).* | in progress ([PR #16](https://github.com/ripmav/golock/pull/16)) |
| **E3S4** `printenv` + `explain` | Einzelwert mit transitiven Deps auflösen/ausgeben; alle Definitionen/Quellen/Overrides + finalen Wert erklären (sensitive redacted) | Tests: genau eine der Quellen (`<VAR>` vs. `--template`), `--escape json`, Unbekannter Key → Fehler; explain zeigt Source-Kette. *Scope-Notiz: E3S4 gebaut als printenv/explain mit `--path`/`--env` + Trace-Rekonstruktion (Variante (b), `resolve` unangetastet) + Override-Note vor Resolution. **Nicht mitgescopt (Follow-up aus Epic-Zeile):** `--template`, `--escape json`, sensitive-Redaction in explain.* | in progress ([PR #17](https://github.com/ripmav/golock/pull/17)) |
| **E3S5** Filter-Sprache | Selektoren (Keys/Globs `*`/`?`, `!negation`, `@sensitive`/`@required`/`@dynamic`, `#tag`), Union-minus-Negation-Semantik, Filter scopevt Auflösung+Validierung, `_VARLOCK_FILTER`-Fallback, `@internal`-Regeln | Tests je Selektor-Kombination gem. Funktionsanalyse §3.3; Filter ohne Treffer → Warnung + Erfolg; decorator-Selektoren matchen computed state. *Scope-Notiz: E3S5 = Kern (Selektor-Parsing Keys/Globs/Negation/Dekoratoren/#tag + Union-minus-Negation + Filter-scopevt-Auflösung + `--filter` an `load`; Package `internal/filter` wiederverwendbar); `_VARLOCK_FILTER`-Fallback, `@internal`-Regeln, E2S2-pick/omit-Integration, --filter an run/printenv/explain + transitive Ref-Deps sind Follow-ups.* | in progress ([PR #18](https://github.com/ripmav/golock/pull/18)) |
| **E3S6** `init` | interaktives Onboarding: `.env`-Dateien scannen, `.env.schema` generieren (aus `.env.example`/`.env.sample`), `--agent` = non-interaktiv deterministisch | Tests: generiertes Schema validiert selbst (E2S5); `--agent` ohne TTY lauffähig; bestehende Dateien werden nicht überschrieben. *Scope-Notiz: E3S6 = Kern (scan + `.env.schema`-Generierung aus `.env.example`/`.env.sample` via `envspec.InferType` + `--agent` non-interaktiv + no-overwrite/idempotent); Bug-Fix-Round (4 Bugs: Duplicate-Keys-Warnung, leere-Example-Guard, Stat+IsDir-Scan, echter Key-Count); interaktive Prompt-Flows, Schema-Editing, `.env`-Generierung sind Follow-ups.* | in progress ([PR #19](https://github.com/ripmav/golock/pull/19)) |

---

## Milestone 2 — Secrets & Security

### Epic E4 — Sensitivity & Redaction
**Why:** Der Sicherheitskern von varlock: sensible Werte werden erkannt, redigiert und nie geleakt (Funktionsanalyse §6.1–§6.2).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E4S1** Sensitivity-Modell | Determinations-Reihenfolge (explizit → Type-Default → `@defaultSensitive`/`inferFromPrefix` → true), `@sensitive`-Optionsobjekt (`enabled`, `preventLeaks`, `redact`, `allowShortValue`), `@public`, `@internal`, Plausibilitätsregeln (short values, booleans/numbers, currentEnv-Item) | Tests je Determinations-Pfad; Errors vs. Warnings gem. Funktionsanalyse §6.1; `@internal`-Ausschlussregeln (Blob, Typen, ambient env) | in progress. *Scope-Notiz: E4S1 = Package `internal/sensitivity` (`Determine`/`CheckPlausibility`/`Analyze`); Data-Type-Default bewusst NO-OP/Extension-Point (clean-room, Follow-up); `varlock()`/`keychain()`-imply-sensitive übersprungen (D9 offen), `@proxy`-managed = M3; Wiring in `--agent`/Redaction + `@internal`-Ausschluss in Blob/ambient env = E4S2/E4S3/E6.* |
| **E4S2** Redaction | Maske (erste 2 Zeichen + `▒`), Nicht-String → `[REDACTED]`; anwenden auf `--agent`, `explain`, Error-Scrubbing | Tests: keine Ausgabe/Ausgabe-route enthält einen vollen sensitive Wert; `reveal` bleibt bewusste Ausnahme | in progress. *Scope-Notiz: E4S2 = ▒-Maske als `sensitivity.Mask` + Wiring in `--agent`/`explain`/Error-Scrubbing (resolve-Fehlerpfade); E4S1-Modell konsumiert (default-sensitive, `redact`/`allowShortValue`). **Entscheidung (explizit):** Error-Scrubbing behält `***` (vollständige Entfernung — sicher für Logs/CI), ▒ nur für Ausgabe-Routen. run-Stream-Redaction war E3S3-Stopgap (`***`, Decorator-Präsenz) — in E4S3 durch Stream-Redaction mit ▒-Maske ersetzt (siehe E4S3); `printenv`-stdout = Plaintext-Route wie `reveal` (bewusst); `reveal` (E5S4) nicht implementiert.* |
| **E4S3** Stream-Redaction bei `run` | per-stream auto (TTY durch, Pipe/Redirect gescrubt), Chunk-Holdback, Split-Warnung, Drain nach Child-Exit; `_VARLOCK_REDACT_STDOUT`-Override, Flags zum Erzwingen/Abschalten | Tests: secret value erscheint nicht in gepipptem stdout; TTY bleibt raw; Env-Override wirkt; Flags overriding | in progress. *Scope-Notiz: E4S3 = neues Package `internal/streamredact` (Holdback 100ms + Secret-Präfix-Retention, Drain max 2s, Split-Warnung) + Wiring in `run` (`--redact=auto\|force\|off`, `_GOLOCK_REDACT_STDOUT` für stdout, D9-Naming); Secrets aus E4S1-Modell (`collectMaskedSecrets`), E3S3-Stopgap (`decoratedSecrets`+`***`) entfernt. **Entscheidung (explizit):** run-Stream nutzt die ▒-Maske (Ausgabe-Route wie E4S2), nicht `***` — Risiko: 2-Zeichen-Präfix + Länge in erfassten Logs/CI; kurze Werte (`<ShortValueLen`) werden voll maskiert. TTY-Erkennung = ModeCharDevice-Approximation (fail-safe: Pipes/Files/Unbekannt → gescrubt).* |

### Epic E5 — Local Encryption (at rest)
**Why:** `varlock("local:…")`-Werte in gitigneten Dateien verschlüsseln/entschlüsseln — die
Device-local-Encryption des Originals, wire-kompatibel (Funktionsanalyse §6.4).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E5S1** Encryption-Krypto | eigenes Envelope-Format für Werte at rest; bewährte Algorithmen (z. B. ECDH-Key-Agreement + AES-256-GCM) als Design-Inspiration | Round-Trip-Tests encrypt/decrypt; Unit-Tests je Payload-Bestandteil; **keine** varlock-Wire-Kompatibilität ([ADR 0002](./adr/0002-clean-room-formate.md)); Native-Helfer-Interop nur über deren CLI-Protokoll, falls dort rohe Krypto-Operationen möglich (Backlog: E14S1 gem. [ADR 0005](./adr/0005-encryption-backend.md)). *Scope-Notiz: E5S1 = reine Krypto + eigenes Envelope in `internal/encryption` (ECIES: P-256 ECDH + HKDF-SHA256 + AES-256-GCM, alles Stdlib; Envelope-Magic `GLEN`, Backend-Byte für spätere Hardware-Backends gem. [ADR 0005](./adr/0005-encryption-backend.md)); Key-Storage (E5S2), Resolver (E5S3), CLI (E5S4), Hardware-Backends (E14) folgen.* | in progress (Branch `feat/e5s1-encryption`) |
| **E5S2** Key-Management (Datei-Backend) | P-256-Keypairs als JSON unter XDG-Config-Dir (Mode 0600), Key-ID `varlock-default`, list/delete-key, `generate-key` (256-bit hex, `--plain`) | Tests: Dateirechte 0600, Pfade `$XDG_CONFIG_HOME`/Fallbacks, Round-Trip encrypt/decrypt, `--plain`-Ausgabe | *Scope-Notiz: E5S2 = Key-Storage in `internal/encryption` (`Store`, `ConfigDir`; eigenes JSON-Format clean-room gem. [ADR 0002](./adr/0002-clean-room-formate.md), Keys unter `$XDG_CONFIG_HOME/golock/keys/<keyID>.json` Mode 0600, **kein** varlock-Legacy-Pfad gem. D8) + CLI `generate-key`/`list-key`/`delete-key` (kong). Abweichungen: Key-ID **`golock-default`** statt `varlock-default` (D9); „256-bit hex" = P-256-Private-Scalar (256 Bit = 32 Byte = 64 Hex-Zeichen), `--plain` gibt ihn als Hex auf stdout aus (epics nannte varlocks Key-Modell). Resolver-Anbindung (Decrypt beim Load) bleibt E5S3.* | in progress (Branch `feat/e5s2-keymgmt`) |
| **E5S3** `varlock()`-Resolver + Write-back | Decrypt beim Load; `varlock(prompt)` → Prompt → Encrypt → Write-back in Quelldatei (Round-Trip unter Erhalt von Decorators/Kommentaren) | Tests: Batch-Prompts (Prompts vor Decrypts), Cancellation bricht Batch ab, Write-back erhält Datei-Struktur (Updater-Semantik) | *Scope-Notiz: E5S3 = `golock()`-Value-Resolver in `internal/resolve` (`lock.go`/`writeback.go`, opt-in via `WithLock`; ExprCalls dispatchen per Funktionsname über die offene Registry). Abweichungen/Entscheidungen: Resolver-Name **`golock()`** statt `varlock()` (D9); Envelope als **base64** in `golock("local:<base64>")` (E5S1 hatte Text-Encoding an E5S3 delegiert); Prompts müssen gequotet sein (Parser-Regel §4.3: unquoted Args ohne Spaces); Write-back zeilenorientiert (Struktur/Decorators/Post-Kommentare erhalten, atomar temp+rename) und **deferred** — Commit erst wenn das gesamte Batch aufgelöst ist, daher sauberer Abbruch bei Prompt-Cancellation ohne Teil-Write-back; Prompts interleafen mit Decrypts in Topo-Reihenfolge (kein vorgeschalteter Prompt-Collect — Shortcut, Batch-Cancellation bleibt korrekt). `internal/sensitivity` als E4S1-Keim (implizite Sensitivity: golock()-Werte; `@sensitive`/`@public`; redact angebunden). CLI-Wiring (load/run/Prompt-Streams) bleibt E5S4.* | in progress (Branch `feat/e5s3-resolver`) |
| **E5S4** `encrypt`/`reveal`/`lock` | `encrypt` (stdin/Prompt, `--key`, `--file`-Batch in-place), `reveal` (nur sensitive, Picker/Clipboard), `lock` (Session-Invaliderung) | Tests: `--key`+`--file` Together → Fehler; reveal verweigert non-sensitive Keys; stdout = nur Ciphertext, Status auf stderr | in progress (Branch `feat/e5s4-cli`). *Scope-Notiz: E5S4 = CLI-Commands `encrypt`/`reveal`/`lock` in `internal/cli/commands` + Test-Helfer `testing/cryptotest` (Temp-Key-Stores, `golock()`-Wert-Fixtures, Canned-Prompter, CLI-Runner). Entscheidungen: stdout-Ciphertext = **base64** des E5S1-Envelopes (Text-Encoding wie `golock("local:…")`, E5S3 — pipe-/terminal-sicher); `--file` = Batch in-place für **sensitive** Plain-Literal-Werte (E4S1-Modell: `@public`/`@sensitive=false` werden übersprungen), zeilenorientiert/atomar/idempotent über `resolve.ApplyValueEdits`, Expressions/Multi-Line/leere Werte bleiben mit Warnung erhalten; reveal = **fail-closed** (verweigert die gesamte Ausgabe, wenn verschlüsselte Werte zu explizit non-sensitive Items gehören — ein verschlüsseltes `@public`-Item ist ein Fehlkonfigurations-Zustand), Plaintext-Werte ignoriert (dafür gibt es load/printenv). `lock` = dokumentierter **No-Op**: das File-Backend (ADR 0005) ist one-shot (kein Daemon/Session-Cache — jeder Command liest die Key-Datei frisch), echte Session-Invaliderung kommt mit Cache-/Hardware-Backend (E14/Backlog); `lock` ist der Forward-Compat-Hook-Punkt. Picker/Clipboard = Follow-up (keine externen Deps; T1/Stdlib-first → stdout). E5S3-Übergabe erledigt: `golock()`-Resolver in load/run verdrahtet (`WithLock`, Prompts auf stderr).* |

> Hardware-Backends (TPM, Secure Enclave, Biometrie) sind per D6/[ADR 0005](./adr/0005-encryption-backend.md)
> Backlog: Epic [E14](#epic-e14--hardware-encryption-backends-backlog).

### Epic E6 — Blobs & Frozen Env
**Why:** Build/Deploy-Zeit-Auflösung als Artefakt mitschiffen, Runtime ohne Secrets-Credentials —
das Frozen-Env- und Blob-Konzept (Funktionsanalyse §6.3, §7.1).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E6S1** Blob-Krypto | eigenes chiffriertes Blob-Envelope (AES-256-GCM) + eigene Key-Env-Var (Naming folgt D8) | Round-Trip-Tests; Key-Validierung; **keine** varlock-Kompatibilität ([ADR 0002](./adr/0002-clean-room-formate.md)) | in progress (Branch `feat/e6s1-blobcrypto`). *Scope-Notiz: E6S1 = neues Package `internal/blobcrypto` (stdlib-only, T1): AES-256-GCM mit 12-Byte-Random-Nonce + 16-Byte-AuthTag; Envelope `"golock:blob:v1:" + base64(iv‖ciphertext‖tag)` (Text-Format, inspiriert von Funktionsanalyse §6.3, aber eigenes Magic gem. [ADR 0002](./adr/0002-clean-room-formate.md)); Magic-Präfix wird zusätzlich als GCM-AAD gebunden (clean-room-Härtung ggü. §6.3 — Präfix-Tampering schlägt auf zwei Wegen fehl). Key = 256-bit symmetrisch, 64-Hex-Zeichen, aus `_GOLOCK_ENV_KEY` (D9); **kein** Alias ohne `_` (Entscheidung, Abweichung von §6.3: golock kontrolliert seine eigenen Launch-Umgebungen, Env-Namen mit Führungs-Underscore sind auf allen Zielplattformen gültig — Risiko: falls spätere Shells/CI `_`-Namen strippen, wäre ein expliziter Alias nachzurüsten). `Generate()` = 32 Random-Bytes als Hex (Helper, unabhängig vom P-256-`generate-key` aus E5S2). Tests: deterministisch via `testing/cryptotest` (Golden-Envelope pinnt das Wire-Format), Tamper-/Wrong-Key-/Malformed-Fälle, Key-Validierung, FuzzDecrypt. Wiring (freeze/frozen/`__GOLOCK_ENV`) bleibt E6S2–E6S4.* |
| **E6S2** `freeze` | Graph zur Build-Zeit auflösen + serialisieren (`.varlock-frozen-env`, JSON-Graph, Mode 0600, temp+rename), Encryption Pflicht außer `--allow-plaintext`, `--out -` für Blob-Transport, Boot-Keys (`@dynamic=boot`) recording + Restriktions-Checks | Tests: Datei-Mode/Atomicity, Fail-fast ohne Key, Boot-Key-Verstöße als SchemaErrors, Summary auf stderr bei `--out -` | in progress (Branch `feat/e6s2-freeze`). *Scope-Notiz: E6S2 = neues Package `internal/freeze` (Dokument-Typ + Run-Pipeline + Boot-Inspektion + atomares `WriteFile`) + CLI-Command `freeze` in `internal/cli/commands`. Datei **`.golock-frozen-env`** (D9-Naming), JSON-Graph (`blobFormatVersion`, `golockVersion`, `basePath`, `sources[]` mit `contentHash` = `sha256:<hex>`, `absentSourcePaths`, `settings.currentEnv`, `config{key:{value,isSensitive,isDynamic,source,type,boot}}`, `frozen:true`), Mode 0600 via temp+rename (atomic, Temp-Cleanup bei Fehler). Encryption Pflicht über E6S1-`blobcrypto` (`_GOLOCK_ENV_KEY`); **Fail-fast vor** Load/Resolve (keine Prompt-/Write-back-Nebenprodukte bei fehlendem Key); `--allow-plaintext` = Key-loser-Schema-Pfad MIT Warnung (gültiger Key gewinnt immer gegenüber dem Plaintext-Pfad). `--out -` = Envelope+Newline auf stdout, Summary auf stderr. Boot-Keys: `boot={type,typeArgs,required}` — type aus `@type` (Default `string`; muss in der typeconv-Registry builtin und non-composite sein — Composite-Set = Extension-Point), required aus `@required` (bare/`=true`/`=false`; clean-room-Entscheidung, kein varlock-Wire), Restriktions-Checks (keine Referenz auf Boot-Keys aus beliebigen Items inkl. Selbst-Referenz/Fallback; kein `@internal`; currentEnv-Flag oder Item mit `@currentEnv`-Dekorator darf kein Boot-Key sein) als `errs.SchemaError`, gesammelt und **vor** der Resolution. `basePath` = Datenquellen-Verzeichnis (bei File-Quelle dessen Dir); `sources[]` relativ dazu; `absentSourcePaths` = berücksichtigte, aber fehlende Kandidaten (Base-Dateien + Current-Env-Dateien; nur Dir-Quellen). golock()-Resolver wie load/run verdrahtet (`WithLock`): Werte werden zur Build-Zeit entschlüsselt (Runtime braucht keine Credentials). Resolve-Errors laufen durch die §6.2-Secret-Scrubbing-Route (Raw-Values). *Abgrenzung/Follow-ups:* Frozen-Loading (`_GOLOCK_USE_FROZEN_ENV`, Boot-Override) = E6S3; Blob-Transport-Konsum/Drift-Check = E6S4; Nicht-Boot-`@dynamic`-Werte werden nur als `isDynamic` recordt (Runtime-Semantik offen); keine Typ-Coercion/Validierung der Werte beim Freeze (typeconv-Wiring wie bei load ein Follow-up); Sensitivity-Plausibilitäts-Diagnosen werden nicht erzwungen (nur `isSensitive` recordt).* |
| **E6S3** Frozen-Loading | `load`/`run --frozen [pfad]`, `_VARLOCK_USE_FROZEN_ENV`-Semantik (unset/`1`/Pfad), harter Fehler bei fehlendem/falsch verschlüsseltem File (nie Fallback), Boot-Key-Override + Validierung gegen Freeze-Metadaten, Resolution-Flags ablehnen | Tests je Aktivierungsform; `_VARLOCK_FILTER`+frozen → Fehler; frozen wins über runtime env; cleared Keys | in progress (Branch `feat/e6s3-frozen-loading`). *Scope-Notiz: E6S3 = Frozen-Loading über `freeze.Read`/`freeze.Apply` (neues `internal/freeze/read.go`) + CLI-Wiring `internal/cli/commands/frozen.go` + Modifikationen an `load.go`/`run.go`. Aktivierung: `--frozen [pfad]` (kong-`MapperValue` mit optionalem Wert — `--frozen`, `--frozen=PATH`, `--frozen PATH`; die Space-Form frisst den nächsten Plain-Token, deshalb für `run` bei direkt folgendem Child-Command die `=PATH`-Form nutzen) oder `_GOLOCK_USE_FROZEN_ENV` (unset/leer/`0`/`false` → nie; `1`/`true` case-insensitive → Default-Pfad `.golock-frozen-env`; sonst Pfadwert; das Flag gewinnt gegen die Env-Var). Harte Fehler ohne Runtime-Fallback: fehlende Datei, fehlender/ungültiger Key oder falscher Decrypt-Key (`_GOLOCK_ENV_KEY`), Tampering, Malformed-JSON, fehlender `frozen`-Marker, `blobFormatVersion` ≠ 1 (fail-closed gemäß E6S2-Vertrag). Plaintext-Artefakt (freeze `--allow-plaintext`) lädt MIT Warnung (kein varlock-artiges Plaintext-Freigabe-Env-Var — clean-room, außerhalb des Epic-Scope). Boot-Keys: process.env-Wert (gesetzt, auch leer) überschreibt den recorded Default; der effektive Wert wird gegen `boot.type`/`boot.required` validiert (typeconv; leere Werte überspringen den Typ-Check gemäß §4.4; required+leer → Fehler; recorded Defaults werden ebenfalls typgeprüft — fail-closed, da der Freeze keine Typ-Coercion macht); Werte bleiben raw (Validierung ohne Rewriting). Resolution-Flags bei frozen abgelehnt: Datenquelle (load-Positional-PATH, `run --path`), `--filter`, `--env` (die Current-Env wurde zur Freeze-Zeit gewählt) und ein gesetztes `_GOLOCK_FILTER` (das Filter-Feature selbst bleibt ein E3S5-Follow-up; E6S3 nutzt es nur als frozen-Guard). frozen wins über runtime env: keine process.env-Ebene für Nicht-Boot-Keys (die Resolve-Engine wird im frozen-Pfad komplett umgangen); bei `run` überschreiben die frozen-Werte die Ambient-Keys der Child-Env (inklusive leerer Frozen-Werte — "cleared Keys"). Redaction/Scrubbing über eine synthetische `load.Config` aus dem Dokument (`isSensitive`-Pins als `@sensitive`/`@public`-Dekoratoren); Boot-Validierungs-Errors laufen durch die §6.2-`***`-Scrubbing-Route. Tests: Aktivierungsformen (Flag/Env-Var, Default-/Explizit-Pfad, Never-Formen), harte Fehler je Klasse, Flag-Rejections (load+run), Boot-Override/-Validierung/-Scrubbing, frozen-wins-über-runtime-env, cleared Keys, Agent-Redaction, Stream-Redaction, Exit-Code-Propagation, E6S2→E6S3-Round-Trip. *Abgrenzung/Follow-ups:* `__GOLOCK_ENV`-Blob-Injection + Drift-Check via `contentHash` = E6S4; `_GOLOCK_FILTER`-Feature = E3S5-Follow-up; Nicht-Boot-`@dynamic`-Werte unverändert (E6S2-Abgrenzung).* |
| **E6S4** `__VARLOCK_ENV`-Blob | Blob-Injection bei verschachtelten `run`-Aufrufen (Reuse statt Neuauflösung), Provenance/Drift-Check via contentHash, `@encryptInjectedEnv` + `@injectUndefinedAsEmpty` berücksichtigt | Tests: nested run ohne Re-Resolution bei identischem Graph, Re-Resolution bei Drift, Strippe interned/filterte Keys | in progress (Branch `feat/e6s4-env-blob`). *Scope-Notiz: E6S4 = `__GOLOCK_ENV`-Blob-Transport (D9-Naming, §7.1 Alternativ-Transport): Erzeugung bleibt `freeze --out -` (Envelope auf stdout, E6S2); Konsum in `run` über `_GOLOCK_USE_INJECTED_ENV=1` + `__GOLOCK_ENV=<Envelope>` + `_GOLOCK_ENV_KEY` (neues `internal/cli/commands/injected.go`). Nested run mit identischer Datenquelle REUPT das Blob-Dokument über denselben Frozen-Runtime-Pfad wie E6S3 (`freeze.ParsePayload` + `freeze.Apply`/Boot-Override, synthetische Config, Redaction) — keine Re-Resolution; Drift (Source-Content-Hash geändert/entfernt, neues `.env*`-File, absent-Kandidat erschienen, `--env`-Mismatch, anderer Base-Pfad, degradiertes Freeze ohne Hash) → Re-Resolution über die normale load+resolve-Pipeline (Warnung auf stderr). Strukturfehler des Blobs (fehlend/Plaintext/falscher Key/Tampering/Formatt) bleiben HARD (E6S3-Policy); Drift ist kein Fehler. `freeze.CheckDrift` (neues `internal/freeze/drift.go`) ist ein reiner Datei-Vergleich (kein Parse/Resolve); `.env.sample`/`.env.example` sind keine Provenance; unbekannte `.env*`-Dateien → konservativ Drift. **Strippe interned/filterte Keys:** `@internal`-Items (E4S1) und reservierte `__GOLOCK_`/`_GOLOCK_`-Präfix-Keys werden aus dem Frozen-Dokument gestrippt (je mit Warning; Datei- und Blob-Route), `--filter` bleibt E3S5-Follow-up. **Size-Limits** (§7.1 „128 KB/4 KB“, clean-room-Interpretation, geflaggt): Blob-Transport (`--out -`) ist IMMER verschlüsselt (kein Plaintext-Blob; `@encryptInjectedEnv` supplantiert — Encryption ist Pflicht, kein Opt-in); 128 KB Envelope-Cap + 4 KB Einzelwert-Cap gelten nur für den Blob-Transport (Datei-Route unbeschränkt); Fehlermeldungen nennen Key+Größe, nie Werte. `@injectUndefinedAsEmpty` ist durch die Frozen-Semantik abgedeckt (recordete leere Werte werden als „“ injiziert — E6S3 „cleared keys“; Keys ohne Eintrag im Graph werden nicht injiziert). Tests: `internal/freeze` (Drift-Fälle, Stripping), CLI (`internal/cli/commands/injected_test.go`: Reuse ohne Resolution — Broken-Ref-Fixture beweist die Unterlassung, Drift → neue Werte/-Fehler, harte Fehler, Aktivierungsformen, Boot-Override, Redaction sensibler Blob-Werte, Key-Pflicht + Size-Limits des Blob-Transports). *Abgrenzung/Follow-ups:* Injection in `load` = Follow-up (erst `run`); echter nested-run-E2E (Child startet das golock-Binary) nicht in-prozess getestet; Drift-Check re-resolved konservativ bei unbekannter Env-Lagen-Wirkung (kein Schema-Parse im Check); Nicht-Boot-`@dynamic`-Werte unverändert (E6S2-Abgrenzung).* |

---

## Milestone 3 — Ökosystem-Features

### Epic E7 — Scan & Audit
**Why:** Leak-Prävention ist das AI-safety-Versprechen von varlock (Funktionsanalyse §7.4).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E7S1** `scan` | alle resolveden sensitive String-Werte als Substrings in Projektdateien suchen; Datei-Auswahl via `git ls-files` (Default), `--staged`, `--include-ignored`, explizte Pfade/Globs; Exit 0/1 | Tests: Leak → Exit 1 mit Datei:Zeile:Spalte + redacteter Zeile; gitignore respektiert; Binary-Skip (Null-Byte); unverschlüsselte Frozen-Files per Name geflaggt | in progress (Branch `feat/e7s1-scan`). *Scope-Notiz: E7S1 = Command `scan` in `internal/cli/commands/scan.go` (registry-Wiring in `cmd/golock/main.go`). Suchset über die bestehende Pipeline (`load` → `resolve` → `sensitivity.Analyze`, E4S1-Modell): aufgenommen wird `Result.Sensitive` (nicht `Redacts()` — das Suchset ist die Leak-Menge, die Maske die Ausgaberegel) mit nicht-leerem Wert; ein composite-förmiger Wert (Erkennung über `sensitivity.Mask` == `[REDACTED]`, die `{…}`/`[…]`-Heuristik wird nicht dupliziert) bleibt im Suchset und wird vollmaskiert gesucht — jeder aufgelöste Wert ist ein String und substring-suchbar, ein stiller Drop ließe echte Leaks als clean lesen. Datei-Auswahl: Default `git ls-files --cached --others --exclude-standard -z`; `--staged` = `git diff --cached --name-only --diff-filter=ACMR --relative -z` (Interpretation: „für den Commit gestagte Dateien“, Präzedenzfall ist der E7S2-Hook; `--relative` hält die Pfade cwd-relativ wie `git ls-files`); `--include-ignored` = Default ∪ `… --ignored …` (zwei Aufrufe, weil git `--ignored` restriktiv versteht); explizte PATH-Args (Datei/Verzeichnis rekursiv, `.git` ausgenommen/Glob) umgehen alle Filter (§7.4) und sind mutually exclusive zu den Auswahl-Flags; git-Ausfall ist ein harter Fehler (kein stiller Walk-Fallback — ohne git wäre „gitignore respektiert“ nicht erfüllbar). Report pro Zeile (linksmostes Vorkommen entscheidet Key+Spalte): `datei:zeile:spalte: KEY: <redigierte Zeile>` auf stdout, Summary auf stderr; Redaction über die bestehende E4S2-Route (`scrubMasked` + `sensitivity.Mask`, ▒-Maske) — bewusst auch bei `@sensitive(redact=false)`, weil ein Leak-Report in Logs/CI landet; rohe Werte erscheinen in keiner Ausgabe-Route. Lange Zeilen werden auf ein 200-Rune-Fenster um den Treffer gekappt, Zeilen > 4 MiB nach dem Cap verworfen. Binary-Skip: NUL-Byte in den ersten 8 KiB (nur der Probe-Read, git/grep-Heuristik). Unverschlüsselte `.golock-frozen-env` werden **beim Namen** geflaggt (nur die ersten 64 Bytes gegen das Envelope-Magic geprüft, Inhalt wird nie ausgegeben); der Flag ist exit-code-neutral (Exit 1 = Leak; `--allow-plaintext`-Freeze ohne Secrets ist nach E6S2 legit), ein Secret im Plaintext-Artefakt wird zusätzlich über die normale Suche als (redigierter) Leak gemeldet. Exit 0/1 über `cli.ExitError`. `scan` ist read-only: der `golock()`-Resolver ist Decrypt-fähig, aber ohne Prompt/Write-back prompt-frei verdrahtet. *Abgrenzung/Follow-ups:* `--install-hook` (E7S2) und `audit` (E7S3) sind eigene Stories; Datenquelle ist fest cwd (keine `--path`/`--env`-Flags — die Positional-Slots gehören der Datei-Auswahl); Entropy-Detektor statt reiner Substring-Suche (bewusste §7.4-Treue); ein Compositem Wert lässt die Resolution nach wie vor scheitern (E2S4/E2S5-Follow-up); composite-förmige Werte über die Env-Layer sind seit Fix-Runde 1 auch über die CLI getestet.* |
| **E7S2** Git-Hook-Installation | `scan --install-hook` schreibt/ergänzt `.git/hooks/pre-commit`, respektiert `core.hooksPath`/Worktrees, erkennt husky/lefthook (→ Instructions statt Schreiben) | Tests: Hook-Idempotenz, Existing-Hook-Erkennung, Package-Manager-Präfix | open |
| **E7S3** `audit` | Quellcode nach Env-Var-Referenzen scannen (Regex pro Sprach-Ökosystem), Diff gegen Schema-Keys (missing/unused), `@auditIgnore*`-Decorators + `--ignore`, feste Skip-Dirs | Tests: je Referenz-Form (process.env.X, os.getenv, …), Execution-Plumbing ausgenommen, `@auditExtraPatterns` (erste Capture-Group = Key) | open |

### Epic E8 — Flatten & Codegen
**Why:** `flatten` macht Import-Graphen build-tauglich (Docker); Codegen liefert typisierte
Zugriffsmodule — der Go-Emitter ist für golock doppelt relevant (Funktionsanalyse §7.6, §5.6 von Scout-B-Report).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E8S1** `flatten` | `@import`-Graph strukturell in ein Out-Dir flattenen (keine Wertauflösung, keine Plugin-Ausführung), Pfade umschreiben, `.local`-Dateien skip (außer `--include-local`), Plugin-Pinning | Tests: Output-Layout, Import-Rewriting, fehlende Dateien → Warnung, gitignoring-Hinweise | open |
| **E8S2** Codegen-Framework + Go-Emitter | Codegen-Decorator-Infrastruktur (`@generateGoEnv`: `Env`-Struct, `Load()`, `SensitiveKeys`-Map, `path`/`auto`/`filter`-Args) + `varlock codegen`-Kommando | golden-Tests für generierten Go-Code; Determinismus (nur Schema-Definitionen); Keys nur in `.env` → ignoriert + gemeldet; generiertes Modul liest den eigenen Env-Blob (Vertrag gem. [ADR 0002](./adr/0002-clean-room-formate.md), Naming folgt D8) | open |
| **E8S3** Weitere Emitter | `@generateTsTypes`, `@generatePythonEnv`, `@generateRustEnv`, `@generatePhpEnv`, `@generateJavaEnv`, `@generateCsharpEnv`, `@generatePwshEnv` + `typegen`-Deprecated-Alias | golden-Tests je Emitter gegen varlock-Referenzausgabe (D1); `@generateTypes`-Alias-Warnung | open |

### Epic E9 — Caching
**Why:** Secret-Backend-Calls (1Password, Cloud…) sind langsam; der Cache macht Wiederhol-
Läufe schnell und verhindert Biometrie-Prompt-Stampedes (Funktionsanalyse §7.3).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E9S1** Cache-Store | Disk-Store (JSON pro Encryption-Key, Envelope `{k,v,c,e}`), Value-Verschlüsselung, TTL-Parsing (`ms\|s\|m\|h\|d\|w`, `forever`), Modi `auto`/`memory`/`disk`/`disabled` + Auto-Policy, `--skip-cache`/`--clear-cache` | Tests: TTL-Expiry (lazy delete), Key-Rotation invalidiert, `0`-TTL abgelehnt, Datei-Modi/Pfade | open |
| **E9S2** `cache()`-Resolver + Locking | `cache(fn, ttl=…, key=…)`, Auto-Invalideierung bei geändertem Ausdruck, per-value Locks gegen Stampede (atomic mkdir, Owner-JSON, Liveness, Stale-Reclaim, fail-open) | Tests: zweiter gleichzeitiger Prozess wartet statt zu fetchen; custom key umgeht Auto-Inval; `cache(generateOtp(…))` → Fehler | open |
| **E9S3** `cache`-Kommando | `status` (Location, Größe, Entries), `clear --plugin <name> --yes` (ohne TTY `--yes` Pflicht), interaktiver Browser im TTY | Tests: Status-Ausgabe, Clear-Scope, TTY-Verhalten | open |

### Epic E11 — Proxy (Credential-Broker)
**Why:** AI-Agents/untrusted Children sollen Secrets nie sehen — der Proxy injiziert echte
Werte erst an der Netzwerkgrenze (Funktionsanalyse §7.2). Größter Einzelblock von M3; kommt nach M1+M2 (D3, 2026-12-19).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E11S1** Proxy-Kern | MITM-Proxy mit ephememer In-Memory-CA + Per-Host-Zertifikaten, Rules-Engine (attached/detached, `domain`/`path`/`method`/`block`), Substitution in header/path/query/body, Injection nur auf verifizierte Public-TLS-Hosts | Tests: gematchter Request bekommt echtes Value, ungematchter → Platzhalter/403 (egress-Modi); Never-Substitute-Header-Liste; HTTP/1.1-only auf gematchten Hosts | open |
| **E11S2** Sessions, Audit, Approvals | durable Session-Records, Daemon-Attach per Verzeichnis, Audit-Log pro Session (nie Werte), Approval-Flow (`once`/`session`/`duration`, fail-closed Provider), Standing-Grants | Tests: Audit-Log-Inhalt, Approval-Lifetimes, Grant-Granularität (host/endpoint/request), Agent-Reload verweigert + geloggt | open |
| **E11S3** Transforms | `hmac-sha256`, `hmac-sha512`, `http-basic`; Transform-Credential wird consumed (Signatur über finalen Outbound-Request); Plugin-Scheme-Registry (`aws-sigv4` später) | Tests: Child kann mit consumed credential keine gültige Anfrage produzieren; SigV4-Flow gegen Fake-Endpoint | open |
| **E11S4** Sandboxing + Tunnel | `--sandbox` (sandbox-exec Jail bzw. docker/podman `--internal` + Forwarder), `--expose` + WebSocket-Tunnel + Data-Plane-Token, `--persist-ca`, Child-Wiring (PROXY/CA-Env-Vars) | Tests: Jail-Regex/Netz-Isolation, Token nie in status/env, Tunnel-Roundtrip; Sandbox-Verfügbarkeit wird gemeldet, nicht vorausgesetzt | open |

---

## Milestone 4 — Distribution

### Epic E12 — Build, Release, Onboarding-Rest
**Why:** golock ist ein Single-Binary-Tool; Release, Installation und Completion machen
daraus ein benutzbares Produkt (Funktionsanalyse §3, §9).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E12S1** Release-Pipeline | ein statisch kompiliertes Binary pro Plattform/Architektur (linux/darwin/windows × amd64/arm64), Versionierung via `--version`, Reproduzierbau; finaler Binary-/Projektname per D8 | Release-Artefakte mit SHA256SUMS; `--version` gibt konsistente ID; Cross-Compile in CI grün | open |
| **E12S2** Installation + Shell-Completion | Install-Skript (curl-Pipe-Äquivalent), `complete <shell>` für zsh/bash/fish/powershell (Subcommands + statische Flags); Completion via kong-Built-in ([ADR 0004](./adr/0004-cli-framework-kong.md)) | Completion-Skripte für alle vier Shells generiert und in CI gesmoket; Install-Skript idempotent | open |
| **E12S3** Plattform-Erkennung fertigstellen | `VARLOCK_*`-Builtins (ENV, IS_CI, BRANCH, PR_NUMBER, COMMIT_SHA, PLATFORM, BUILD_URL, REPO, OS) für alle erkannten CI-Plattformen + Test-Runtime-Erkennung | Tests je Plattform-Fixture (Env-Vars); Branch-Inferenz-Regeln gem. Funktionsanalyse §4.9; lokaler Fallback `development` | open |

---

## Milestone 5 — Backlog

### Epic E10 — Plugins (Backlog)
**Why:** Plugins bringen die Secret-Backends (1Password, Vault, AWS, …) ins Spiel.
D4 (2026-12-19, [ADR 0003](./adr/0003-plugin-strategie.md)): **zunächst kein
Plugin-System**; bis dahin ist `exec()` der universelle Resolver für CLI-Backends.
Backlog-Richtung: **(a) In-Binary-Registry zuerst, dann (b) Subprocess-Protokoll**.

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E10S1** Contrib-Modell | In-process-Registry für Root-/Item-Decorators, Data-Typen, Resolver-Funktionen, Codegen-Generators, Proxy-Transforms; Zwei-Phasen-Resolver (`process`/`resolve`) + `addDep`; scopesierter Plugin-Cache (`getOrSet`) | Tests mit Testplugin je Contrib-Typ; Namenskonflikt → Fehler (kein Shadowing); `standardVars`-Warnung | open |
| **E10S2** Plugin-Deklaration + Init-Lifecycle | Root-Decorator, der auf die kompilierte Registry verweist (z. B. `@plugin(1password)`), Init-Decorators mit Instanzen per `id` (Least-Privilege-Segmentierung), sensible Inputs als Item-Referenzen | Tests: doppelte Deklaration, Init mit `forEnv(...)`, Referenz-Übergabe statt Inline-Secret; unbekannter Name → Fehler | open |
| **E10S3** First-Party-Plugins (Subset) | die im Original eingebauten/kritischsten Plugins als kompilierte Go-Implementierungen (finale Liste bei Plugin-Start; Kandidaten: kubernetes read-only, hashicorp-vault, aws-secrets, 1password) | je Plugin: Resolver-Tests gegen Fake/CLI-Mock, `cacheTtl`-Support, Fehler-Typen; Backend-Zugriff ohne SDK-Deep-Dives (REST/CLI first, T1) | open |
| **E10S4** Subprocess-Plugin-Protokoll (optional, nach E10S1–S3) | falls ein Third-Party-Ekosystem gewünscht wird: Plugin als eigenes Binary, JSON-RPC über stdin/stdout entsprechend process/resolve-Schema | Protokoll-Spec + Contract-Tests; als Erweiterung von (a) dokumentiert, kein npm-Style-Download/Cache | open |

### Epic E13 — Migration varlock → golock
**Why:** golock ist clean-room ([ADR 0002](./adr/0002-clean-room-formate.md)); Nutzer:innen
bestehender varlock-Projekte brauchen einen Ausstieg. User-Anweisung 2026-12-19:
„ins backlog kommt ein migration-tool“.

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E13S1** Migrationstool varlock → golock | ein bestehendes varlock-Projekt (`.env.schema`, `.env.*`) ins golock-Format konvertieren | liest varlock-Formate read-only (Einmal-Tool, keine Dauerkompatibilität); verschlüsselte `varlock("local:…")`-Werte werden über Vermittlung (varlock-CLI/-Helper) re-verschlüsselt oder zur Neueingabe markiert; das generierte Projekt besteht `golock load`; Dry-Run-Modus; Migrations-Doku | open |

### Epic E14 — Hardware-Encryption-Backends (Backlog)
**Why:** D6 (2026-12-19, [ADR 0005](./adr/0005-encryption-backend.md)): Start mit pur-Go
Datei-Backend; Hybridisierung später mit nativen Helfern (TPM, Secure Enclave, Biometrie).

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E14S1** Hybrid-Backends (native Helfer) | varlocks Rust-/Swift-Helfer-Binaries (Linux/Windows TPM, macOS Secure Enclave) als Auto-Detect-Encryption-Backends **auf** dem Datei-Backend integrieren | Envelope trägt Backend-Kennung (kein Formatbruch durch Hybridisierung, s. [ADR 0005](./adr/0005-encryption-backend.md)); Daemon-Client in Tests gemockt; Backend-Auto-Detect mit Datei-Fallback; Biometrie-Flows dokumentiert | open |

### Epic E15 — Internationalisierte Domains (IDNA, Backlog)
**Why:** Aus [PR #12](https://github.com/ripmav/golock/pull/12) (CR3, 2026-12-20):
`golang.org/x/net/idna` wurde für den `domain`-Typ bewusst nicht adoptiert — die M1-Spec
verlangt keine internationalisierten Domains, es wäre eine weitere Third-Party-Dependency
(T1, [ADR 0004](./adr/0004-cli-framework-kong.md)) und `ToASCII` normalisiert/rewritet
Werte statt nur zu validieren. Falls internationalisierte Domains tatsächlich gewünscht
werden, hinter explizitem Opt-in hier nachziehen.

| Story | I want | Acceptance | Status |
|---|---|---|---|
| **E15S1** IDNA-Unterstützung für den `domain`-Typ | internationalisierte Domains (Unicode → Punycode) im `domain`-Typ, hinter explizitem Opt-in (Default bleibt ASCII, Wert wird roh durchgereicht) | `golang.org/x/net/idna` per ADR als T1-Ausnahme begründet; IDNA-Profil-Entscheidung (IDNA2003 vs. 2008) in der Spec festgehalten; Opt-in-Flag; Tests für Opt-in + Default | open |

---

## Cross-cutting

- **CI-Gate:** jeder PR besteht `go-precommit`-Checkliste (gofmt/`go fix`, vet, golangci-lint
  latest, govulncheck, Tests mit `-race`); latest stable Go laut T2/[ADR 0001](./adr/0001-go-latest-stable.md).
- **Verhaltens-Referenz:** varlock ist MIT-lizenziert; seine Doku und Smoke-Tests dienen als
  Inspiration für Edge-Cases und Verhalten — **nicht** als Format-Kompatibilität
  ([ADR 0002](./adr/0002-clean-room-formate.md)).
- **Pfade:** XDG-Konfig-Verzeichnis (`$XDG_CONFIG_HOME/golock` bzw. `~/.config/golock`);
  keine varlock-Legacy-Pfade (D1/[ADR 0002](./adr/0002-clean-room-formate.md)).
- **Naming (D8, 2026-12-19):** Projekt-/Binary-Name `golock`; Go-Modul `github.com/ripmav/golock`
  (Repo angelegt, SHA-256); Config-Verzeichnis
  `~/.config/golock` (XDG); reservierte Env-Vars nach Original-Muster `GOLOCK_*` /
  `_GOLOCK_*` / `__GOLOCK_*` (D9-Korrektur 2026-12-21: `GOLOCK` mit einem L — das vorherige
  `GOLLOCK` war ein Tippfehler; M1-Code `VARLOCK_*` → `GOLOCK_*`); Artefakt-Dateinamen (Frozen-File, Blob) neu gem.
  [ADR 0002](./adr/0002-clean-room-formate.md).
- **Doku:** jede Story hält [funktionsanalyse-varlock.md](./funktionsanalyse-varlock.md)
  und ihre Acceptance-Kriterien aktuell; nach erstem Code entsteht `docs/architecture.md`
  (po-Skill: architecture.md beschreibt den Ist-Zustand).

## Out of scope

(vorerst — verschiebbar per D3/D7)

- JS-Framework-Integrationen (Next.js, Vite, Astro, …) und `varlock/auto-load`-Äquivalente —
  Go-Projekte nutzen den Codegen-Emitter (E8S2) direkt.
- VS-Code-Extension, Docs-Website, Docs-MCP-Server, Prompt-Builder.
- Telemetry — beschlossen (D7, 2026-12-19): **keine**; bei Bedarf später als eigenständige
  Story nachrüsten (Privacy-Referenz des Originals: Funktionsanalyse §7.7).
- OIDC-Workload-Identity-Flow (Plugin-Auth via OIDC) — nach M3, wenn das Plugin-Ökosystem kommt.
- macOS-Keychain-Integration (`keychain()`-Resolver, `keychain`-Kommando) — hängt an E14
  (Hybrid-Backends, D6/[ADR 0005](./adr/0005-encryption-backend.md)).
- Docker-Image, mise/direnv-Integration, GitHub Action.
- npm-Style-Distribution dritter Plugins (`install-plugin`, Tarball-Cache) — D4: zunächst
  keine Plugins; Richtung (a)+(b) als Backlog in E10
  ([ADR 0003](./adr/0003-plugin-strategie.md)).

## Open questions

See [`decisions-open.md`](./decisions-open.md).
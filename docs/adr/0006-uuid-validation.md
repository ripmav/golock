# 6. UUID-Validierung: github.com/google/uuid

Date: 2026-12-20

## Status

Accepted

## Context

PR #12 (E2S5, `internal/typeconv`): Change-Request von sBurmester — „Why not using `uuid`
with `MustParse` etc.?". Der `uuid`-Typ war hand-rolled (8-4-4-4-12-Form-Check, Hex-Loop,
`strings.ToLower`). Go's Stdlib hat **kein** UUID-Paket;
[github.com/google/uuid](https://github.com/google/uuid) ist die de-facto-Standard-Library
(BSD-3-Clause, keine transitiven Dependencies).

User-Entscheidung 2026-12-20: „Bitte nutze hier `uuid`" — mit ADR für die
Dependency-Ausnahme (analog kong/ADR 0004).

## Decision

golock nutzt `github.com/google/uuid` für UUID-Validierung und -Normalisierung — eine
**ausdrücklich genommene Ausnahme zu T1** (stdlib-first, analog ADR 0004). Ein-Zeilen-
Begründung: RFC-9562-UUID-Validierung/Normalisierung fehlt in der Stdlib; `google/uuid`
ist der etablierte Standard.

- **Verwendung:** `uuid.Parse` für die Validierung, `UUID.String()` für die
  Lowercase-Normalisierung. **Nicht** `MustParse` — der Converter-Vertrag ist error-basiert
  (Errors statt Panics).
- **Kanonsche 8-4-4-4-12-Form bleibt:** Spec und Tests pinen die Textform; 32-Hex ohne
  Bindestriche, `urn:uuid:` und `{…}` sind **ungültig**. `uuid.Parse` wäre laxer, deshalb
  bleibt ein Form-Check (Länge + Bindestrich-Positionen) vor `uuid.Parse` stehen.
- **Versions-/Varianten-Nibbles** werden weiterhin nicht erzwungen (das `version`-Option
  aus §4.4 ist ein Follow-up — via `UUID.Version()` jetzt trivial).

## Consequences

- `github.com/google/uuid` wird die **zweite** Third-Party-Dependency in `go.mod` (nach
  `alecthomas/kong`); T1 bleibt für alle weiteren Dependencies gültig.
- `isHexDigit` entfällt (durch `uuid.Parse` ersetzt); das Verhalten von `uuidFactory`
  bleibt identisch (alle bestehenden Tests grün).
- Das `version`-Option-Follow-up kann `UUID.Version()` nutzen.
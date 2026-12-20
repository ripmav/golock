# Tenets — golock

Design principles that override convenience. When a change seems to contradict a
tenet, stop and ask.

---

## T1 — Standard library first; jede Dependency braucht eine Ein-Zeilen-Begründung.
User-Anweisung 2026-12-19: „so wenig Abhängigkeiten wie möglich". Gemäß `go-guidelines`:
wenn die Stdlib es abdeckt, wird sie benutzt; fehlt sie, `golang.org/x/...` statt obskurer
Third-Party-Pakete; jede neue Dependency wird im PR mit einer Zeile begründet. Typische
Verletzung: eine Library für etwas, das `flag`, `text/template`, `crypto/*` oder
`encoding/json` schon können. Ausnahmen nur per ADR. Bisherige Ausnahmen: `alecthomas/kong`
(CLI-Framework, [ADR 0004](./adr/0004-cli-framework-kong.md)); `github.com/google/uuid`
(UUID-Validierung, [ADR 0006](./adr/0006-uuid-validation.md)).

## T2 — Die Toolchain targetet immer die latest stable Go-Version.
User-Anweisung 2026-12-19 („Nutze latest Go-Version, aktuell 1.27.5"), umgesetzt in
[ADR 0001](./adr/0001-go-latest-stable.md). `go.mod` targetet die latest stable Version
(aktuell `go 1.27.5`); vor jedem Commit und Release wird per `go-precommit` geprüft, ob eine
neuere stable Version erschienen ist, und gebumpt. Typische Verletzung: ein PR, das eine
ältere Version als die zum Merge-Zeitpunkt latest stable einführt, ohne sie zu begründen.
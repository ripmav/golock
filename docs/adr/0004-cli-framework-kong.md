# 4. CLI-Framework: alecthomas/kong

Date: 2026-12-19

## Status

Accepted

## Context

D5 ([decisions-open.md](../decisions-open.md)): das Original varlock nutzt `gunshi` (TS) mit
strict-Flags (unbekannte Flags werden abgelehnt). Für Go standen zur Wahl: Stdlib `flag` +
dünner Dispatcher (T1-Purismus) oder eine Dependency (`spf13/cobra` oder `alecthomas/kong`).
golock braucht eine strukturierte Subcommand-CLI (~20 Kommandos), strict-Flags, Help und
Shell-Completion (E12S2).

User-Entscheidung 2026-12-19: „b mit kong".

## Decision

golock nutzt [alecthomas/kong](https://github.com/alecthomas/kong) als CLI-Framework. Das ist
eine **ausdrücklich genommene Ausnahme zu T1** (stdlib-first); Ein-Zeilen-Begründung:
strukturierte Subcommand-Dispatch, strict-Flag-Validierung, generierte Help und
Completion-Generierung sind genau das, was E3S1/E12S2 brauchen — auf Stdlib `flag` wäre
das ein Nacherfinden.

## Consequences

- `alecthomas/kong` wird die erste (und vorerst einzige) Third-Party-Dependency in `go.mod`.
- E3S1 baut die CLI-Struktur mit kong; das strict-Verhalten (Unbekannte-Flags-Ablehnung)
  ist kong-Default und entspricht dem Original.
- E12S2 kann kong's eingebaute Completion-Generierung (bash/zsh/fish/powershell) nutzen.
- T1 bleibt für alle weiteren Dependencies gültig; künftige Dependencies brauchen ihre eigene
  Begründung bzw. ADR.
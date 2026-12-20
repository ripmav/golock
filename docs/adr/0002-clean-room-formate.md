# 2. Clean-room: golock definiert eigene Formate statt varlock-Kompatibilität

Date: 2026-12-19

## Status

Accepted

## Context

D1 ([decisions-open.md](../decisions-open.md)): Soll golock die varlock-Formate 1:1
lesen/schreiben (`.env.schema`, `varlock("local:…")`-Werte, Frozen-File, `__VARLOCK_ENV`-Blob,
Krypto-Formate)? Trade-off: volle Kompatibilität macht golock zum Drop-in-Ersatz, erzwingt
aber die Replikation von JS-Eigenheiten (Auto-Coercion, `undefined` vs. `""`, URL-/RegExp-
Semantik — [Funktionsanalyse](../funktionsanalyse-varlock.md) §4.12) und bindet an die
Format-Entscheidungen des Originals. Clean-room erlaubt Go-idiodes Design, verliert aber
die Kompatibilität mit bestehenden varlock-Projekten.

User-Entscheidung 2026-12-19: „b, ins backlog kommt ein migration-tool".

## Decision

golock ist **clean-room / go-idiomatisch**:

- **Eigenes Dateiformat** für Schema-/Env-Dateien — vom @env-spec-Konzept inspiriert
  (Dekorator-Kommentare, Typen, Expansion), aber eigene Grammatik und eigene Spezifikation.
- **Eigene Krypto-Envelope** für verschlüsselte Werte, Blobs, Frozen-Files und Cache.
  Bewährte Algorithmen (z. B. AES-256-GCM, ECDH + HKDF) sind Standards und bleiben zulässig;
  Envelopes, Dateinamen und Namespace-Bezeichnungen sind eigen.
- **Keine Lese-/Schreib-Garantie** für varlock-Formate; keine Interop-Fixtures als
  Kompatibilitäts-Orakel. varlock-Doku und Smoke-Tests dienen höchstens als
  Verhaltens-Inspiration (Edge-Cases), nicht als Spezifikation.
- **Migration** von varlock-Projekten ist Backlog-Feature ([E13](../epics.md)), kein
  Kompatibilitätsziel.

## Consequences

- Die Acceptance-Kriterien von E1S5, E5S1 und E6S1 ändern sich von varlock-Interop zu
  eigener Spec bzw. Round-Trip-Tests.
- Bestehende varlock-Nutzer:innen brauchen das Migration-Tool (E13) oder manuelle Konversion;
  varlock-verschlüsselte Werte sind von golock **nicht** direkt entschlüsselbar — das
  Migration-Tool muss während der Migration vermitteln (z. B. varlock-CLI als Decrypt-Helfer).
- Naming (Binary, Config-Verzeichnis, Env-Namespace `VARLOCK_*` → ?) folgt D8; die in den
  Epics genannten varlock-Namen sind Platzhalter.
- Freiheit von JS-Quirks: keine Auto-Coerce-Round-Trip-Hacks, keine `undefined`-vs-`""`-
  Doppelbedeutung nötig — die eigene Spec kann strenger und konsistenter sein.
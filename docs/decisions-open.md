# Open decisions — golock

Decisions still open or answered but not yet recorded. Each row names what it blocks and what is assumed until
then. `Status` is `open` until the user answers; as soon as an answer arrives the row
becomes `answered — in progress` with the answer quoted, before any other work. Once the
answer is recorded (ADR, story, tenet or `AGENTS.md`), the row is deleted in that change.

No open decisions.

<!-- D10 (2026-12-27, helper acquisition for the E14S1 hybrid backends) → answered:
(b) user-installed — golock auto-detects at runtime with file fallback (bundling /
on-demand download layer on later as a distribution story). Confirmed by the user
2026-12-27; the assumption E14S1 implemented is therefore the decision. Recorded in
the E14S1 story scope note (epics.md) + docs/architecture.md; row deleted here. -->

<!-- All decisions D1–D8 were answered and recorded on 2026-12-19:
D1 → ADR 0002 (clean-room), D2 → moot (ADR 0002), D3 → epics delivery note,
D4 → ADR 0003 (plugins backlog), D5 → ADR 0004 (kong), D6 → ADR 0005 (encryption),
D7 → out of scope (no telemetry), D8 → cross-cutting naming (golock).
D9 (2026-12-21, env/artifact naming) → answered: GOLOCK_* (single L; neither GOLLOCK nor
VARLOCK) → recorded in the D8 naming section (epics.md); M1 code VARLOCK_* is renamed to
GOLOCK_* (rename on this branch). -->
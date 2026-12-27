# Open decisions — golock

Decisions still open or answered but not yet recorded. Each row names what it blocks and what is assumed until
then. `Status` is `open` until the user answers; as soon as an answer arrives the row
becomes `answered — in progress` with the answer quoted, before any other work. Once the
answer is recorded (ADR, story, tenet or `AGENTS.md`), the row is deleted in that change.

| ID | Status | Decision | Options | Assumed until decided | Blocks |
|---|---|---|---|---|---|
| D10 | open | How does golock acquire varlock's native helper binaries (Rust `varlock-local-encrypt`, Swift `VarlockEnclave`) for the hybrid encryption backends (E14S1, ADR 0005)? | (a) bundled in golock releases; (b) user-installed — golock auto-detects at runtime with file fallback; (c) on-demand download with checksum verification | **(b)** — E14S1 implements runtime-only detection + clean fallback (the epic's acceptance criteria name auto-detect with file fallback); (a)/(c) layer on later as a distribution story without rework | E14S1 distribution/bundling scope only — the core auto-detect backend work is not blocked |

<!-- All decisions D1–D8 were answered and recorded on 2026-12-19:
D1 → ADR 0002 (clean-room), D2 → moot (ADR 0002), D3 → epics delivery note,
D4 → ADR 0003 (plugins backlog), D5 → ADR 0004 (kong), D6 → ADR 0005 (encryption),
D7 → out of scope (no telemetry), D8 → cross-cutting naming (golock).
D9 (2026-12-21, env/artifact naming) → answered: GOLOCK_* (single L; neither GOLLOCK nor
VARLOCK) → recorded in the D8 naming section (epics.md); M1 code VARLOCK_* is renamed to
GOLOCK_* (rename on this branch). -->
# Plugin handout — macOS Keychain

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** built-in (local daemon) · **Status:** not started

## Goal

Provide a built-in `keychain()` resolver that reads macOS Keychain items, gated by Touch
ID / biometrics via a local Swift daemon (no npm package — it ships with golock on macOS).

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`. Also relevant: the E14S1 hardware-backends work
  (Swift `VarlockEnclave` helper daemon) — related but **distinct** (that is an
  encryption backend; this is a secret resolver).

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** `keychain()` resolver.
- **Auth:** macOS Keychain access control — **Touch ID / biometrics** prompt on access.
- **Interface:** a **Swift daemon** (built-in, macOS-only) that brokers Keychain access;
  golock talks to it (exec or a local socket), the daemon calls the Security framework.

## Contrib registration

- Resolver function `keychain()` + `@initKeychain(...)` init decorator (item/service
  naming, `id=` segmentation) — minimal init. Register through `internal/plugin`;
  activate via `@plugin(macos-keychain)` + `@initKeychain(...)`. macOS-gated: on other
  platforms the plugin is inert / loud-not-supported (document).

## Dependency strategy (T1)

- **Go side:** talk to the daemon via `os/exec` or a local socket — stdlib only, no new
  dependency.
- **Daemon side:** a small Swift helper using the Security framework + LAContext (Touch
  ID). This is a **new build artifact** (like the E14S1 helper) — coordinate with the
  helper-build/distribution approach (see D10 / E14S1) so the daemon is built + shipped
  consistently. If building the Swift daemon is out of scope for a single E10S3 session,
  ship the Go resolver against a documented daemon contract + a fake, and flag the daemon
  build as the follow-up.

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, secret hygiene,
  fake-only tests, gates, docs.
- Plugin-specific:
  - `keychain()` resolves a Keychain item through the daemon on macOS; Touch ID gating is
    surfaced (the prompt is the user's, golock never bypasses it).
  - Non-macOS: loud "not supported on this platform", never a silent empty result.
  - Daemon absent / denied / locked surface as located errors (never the secret).

## Tests

Fake Swift-daemon contract (a script/socket fixture returning canned items, simulating
Touch ID approval/denial). The Go resolver is tested against the fake; the daemon itself
is out of `go test` scope (document + manual-macos test note). Table-driven; no real
Keychain.

## Open questions

- Reuse the E14S1 Swift helper daemon or a separate keychain daemon (coordinate with the
  helper-distribution decision — D10).
- Whether E10S3 ships the Go resolver + contract now and the daemon build as a follow-up
  (likely — flag in the PR).
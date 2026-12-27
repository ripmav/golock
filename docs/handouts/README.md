# Plugin handouts — one fresh session per plugin

This directory holds one handout per first-party plugin (varlock's plugin universe,
[functional analysis §7.5](../varlock-functional-analysis.md)). Each handout is the
binding task definition for a **single plugin**, so every plugin can be implemented in
its own fresh session via the full dev-cycle — no shared context required.

These handouts slice epic **E10S3** (First-Party-Plugins) into per-plugin stories. The
plugin list and which handouts to run is a **user decision** — pick any subset, in any
order; each is independent.

## How to use a handout

1. Start a fresh session in the golock repo.
2. Point it at one handout: `docs/handouts/<plugin>.md`.
3. The session runs the **dev-cycle** (`dev-cycle` skill): fresh implementer →
   completeness review → bug review → fix rounds, in a git worktree, ending in an open
   PR. The session never merges — the user is the only merge gate.
4. Branch naming: `feat/e10s3-<plugin>`; PR base: the contrib-model stack (see
   Prerequisites).

## Prerequisites (must exist before any plugin session)

- **Contrib model (E10S1, PR #74):** `internal/plugin` registry — registration APIs for
  root/item decorators, data types, resolver functions, codegen generators, proxy
  transforms; scoped `Cache.GetOrSet`; `standardVars`.
- **Plugin declaration + init lifecycle (E10S2, PR #75):** `@plugin(<name>)` root
  decorator + `@init<Plugin>(...)` init decorators, instances per `id`, `forEnv(...)`,
  `$ITEM` reference handoff, activation wiring on the load path.
- A plugin session branches from whatever carries E10S1+E10S2 (the stack tip, or main
  once the stack is merged). Each handout states this in its *Prerequisites* section.

Every plugin registers through the contrib model — **never** by editing core
subsystems directly, and **never** with `init()` magic.

## Binding rules for every plugin session (from the handout + repo rules)

- **Clean-room (ADR 0002):** varlock is behavioral inspiration only — never copy or
  vendor varlock code; bind to golock's own shapes.
- **T1 stdlib-first:** the only standing deps are `kong`, `google/uuid`, and
  `golang.org/x/net` (ADR 0007). A plugin that genuinely needs another dependency must
  justify it **in the PR** — prefer exec-ing the provider CLI or `net/http` + hand-rolled
  auth over adding an SDK. Each handout names the expected dependency strategy.
- **Secret hygiene:** a resolved secret never appears in an error message, stdout
  (load's value contract), a warning, or a log line; the schema holds the reference,
  not the literal.
- **No network in tests:** provider CLIs are faked (script fixtures, the ETXTBSY-retry
  pattern from PR #58 / `internal/migrate`); REST providers use `httptest` servers. No
  real provider credentials, no live network in `go test`.
- **Gates green before every commit** (from the worktree root): `go fix -diff ./...`,
  `gofmt -l .` (empty), `go vet ./...`, `golangci-lint run`, `govulncheck ./...`,
  `go test -count=1 ./...`. No local `-race` (TSan broken on this arm64 host; CI runs
  it). Latest stable Go; no toolchain bump unless a gate demands it.
- **Commit/PR footer:** `Assisted-by: <Model> (<Effort>) via <Tool>` — always read via
  `env | grep -E '^PI_(MODEL|PROVIDER|REASONING_LEVEL)'`, never assume. ASCII subjects.
- **Docs:** English; `README.de.md` stays lockstep with `README.md` if either changes.
  Set the plugin's epic status (`docs/epics.md`) to `done` only in the review-complete
  PR (po rule 1).

## Handout structure

Each `docs/handouts/<plugin>.md` contains: goal, category, prerequisites, integration
(reference syntax + auth + CLI/API, from §7.5), contrib registration, dependency
strategy, acceptance criteria (common + plugin-specific), test requirements, and open
questions for the implementing session. The common dev-cycle procedure and gate list
live here — a handout does not repeat them.

## Plugin index

| Handout | Plugin | Category |
|---|---|---|
| [1password](1password.md) | 1Password | secret backend (CLI) |
| [bitwarden](bitwarden.md) | Bitwarden | secret backend (REST + CLI) |
| [dashlane](dashlane.md) | Dashlane | secret backend (CLI) |
| [keeper](keeper.md) | Keeper | secret backend (REST/SDK) |
| [keepass](keepass.md) | KeePass | secret backend (CLI) |
| [pass](pass.md) | Pass (passwordstore) | secret backend (CLI) |
| [passbolt](passbolt.md) | Passbolt | secret backend (REST) |
| [proton-pass](proton-pass.md) | Proton Pass | secret backend (CLI) |
| [macos-keychain](macos-keychain.md) | macOS Keychain | built-in (local daemon) |
| [doppler](doppler.md) | Doppler | secret backend (REST) |
| [infisical](infisical.md) | Infisical | secret backend (REST) |
| [vault](vault.md) | HashiCorp Vault / OpenBao | secret backend (REST) |
| [akeyless](akeyless.md) | Akeyless | secret backend (REST) |
| [aws-secrets](aws-secrets.md) | AWS Secrets Manager / SSM | secret backend (REST) |
| [azure-keyvault](azure-keyvault.md) | Azure Key Vault | secret backend (REST) |
| [google-secrets](google-secrets.md) | Google Secret Manager | secret backend (REST) |
| [kubernetes](kubernetes.md) | Kubernetes secrets/configmaps | secret backend (REST, read-only) |
| [aws-sigv4](aws-sigv4.md) | AWS SigV4 | proxy transform |
| [effect](effect.md) | Effect | codegen |
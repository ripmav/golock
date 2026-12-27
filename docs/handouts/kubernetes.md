# Plugin handout — Kubernetes

**Story:** E10S3 (first-party plugin) — single-plugin slice · **Category:** secret backend (REST, read-only) · **Status:** not started

## Goal

Read Kubernetes Secrets and ConfigMaps (read-only `get`) from a cluster, using kubeconfig
or the in-cluster service-account token. No write, no watch.

## Prerequisites

- Contrib model (E10S1, PR #74) + plugin declaration/init lifecycle (E10S2, PR #75).
  Branch from the stack tip (or main once the stack is merged).
- Read: `docs/handouts/README.md`, `docs/varlock-functional-analysis.md` §7.5, ADR
  0002 + ADR 0003, `internal/plugin`.

## Integration (from §7.5 — behavioral reference only)

- **Reference syntax (varlock):** a Kubernetes secret/configmap reference (namespace +
  name + key).
- **Auth:** **kubeconfig** (local) or the **in-cluster service-account** token
  (`/var/run/secrets/.../token`).
- **Interface:** the Kubernetes API — **read-only `get`** on secrets & configmaps;
  **no write, no watch** (a hard scope boundary).

## Contrib registration

- Resolver function for Kubernetes references + `@initKubernetes(...)` init decorator
  (namespace, kubeconfig path or in-cluster, `id=` segmentation) — no sensitive inline
  inputs typically (the SA token is read from the pod). Register through `internal/plugin`;
  activate via `@plugin(kubernetes)` + `@initKubernetes(...)`.

## Dependency strategy (T1)

**`net/http` against the Kubernetes API** (or **exec `kubectl get`** as a lighter
alternative — pick one, document it). TLS + bearer-token auth is stdlib (`crypto/tls`,
`net/http`). In-cluster token read is a file read; kubeconfig parsing is YAML — golock
has no YAML dep, so either use `kubectl` exec (simplest, T1-clean) or a minimal kubeconfig
parse (flag if hand-rolled). **Enforce read-only at the resolver level** (only GET paths;
never expose write/watch).

## Acceptance (binding)

- Common (from `README.md`): registration, declaration/init, resolution, secret hygiene,
  fake-only tests, gates, docs.
- Plugin-specific:
  - A secret/configmap key resolves via GET (in-cluster or kubeconfig).
  - **Read-only is enforced:** no code path performs write/patch/watch; a request that
    would require it errors loudly.
  - Missing namespace/key / RBAC denial / API error surface as located errors (never the
    secret).

## Tests

`httptest` server faking the Kubernetes API GET endpoints (secret + configmap), in-cluster
token fixture; or a fake `kubectl` script if the exec path is chosen. Table-driven; no
real cluster, no network.

## Open questions

- `kubectl` exec vs direct REST + kubeconfig parsing (T1 impact) — flag the choice in the
  PR.
- Whether ConfigMaps are in scope alongside Secrets (varlock: both).
package proxy

// Sandbox backends for running an untrusted child under an OS-level
// jail (WP E11S4, functional analysis §7.2).
//
// Design (clean-room decisions, documented in docs/tasks/E11S4.log.md):
//
//   - Two backends ship: the macOS sandbox-exec jail (a generated
//     Seatbelt profile: loopback-only egress, deny on the golock state
//     directory and the keychain) and container backends (docker or
//     podman) running the child on an --internal network. Third-party
//     recipes (smolvm, Fence, MXC, …) are out of scope.
//   - Availability is REPORTED, never assumed: every backend is probed
//     (binary on PATH + a version probe; sandbox-exec is macOS-only)
//     and the report is surfaced to the operator. A missing or broken
//     backend is a clear error — golock never pretends to sandbox and
//     never falls back to an unsandboxed run.
//   - Everything here is command/profile CONSTRUCTION plus probing;
//     the actual jail is enforced by the OS backend (sandbox-exec or
//     the container runtime), so the construction is unit-testable on
//     every platform and only the real execution is platform-gated.

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"
)

// SandboxBackend names a sandbox backend.
type SandboxBackend string

// The shipped sandbox backends.
const (
	// SandboxSandboxExec is the macOS sandbox-exec jail (Seatbelt
	// profile, loopback-only egress).
	SandboxSandboxExec SandboxBackend = "sandbox-exec"
	// SandboxDocker runs the child in a docker container on an
	// --internal network.
	SandboxDocker SandboxBackend = "docker"
	// SandboxPodman runs the child in a podman container on an
	// --internal network.
	SandboxPodman SandboxBackend = "podman"
)

// SandboxAuto resolves --sandbox=auto to the platform default: the
// sandbox-exec jail on macOS, an error elsewhere (with the availability
// report suggesting the container backends).
const SandboxAuto = "auto"

// sandboxProbeTimeout bounds a backend version probe.
const sandboxProbeTimeout = 5 * time.Second

// SandboxStatus is the availability report of one sandbox backend.
// Availability is probed, never assumed (E11S4 acceptance): Detail
// carries the backend version when available, else the reason it is
// not.
type SandboxStatus struct {
	// Backend is the probed backend.
	Backend SandboxBackend
	// Available reports the backend can run (binary on PATH and the
	// version probe succeeded; sandbox-exec additionally requires
	// macOS).
	Available bool
	// Detail is the version (available) or the unavailability reason.
	Detail string
}

// String renders the status for the operator report.
func (s SandboxStatus) String() string {
	if s.Available {
		return fmt.Sprintf("%s: available (%s)", s.Backend, s.Detail)
	}
	return fmt.Sprintf("%s: unavailable (%s)", s.Backend, s.Detail)
}

// ReportSandboxAvailability probes every shipped backend and returns
// the report in a stable order (sandbox-exec, docker, podman). The
// probe is cheap (a version probe, never a container start); daemon
// reachability of docker/podman is NOT probed here — it surfaces at
// run time as a clear backend error.
func ReportSandboxAvailability(ctx context.Context) []SandboxStatus {
	return []SandboxStatus{
		probeSandboxExec(ctx),
		probeContainerBackend(ctx, SandboxDocker),
		probeContainerBackend(ctx, SandboxPodman),
	}
}

// probeSandboxExec reports the sandbox-exec backend. sandbox-exec is a
// macOS-only system binary; on other platforms the backend is simply
// unavailable (never a build-time surprise).
func probeSandboxExec(ctx context.Context) SandboxStatus {
	st := SandboxStatus{Backend: SandboxSandboxExec}
	if runtime.GOOS != "darwin" {
		st.Detail = "sandbox-exec is macOS-only (use --sandbox=docker or --sandbox=podman)"
		return st
	}
	path, err := exec.LookPath("sandbox-exec")
	if err != nil {
		st.Detail = "sandbox-exec not found on PATH"
		return st
	}
	// sandbox-exec has no --version flag; the binary's presence on a
	// macOS system is the availability signal (the kernel enforces the
	// profile at run time).
	st.Available = true
	st.Detail = path
	return st
}

// probeContainerBackend reports a container backend: the binary must be
// on PATH and answer its version probe.
func probeContainerBackend(ctx context.Context, backend SandboxBackend) SandboxStatus {
	st := SandboxStatus{Backend: backend}
	path, err := exec.LookPath(string(backend))
	if err != nil {
		st.Detail = fmt.Sprintf("%s not found on PATH", backend)
		return st
	}
	probeCtx, cancel := context.WithTimeout(ctx, sandboxProbeTimeout)
	defer cancel()
	out, err := exec.CommandContext(probeCtx, path, "--version").Output()
	if err != nil {
		st.Detail = fmt.Sprintf("%s version probe failed: %v", backend, err)
		return st
	}
	version := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	if version == "" {
		version = "version reported but empty"
	}
	st.Available = true
	st.Detail = version
	return st
}

// ParseSandboxBackend validates a --sandbox value.
func ParseSandboxBackend(value string) (SandboxBackend, error) {
	switch SandboxBackend(value) {
	case SandboxSandboxExec, SandboxDocker, SandboxPodman:
		return SandboxBackend(value), nil
	default:
		return "", fmt.Errorf("proxy: unknown sandbox backend %q (want sandbox-exec, docker or podman)", value)
	}
}

// ResolveSandbox picks the backend for a --sandbox value and reports
// the availability of every backend. "auto" resolves to the platform
// default (sandbox-exec on macOS); an unavailable selection is a clear
// error carrying the full availability report — golock never runs a
// child unsandboxed when --sandbox was requested (E11S4: availability
// is reported, not assumed).
func ResolveSandbox(ctx context.Context, value string) (SandboxBackend, []SandboxStatus, error) {
	report := ReportSandboxAvailability(ctx)
	requested := value
	if requested == "" || requested == SandboxAuto {
		if runtime.GOOS != "darwin" {
			return "", report, fmt.Errorf("proxy: --sandbox=%s resolved to the sandbox-exec jail, which is macOS-only; the availability report shows the container backends (use --sandbox=docker or --sandbox=podman)", SandboxAuto)
		}
		requested = string(SandboxSandboxExec)
	}
	backend, err := ParseSandboxBackend(requested)
	if err != nil {
		return "", report, err
	}
	for _, st := range report {
		if st.Backend == backend {
			if !st.Available {
				return "", report, fmt.Errorf("proxy: sandbox backend %s requested but unavailable: %s", backend, st.Detail)
			}
			return backend, report, nil
		}
	}
	return "", report, fmt.Errorf("proxy: no availability report for backend %s", backend)
}

// FormatSandboxReport renders the availability report for the operator
// (stderr): one line per backend.
func FormatSandboxReport(report []SandboxStatus) string {
	var b strings.Builder
	for _, st := range report {
		_, _ = fmt.Fprintf(&b, "  %s\n", st)
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// macOS sandbox-exec jail
// ---------------------------------------------------------------------------

// sandboxExecSystemReads are the read-only system paths the Seatbelt
// profile allows (interpreter, libraries, locale, DNS/resolver files
// and the random devices). /usr/local and /opt/homebrew carry the
// common toolchain installs (Homebrew node/python/go on Intel and
// Apple Silicon macOS): without them the jail denied the toolchain
// binaries and their dylibs, so execve/dyld failed for ordinary child
// tools (bug review 1 round 1). Everything else defaults to deny.
var sandboxExecSystemReads = []string{
	"/usr/lib",
	"/usr/share",
	"/System",
	"/Library",
	"/bin",
	"/sbin",
	"/usr/bin",
	"/usr/sbin",
	"/usr/local",
	"/opt/homebrew",
	"/private/etc",
	"/private/var/db/timezone",
	"/dev/urandom",
	"/dev/random",
	"/dev/null",
	"/dev/zero",
	"/dev/dtrace",
}

// sandboxExecWrites are the write paths the jail allows (temporary
// space and the null/tty devices). The child's project directory is
// deliberately READ-ONLY (the caller passes it as a read-allow path;
// bug review 1 round 1 corrected the stale "stays writable" claim):
// a writable project directory would let an untrusted child rewrite
// the schema and — with reload="auto" — ride the daemon's auto-reload
// into policy control (the same escalation the container backend
// closes with its :ro project mount). Child writes belong in the
// temporary paths above. The golock state directory/root and the
// keychain are DENIED (see SandboxExecProfile).
var sandboxExecWrites = []string{
	"/private/tmp",
	"/tmp",
	"/private/var/folders",
	"/dev/null",
	"/dev/zero",
	"/dev/dtrace",
	"/dev/tty",
}

// SandboxExecProfile generates the Seatbelt profile for the
// sandbox-exec jail. The profile is deny-default with:
//
//   - LOOPBACK-ONLY EGRESS: network-outbound is allowed to the
//     loopback addresses only (127.0.0.1, ::1); every other outbound
//     connection falls through to (deny default). The child reaches the
//     credential-broker proxy on loopback and nothing else. The ip
//     filters carry IP LITERALS ONLY: Seatbelt's ip clause parses
//     addresses, not hostnames — a "localhost" filter risks the whole
//     profile being refused at load (bug review 1 round 1, question a;
//     127.0.0.1 + ::1 cover everything a child resolves localhost to).
//   - DENIED PATHS: every path in denyPaths (the golock state
//     directory/root, the keychain, the golock config directory) is
//     denied for read AND write. The deny rules come AFTER the allow
//     rules so they win under either Seatbelt evaluation order.
//   - the standard process/mach/sysctl basics a child interpreter needs
//     (process-fork/exec, signal self, sysctl-read, mach-lookup).
//
// allowPaths are additional read-only subpaths (e.g. the child's
// project directory when it lives outside the system paths).
func SandboxExecProfile(denyPaths, allowPaths []string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("; golock sandbox-exec jail: loopback-only egress, denied paths.\n")
	b.WriteString("(deny default)\n")
	// Process basics.
	b.WriteString("(allow process-fork)\n")
	b.WriteString("(allow process-exec)\n")
	b.WriteString("(allow signal (target self))\n")
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow mach-lookup)\n")
	b.WriteString("(allow iokit-open)\n")
	// Read-only system paths (+ caller-supplied read paths).
	b.WriteString("(allow file-read*\n")
	for _, p := range sandboxExecSystemReads {
		fmt.Fprintf(&b, "  (subpath %q)\n", p)
	}
	for _, p := range allowPaths {
		fmt.Fprintf(&b, "  (subpath %q)\n", p)
	}
	b.WriteString(")\n")
	// Writes: temporary space + devices.
	b.WriteString("(allow file-write*\n")
	for _, p := range sandboxExecWrites {
		fmt.Fprintf(&b, "  (subpath %q)\n", p)
	}
	b.WriteString(")\n")
	// Loopback-only network: outbound restricted to the loopback
	// addresses; inbound/bind on loopback for local servers. IP
	// LITERALS ONLY in the ip clauses (Seatbelt does not resolve
	// hostnames there — see SandboxExecProfile).
	b.WriteString("(allow network-outbound (remote ip \"127.0.0.1:*\"))\n")
	b.WriteString("(allow network-outbound (remote ip \"::1:*\"))\n")
	b.WriteString("(allow network-inbound (local ip \"127.0.0.1:*\"))\n")
	b.WriteString("(allow network-inbound (local ip \"::1:*\"))\n")
	b.WriteString("(allow network-bind (local ip \"127.0.0.1:*\"))\n")
	b.WriteString("(allow network-bind (local ip \"::1:*\"))\n")
	// Denied paths LAST: they must win over any earlier allow.
	for _, p := range denyPaths {
		fmt.Fprintf(&b, "; denied golock path: %s\n", p)
		fmt.Fprintf(&b, "(deny file-read* file-write* (subpath %q))\n", p)
	}
	return b.String()
}

// SandboxExecArgs builds the sandbox-exec argv for a child command.
// The profile is passed inline (-p): the jail definition is generated
// per run and never touches disk.
func SandboxExecArgs(profile string, cmd []string) []string {
	return append([]string{"-p", profile, "--"}, cmd...)
}

// SandboxExecJail builds the full jail for a child command: the
// profile denying the given paths and the sandbox-exec argv.
func SandboxExecJail(denyPaths, allowPaths []string, cmd []string) (profile string, argv []string) {
	profile = SandboxExecProfile(denyPaths, allowPaths)
	return profile, append([]string{"sandbox-exec"}, SandboxExecArgs(profile, cmd)...)
}

// ---------------------------------------------------------------------------
// docker / podman containers
// ---------------------------------------------------------------------------

// SandboxNetworkName is the name of the --internal container network
// golock creates for sandboxed children (created once, reused).
const SandboxNetworkName = "golock-sandbox"

// ContainerNetworkCreateArgs builds the network-create argv: an
// --internal network (no gateway, no external connectivity) plus a
// golock label so the network is recognisable.
func ContainerNetworkCreateArgs(backend SandboxBackend, name string) []string {
	return []string{
		"network", "create",
		"--internal",
		"--label", "golock.sandbox=1",
		name,
	}
}

// ContainerRunOptions configure the child container run.
type ContainerRunOptions struct {
	// Network is the --internal network the child attaches to.
	Network string
	// Image is the container image the child runs in (required).
	Image string
	// Name is the container name ("" = runtime-assigned).
	Name string
	// Workdir is the container working directory ("" = image default).
	Workdir string
	// Volumes are host:container bind mounts. The caller mounts the
	// child's project directory READ-ONLY (":ro"): an untrusted child
	// must not be able to rewrite the schema the daemon auto-reloads
	// (bug review 1 round 1).
	Volumes []string
	// Env are KEY=VALUE environment entries passed into the container.
	// NOTE: container users can inspect the container environment —
	// pass ONLY the placeholder surface + the proxy wiring, never the
	// parent's ambient environment and never secrets.
	Env []string
	// Cmd is the child command inside the container.
	Cmd []string
}

// ContainerRunArgs builds the container-run argv: --rm, the internal
// network, the bind mounts, the working directory and the env
// entries. No host networking is ever attached: the child's only
// egress is the --internal network (the forwarder bridges it to the
// exposed tunnel — see tunnel.go).
func ContainerRunArgs(backend SandboxBackend, opts ContainerRunOptions) []string {
	args := []string{"run", "--rm"}
	if opts.Name != "" {
		args = append(args, "--name", opts.Name)
	}
	if opts.Network != "" {
		args = append(args, "--network", opts.Network)
	}
	for _, v := range opts.Volumes {
		args = append(args, "-v", v)
	}
	if opts.Workdir != "" {
		args = append(args, "-w", opts.Workdir)
	}
	for _, e := range opts.Env {
		args = append(args, "-e", e)
	}
	// No secrets, no ambient env: container-isolation defaults.
	args = append(args, opts.Image)
	return append(args, opts.Cmd...)
}

// ProxyWiringEnvKeys are the child-environment keys the proxy wiring
// owns (upper + lower case plus the CA certificate and the run
// marker). A sandboxed container receives exactly these plus the
// resolved schema items — never the parent's ambient environment.
var ProxyWiringEnvKeys = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
	"NO_PROXY", "no_proxy",
	"GOLOCK_PROXY_CA_PEM", "__GOLOCK_RUN",
}

// SandboxChildEnv reduces a built child environment to what a
// sandboxed container may see: the proxy wiring keys plus the keys in
// allowed (the resolved schema items — the placeholder surface). The
// parent's ambient environment is NOT passed into the container
// (container inspect would expose it; the image brings its own base
// environment) and secrets never are (the child env only carries
// placeholders for sensitive items).
func SandboxChildEnv(childEnv []string, allowed map[string]bool) []string {
	var out []string
	for _, entry := range childEnv {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if slices.Contains(ProxyWiringEnvKeys, key) || allowed[key] {
			out = append(out, entry)
		}
	}
	return out
}

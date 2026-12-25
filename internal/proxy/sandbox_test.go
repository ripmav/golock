package proxy

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestSandboxExecProfileLoopbackOnlyEgress(t *testing.T) {
	t.Parallel()
	profile := SandboxExecProfile([]string{"/tmp/golock-state", "/Users/x/Library/Keychains"}, []string{"/project"})
	// Deny-default is the base: anything not explicitly allowed is
	// denied (the jail restricts egress by construction).
	if !strings.Contains(profile, "(deny default)") {
		t.Errorf("profile lacks (deny default):\n%s", profile)
	}
	// Every network-outbound rule must target a loopback address:
	// the jail is loopback-only egress (E11S4 acceptance).
	outbound := regexp.MustCompile(`(?m)^\(allow network-outbound.*$`)
	matches := outbound.FindAllString(profile, -1)
	if len(matches) == 0 {
		t.Fatalf("profile has no network-outbound allow rules:\n%s", profile)
	}
	// IP literals only (Seatbelt ip clauses take addresses, not
	// hostnames — the newer profile test asserts this strictly).
	allowed := regexp.MustCompile(`127\.0\.0\.1|::1`)
	for _, line := range matches {
		if !allowed.MatchString(line) {
			t.Errorf("network-outbound rule is not loopback-only: %s", line)
		}
	}
	// No broad outbound grant may exist (the deny-default base plus
	// loopback-only allows is the isolation).
	if strings.Contains(profile, "(allow network-outbound)") {
		t.Errorf("profile grants unrestricted network-outbound:\n%s", profile)
	}
}

func TestSandboxExecProfileDeniedPaths(t *testing.T) {
	t.Parallel()
	deny := []string{"/state/root", "/Users/x/Library/Keychains", "/home/x/.config/golock"}
	profile := SandboxExecProfile(deny, []string{"/project"})
	denyRe := regexp.MustCompile(`(?m)^\(deny file-read\* file-write\* \(subpath "(.*)"\)\)$`)
	matches := denyRe.FindAllStringSubmatch(profile, -1)
	if len(matches) != len(deny) {
		t.Fatalf("expected %d deny rules, got %d:\n%s", len(deny), len(matches), profile)
	}
	got := make([]string, 0, len(matches))
	for _, m := range matches {
		got = append(got, m[1])
	}
	for _, p := range deny {
		if !slices.Contains(got, p) {
			t.Errorf("deny rule for %q missing:\n%s", p, profile)
		}
	}
	// The deny rules must come AFTER the allow rules (they win under
	// either Seatbelt evaluation order).
	lastAllow := strings.LastIndex(profile, "(allow file-")
	firstDeny := strings.Index(profile, "(deny file-read* file-write*")
	if firstDeny == -1 || lastAllow > firstDeny {
		t.Errorf("deny rules must follow the allow rules (firstDeny=%d lastAllow=%d)", firstDeny, lastAllow)
	}
	// The allow-listed read paths and the system paths are present.
	for _, p := range append([]string{"/usr/lib", "/System"}, "/project") {
		if !strings.Contains(profile, `(subpath "`+p+`")`) {
			t.Errorf("allow rule for %q missing:\n%s", p, profile)
		}
	}
	// A denied path must never also be allowed.
	for _, p := range deny {
		if strings.Contains(profile, `(allow file-read*`) &&
			regexp.MustCompile(`\(allow file-read\*[^)]*`+regexp.QuoteMeta(p)).MatchString(profile) {
			t.Errorf("denied path %q is also allowed:\n%s", p, profile)
		}
	}
}

func TestSandboxExecJail(t *testing.T) {
	t.Parallel()
	profile, argv := SandboxExecJail([]string{"/state"}, nil, []string{"sh", "-c", "echo hi"})
	if argv[0] != "sandbox-exec" {
		t.Fatalf("argv[0] = %q, want sandbox-exec", argv[0])
	}
	if argv[1] != "-p" || argv[2] != profile {
		t.Errorf("argv does not carry the inline profile: %v", argv)
	}
	if !slices.Equal(argv[3:], []string{"--", "sh", "-c", "echo hi"}) {
		t.Errorf("child command not passed through: %v", argv)
	}
}

func TestContainerCommandConstruction(t *testing.T) {
	t.Parallel()
	create := ContainerNetworkCreateArgs(SandboxDocker, SandboxNetworkName)
	if !slices.Equal(create, []string{"network", "create", "--internal", "--label", "golock.sandbox=1", "golock-sandbox"}) {
		t.Errorf("network create argv = %v", create)
	}
	run := ContainerRunArgs(SandboxPodman, ContainerRunOptions{
		Network: SandboxNetworkName,
		Image:   "golock-child:latest",
		Workdir: "/project",
		Volumes: []string{"/host/project:/project"},
		Env:     []string{"HTTP_PROXY=http://127.0.0.1:1"},
		Cmd:     []string{"sh", "-c", "echo hi"},
	})
	want := []string{
		"run", "--rm", "--network", "golock-sandbox",
		"-v", "/host/project:/project",
		"-w", "/project",
		"-e", "HTTP_PROXY=http://127.0.0.1:1",
		"golock-child:latest",
		"sh", "-c", "echo hi",
	}
	if !slices.Equal(run, want) {
		t.Errorf("run argv =\n %v\nwant\n %v", run, want)
	}
	// No host networking is ever attached (the child's only egress is
	// the --internal network).
	for _, arg := range run {
		if arg == "host" {
			t.Errorf("container run attaches host networking: %v", run)
		}
	}
}

func TestSandboxChildEnvFilter(t *testing.T) {
	t.Parallel()
	childEnv := []string{
		"HTTP_PROXY=http://127.0.0.1:9",
		"http_proxy=http://127.0.0.1:9",
		"NO_PROXY=localhost",
		"GOLOCK_PROXY_CA_PEM=-----BEGIN",
		"__GOLOCK_RUN=1",
		"API_KEY=golock_placeholder_API_KEY_x",
		"HOME=/root",         // ambient: must NOT enter the container
		"PATH=/usr/bin",      // ambient: must NOT enter the container
		"AWS_SECRET=hunter2", // ambient secret: must NOT enter the container
	}
	allowed := map[string]bool{"API_KEY": true}
	got := SandboxChildEnv(childEnv, allowed)
	want := []string{
		"HTTP_PROXY=http://127.0.0.1:9",
		"http_proxy=http://127.0.0.1:9",
		"NO_PROXY=localhost",
		"GOLOCK_PROXY_CA_PEM=-----BEGIN",
		"__GOLOCK_RUN=1",
		"API_KEY=golock_placeholder_API_KEY_x",
	}
	if !slices.Equal(got, want) {
		t.Errorf("SandboxChildEnv =\n %v\nwant\n %v", got, want)
	}
}

func TestReportSandboxAvailabilityMissingBackend(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("availability probing uses PATH semantics of unix shells")
	}
	empty := t.TempDir()
	t.Setenv("PATH", empty)
	report := ReportSandboxAvailability(context.Background())
	if len(report) != 3 {
		t.Fatalf("report length = %d, want 3", len(report))
	}
	byBackend := map[SandboxBackend]SandboxStatus{}
	for _, st := range report {
		byBackend[st.Backend] = st
	}
	// Every backend must be REPORTED (never assumed).
	for _, b := range []SandboxBackend{SandboxSandboxExec, SandboxDocker, SandboxPodman} {
		st, ok := byBackend[b]
		if !ok {
			t.Fatalf("backend %s missing from the report", b)
		}
		if st.Available {
			t.Errorf("backend %s reported available with an empty PATH", b)
		}
		if st.Detail == "" {
			t.Errorf("backend %s reported without a detail reason", b)
		}
	}
	if runtime.GOOS != "darwin" {
		if st := byBackend[SandboxSandboxExec]; !strings.Contains(st.Detail, "macOS-only") {
			t.Errorf("sandbox-exec detail = %q, want the macOS-only note", st.Detail)
		}
	}
	// The rendered report mentions every backend.
	rendered := FormatSandboxReport(report)
	for _, b := range []SandboxBackend{SandboxSandboxExec, SandboxDocker, SandboxPodman} {
		if !strings.Contains(rendered, string(b)) {
			t.Errorf("report text lacks %s:\n%s", b, rendered)
		}
	}
}

func TestResolveSandboxRefusesUnavailable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("availability probing uses PATH semantics of unix shells")
	}
	empty := t.TempDir()
	t.Setenv("PATH", empty)
	ctx := context.Background()
	// A missing container backend is a CLEAR error (availability is
	// reported, never assumed; never a silent unsandboxed run).
	_, report, err := ResolveSandbox(ctx, "docker")
	if err == nil {
		t.Fatal("ResolveSandbox(docker) succeeded with docker missing")
	}
	if !strings.Contains(err.Error(), "unavailable") {
		t.Errorf("error does not report unavailability: %v", err)
	}
	if len(report) != 3 {
		t.Errorf("error carries no availability report (%d entries)", len(report))
	}
	// Unknown backends are refused.
	if _, _, err := ResolveSandbox(ctx, "smolvm"); err == nil {
		t.Error("ResolveSandbox(smolvm) succeeded; want unknown-backend error")
	}
	// auto: macOS resolves to the sandbox-exec jail; elsewhere it is
	// a clear error pointing at the container backends.
	_, _, err = ResolveSandbox(ctx, SandboxAuto)
	if runtime.GOOS != "darwin" {
		if err == nil {
			t.Fatal("ResolveSandbox(auto) succeeded off macOS")
		}
		if !strings.Contains(err.Error(), "macOS-only") {
			t.Errorf("auto error lacks the platform note: %v", err)
		}
	}
}

func TestResolveSandboxFakeBackendAvailable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("availability probing uses PATH semantics of unix shells")
	}
	bin := t.TempDir()
	fake := filepath.Join(bin, "podman")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho 'podman version 5.0.0-fake'\n"), 0o755); err != nil {
		t.Fatalf("write fake podman: %v", err)
	}
	t.Setenv("PATH", bin)
	backend, report, err := ResolveSandbox(context.Background(), "podman")
	if err != nil {
		t.Fatalf("ResolveSandbox(podman) with a fake podman on PATH: %v", err)
	}
	if backend != SandboxPodman {
		t.Errorf("backend = %q, want podman", backend)
	}
	for _, st := range report {
		if st.Backend == SandboxPodman && (!st.Available || !strings.Contains(st.Detail, "5.0.0-fake")) {
			t.Errorf("podman status = %+v, want available with the fake version", st)
		}
	}
}

func TestParseSandboxBackend(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"sandbox-exec", "docker", "podman"} {
		if _, err := ParseSandboxBackend(in); err != nil {
			t.Errorf("ParseSandboxBackend(%q): %v", in, err)
		}
	}
	if _, err := ParseSandboxBackend("firejail"); err == nil {
		t.Error("ParseSandboxBackend(firejail) succeeded; want error")
	}
}

// TestSandboxExecProfileToolchainReadsAndIPOnlyFilters covers bug
// review 1 round 1: (a) the common toolchain prefixes (/usr/local,
// /opt/homebrew — Homebrew node/python/go) must be read-allowed or
// the jail denies the toolchain binaries and their dylibs; (b) the
// network ip filters carry IP LITERALS ONLY — Seatbelt's ip clause
// parses addresses, not hostnames, and a "localhost" filter risks the
// whole profile being refused at load (which would break the macOS
// backend on every run).
func TestSandboxExecProfileToolchainReadsAndIPOnlyFilters(t *testing.T) {
	t.Parallel()
	profile := SandboxExecProfile(nil, nil)
	for _, p := range []string{"/usr/local", "/opt/homebrew"} {
		if !strings.Contains(profile, `(subpath "`+p+`")`) {
			t.Errorf("profile lacks the toolchain read path %q:\n%s", p, profile)
		}
	}
	if strings.Contains(profile, "localhost") {
		t.Errorf("profile references the hostname localhost in a network filter (Seatbelt ip clauses take IP literals):\n%s", profile)
	}
	for _, lit := range []string{`(remote ip "127.0.0.1:*")`, `(remote ip "::1:*")`, `(local ip "127.0.0.1:*")`, `(local ip "::1:*")`} {
		if !strings.Contains(profile, lit) {
			t.Errorf("profile lacks the loopback filter %s:\n%s", lit, profile)
		}
	}
}

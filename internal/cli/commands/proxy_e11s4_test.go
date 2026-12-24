package commands

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/proxy"
	"github.com/ripmav/golock/internal/resolve"
)

// e11s4Fixture is a minimal schema fixture for the E11S4 tests.
const e11s4Fixture = `# golock E11S4 fixture
# @sensitive
# @proxy={domain="api.example.com"}
E11S4_API_KEY=hunter2e11s4
`

// e11s4Paths returns the fixture dir + a state dir for the tests.
func e11s4Paths(t *testing.T) (dir, stateDir string) {
	t.Helper()
	dir = fixtureDir(t, e11s4Fixture)
	stateDir = filepath.Join(t.TempDir(), "state")
	return dir, stateDir
}

// issueToken issues the data-plane token for dir/stateDir via the CLI
// and returns the token.
func issueToken(t *testing.T, dir, stateDir string) string {
	t.Helper()
	code, stdout, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "token", "issue", "--path", dir, "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("token issue: exit %d, stderr: %s", code, stderr)
	}
	re := regexp.MustCompile(`data-plane token: ([0-9a-f]+)`)
	m := re.FindStringSubmatch(stdout)
	if m == nil {
		t.Fatalf("token issue output lacks the token: %s", stdout)
	}
	return m[1]
}

func TestProxyTokenIssueAndShow(t *testing.T) {
	t.Parallel()
	dir, stateDir := e11s4Paths(t)
	token := issueToken(t, dir, stateDir)
	if _, err := hex.DecodeString(token); err != nil || len(token) != 64 {
		t.Errorf("token %q is not 32 hex bytes", token)
	}
	// The token file is 0600 (the token is a secret).
	store, err := proxy.NewSessionStore(stateDir, dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	st, err := os.Stat(store.DataPlaneTokenFile())
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("token file mode = %o, want 600", perm)
	}
	// Issuing again refuses to rotate silently.
	code, _, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "token", "issue", "--path", dir, "--state-dir", stateDir)
	if code == 0 {
		t.Error("second token issue succeeded; want refusal")
	}
	if !strings.Contains(stderr, "already exists") {
		t.Errorf("second issue stderr lacks the refusal: %s", stderr)
	}
	// Show inspects the token.
	var showStdout string
	code, showStdout, stderr = runProxyCLI(t, nil, nil, nil,
		"proxy", "token", "show", "--path", dir, "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("token show: exit %d, stderr: %s", code, stderr)
	}
	if strings.TrimSpace(showStdout) != token {
		t.Errorf("token show = %q, want %q", strings.TrimSpace(showStdout), token)
	}
	// Show without a token is a clear error.
	code, _, stderr = runProxyCLI(t, nil, nil, nil,
		"proxy", "token", "show", "--path", dir, "--state-dir", filepath.Join(t.TempDir(), "other"))
	if code == 0 || !strings.Contains(stderr, "proxy token issue") {
		t.Errorf("token show without a token: exit %d, stderr: %s", code, stderr)
	}
}

// TestProxyTokenNeverInStatusOrChildEnv is the E11S4 leak test: the
// data-plane token never appears in `proxy status` output and never
// reaches a child environment — even an AMBIENT
// GOLOCK_PROXY_TUNNEL_TOKEN is stripped from the child env.
func TestProxyTokenNeverInStatusOrChildEnv(t *testing.T) {
	// NOT parallel: t.Setenv (the ambient-token leak guard).
	dir, stateDir := e11s4Paths(t)
	token := issueToken(t, dir, stateDir)
	// Status: the token never appears (the tunnel address would be
	// reported, never the token).
	code, stdout, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "status", "--path", dir, "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("status: exit %d, stderr: %s", code, stderr)
	}
	if strings.Contains(stdout, token) {
		t.Errorf("status output leaks the data-plane token")
	}
	// Child env: an ambient tunnel token is stripped, and the issued
	// token never travels to the child.
	t.Setenv(proxy.TunnelTokenEnvVar, "ambient-token-must-not-leak")
	code, stdout, stderr = runProxyRunWith(t, dir, stateDir,
		[]string{"sh", "-c", fmt.Sprintf(`echo "TUNNEL=[$%s]"; echo "COUNT=$(env | grep -c '%s' || true)"`, proxy.TunnelTokenEnvVar, token)})
	if code != 0 {
		t.Fatalf("run: exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "TUNNEL=[]") {
		t.Errorf("ambient tunnel token reached the child: %s", stdout)
	}
	if !strings.Contains(stdout, "COUNT=0") {
		t.Errorf("issued token appears in the child env: %s", stdout)
	}
	if strings.Contains(stdout, token) {
		t.Errorf("child env leaks the data-plane token: %s", stdout)
	}
}

func TestProxyRunSandboxUnavailableReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("availability probing uses PATH semantics of unix shells")
	}
	dir, stateDir := e11s4Paths(t)
	empty := t.TempDir()
	t.Setenv("PATH", empty)
	// A missing backend is a CLEAR error with the availability
	// report — never a silent unsandboxed run.
	code, stdout, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "run", "--sandbox=docker", "--path", dir, "--state-dir", stateDir,
		"--", "sh", "-c", "echo should-not-run")
	if code == 0 {
		t.Fatal("--sandbox=docker with docker missing succeeded; want a clear error")
	}
	if !strings.Contains(stderr, "unavailable") {
		t.Errorf("stderr lacks the unavailability report: %s", stderr)
	}
	if !strings.Contains(stderr, "sandbox-exec") || !strings.Contains(stderr, "podman") {
		t.Errorf("stderr lacks the full availability report: %s", stderr)
	}
	if strings.Contains(stdout, "should-not-run") {
		t.Errorf("the child ran despite the unavailable sandbox: %s", stdout)
	}
	// Unknown backends are refused.
	code, _, stderr = runProxyCLI(t, nil, nil, nil,
		"proxy", "run", "--sandbox=smolvm", "--path", dir, "--state-dir", stateDir,
		"--", "sh", "-c", "echo should-not-run")
	if code == 0 || !strings.Contains(stderr, "unknown sandbox backend") {
		t.Errorf("--sandbox=smolvm: exit %d, stderr: %s", code, stderr)
	}
	// auto off macOS: the platform gate is reported (macOS resolves
	// to the sandbox-exec jail).
	if runtime.GOOS != "darwin" {
		code, _, stderr = runProxyCLI(t, nil, nil, nil,
			"proxy", "run", "--sandbox=auto", "--path", dir, "--state-dir", stateDir,
			"--", "sh", "-c", "echo should-not-run")
		if code == 0 || !strings.Contains(stderr, "macOS-only") {
			t.Errorf("--sandbox=auto off macOS: exit %d, stderr: %s", code, stderr)
		}
	}
}

func TestProxyRunSandboxDockerRequiresImage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("availability probing uses PATH semantics of unix shells")
	}
	dir, stateDir := e11s4Paths(t)
	bin := t.TempDir()
	fake := filepath.Join(bin, "docker")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho 'Docker version 99.0.0-fake'\n"), 0o755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}
	t.Setenv("PATH", bin)
	// The container backends require an image (the child runs IN the
	// container; there is no implicit image).
	code, _, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "run", "--sandbox=docker", "--path", dir, "--state-dir", stateDir,
		"--", "sh", "-c", "echo should-not-run")
	if code == 0 || !strings.Contains(stderr, "--sandbox-image") {
		t.Errorf("--sandbox=docker without an image: exit %d, stderr: %s", code, stderr)
	}
}

func TestProxyTunnelRequiresToken(t *testing.T) {
	t.Parallel()
	// The forwarder refuses without a data-plane token (the error
	// points at the env var / stdin / issue paths).
	code, _, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "tunnel", "--server", "ws://127.0.0.1:1/tunnel")
	if code == 0 || !strings.Contains(stderr, "data-plane token") {
		t.Errorf("tunnel without a token: exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, proxy.TunnelTokenEnvVar) {
		t.Errorf("tunnel error lacks the env var hint: %s", stderr)
	}
}

func TestProxyRunExposeRequiresToken(t *testing.T) {
	t.Parallel()
	dir, stateDir := e11s4Paths(t)
	code, _, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "run", "--expose", "--path", dir, "--state-dir", stateDir,
		"--", "sh", "-c", "echo should-not-matter")
	if code == 0 || !strings.Contains(stderr, "data-plane token") {
		t.Errorf("--expose without a token: exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "proxy token issue") {
		t.Errorf("--expose error lacks the issue hint: %s", stderr)
	}
}

func TestProxyRunExposeWithToken(t *testing.T) {
	t.Parallel()
	dir, stateDir := e11s4Paths(t)
	token := issueToken(t, dir, stateDir)
	code, stdout, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "run", "--expose", "--path", dir, "--state-dir", stateDir,
		"--", "sh", "-c", "echo child-done")
	if code != 0 {
		t.Fatalf("--expose run: exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "tunnel: exposed on ws://127.0.0.1:") {
		t.Errorf("run output lacks the tunnel address: %s", stdout)
	}
	if !strings.Contains(stdout, "child-done") {
		t.Errorf("child did not run: %s", stdout)
	}
	// The token is never printed by the run (the issue command is the
	// only print).
	if strings.Contains(stdout, token) || strings.Contains(stderr, token) {
		t.Errorf("run output leaks the data-plane token")
	}
}

func TestProxyRunPersistCA(t *testing.T) {
	t.Parallel()
	dir, stateDir := e11s4Paths(t)
	code, _, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "run", "--persist-ca", "--path", dir, "--state-dir", stateDir,
		"--", "sh", "-c", "echo done")
	if code != 0 {
		t.Fatalf("--persist-ca run: exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "persisted a NEW proxy CA") {
		t.Errorf("first run lacks the new-CA warning: %s", stderr)
	}
	// The CA bundle exists 0600 under the state root and parses.
	path := proxy.PersistentCAFile(stateDir)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat persistent CA: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("persistent CA mode = %o, want 600 (it carries the signing key)", perm)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read persistent CA: %v", err)
	}
	if _, err := proxy.LoadCAFromBundle(data); err != nil {
		t.Errorf("persistent CA does not parse: %v", err)
	}
	// Second run REUSES the persistent CA (stable trust across runs).
	code, _, stderr = runProxyCLI(t, nil, nil, nil,
		"proxy", "run", "--persist-ca", "--path", dir, "--state-dir", stateDir,
		"--", "sh", "-c", "echo done")
	if code != 0 {
		t.Fatalf("second --persist-ca run: exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "reusing the persisted proxy CA") {
		t.Errorf("second run lacks the reuse warning: %s", stderr)
	}
}

// TestDaemonExposeTunnel serves a daemon with the --expose tunnel and
// verifies: the coordinates carry the tunnel address (never the
// token), the endpoint refuses unauthenticated connections, and Stop
// closes the listener.
func TestDaemonExposeTunnel(t *testing.T) {
	t.Parallel()
	dir, stateDir := e11s4Paths(t)
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	policy, err := proxy.NewPolicy(cfg, nil)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	store, err := proxy.NewSessionStore(stateDir, dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	const token = "daemon-tunnel-token"
	d, err := proxy.StartDaemon(proxy.DaemonOptions{
		Store:       store,
		Policy:      policy,
		Secrets:     map[string]string{},
		TunnelAddr:  "127.0.0.1:0",
		TunnelToken: token,
	})
	if err != nil {
		t.Fatalf("StartDaemon: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- d.Serve() }()
	t.Cleanup(func() {
		_ = d.Stop()
		select {
		case err := <-serveErr:
			if err != nil {
				t.Errorf("daemon serve: %v", err)
			}
		case <-time.After(5 * time.Second):
		}
	})
	// Wait until the daemon is live.
	var info *proxy.DaemonInfo
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		info, err = store.LiveDaemon(t.Context())
		if err != nil {
			t.Fatalf("probe: %v", err)
		}
		if info != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if info == nil {
		t.Fatal("daemon did not become live")
	}
	if info.Tunnel == "" {
		t.Fatal("daemon coordinates lack the tunnel address")
	}
	if strings.Contains(info.Tunnel, token) {
		t.Errorf("daemon coordinates leak the token: %q", info.Tunnel)
	}
	base := "http://" + strings.TrimPrefix(info.Tunnel, "ws://")
	// Unauthenticated: refused before the upgrade.
	resp, err := http.Get(base)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
	// Right token, no upgrade: refused as a bad request.
	req, err := http.NewRequest(http.MethodGet, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	// Stop closes the tunnel listener.
	if err := d.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if _, err := http.Get(base); err == nil {
		t.Error("tunnel endpoint still answers after Stop")
	}
}

// fakeTunnelAccepter returns queued Accept errors (bug review 1 round
// 1 test double for the forwarder loop).
type fakeTunnelAccepter struct {
	errs []error
}

func (f *fakeTunnelAccepter) Accept() (net.Conn, error) {
	if len(f.errs) == 0 {
		return nil, net.ErrClosed
	}
	err := f.errs[0]
	f.errs = f.errs[1:]
	return nil, err
}

// TestServeTunnelForwarderSurvivesBridgeErrors is the bug review 1
// round 1 regression: one failed bridge dial (a transient host
// unavailability, one child's bad upgrade) must NOT kill the
// forwarder for every other child — the loop reports the error to
// stderr and keeps accepting; only a closed listener ends it.
func TestServeTunnelForwarderSurvivesBridgeErrors(t *testing.T) {
	t.Parallel()
	var stderr bytes.Buffer
	ln := &fakeTunnelAccepter{errs: []error{
		errors.New("dial tcp 10.0.0.9:53000: connection refused"),
		errors.New("proxy: websocket protocol violation: bad Sec-WebSocket-Accept"),
	}}
	serveTunnelForwarder(ln, &stderr)
	out := stderr.String()
	if !strings.Contains(out, "connection refused") {
		t.Errorf("stderr lacks the first bridge error: %s", out)
	}
	if !strings.Contains(out, "bad Sec-WebSocket-Accept") {
		t.Errorf("the loop died on the first bridge error (stderr lacks the second): %s", out)
	}
	if !strings.Contains(out, "forwarder keeps accepting") {
		t.Errorf("stderr lacks the keep-going note: %s", out)
	}
}

// TestSandboxJailPathsDenyStateRootUnconditionally is the bug review
// 1 round 1 regression: the state root must be denied even when a
// store exists — the root also carries ca-persistent.pem OUTSIDE the
// per-directory state dir, and under a write-allowed root (e.g. /tmp)
// a jailed child could otherwise overwrite the persistent CA bundle.
func TestSandboxJailPathsDenyStateRootUnconditionally(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "state")
	st, err := proxy.NewSessionStore(root, filepath.Join(t.TempDir(), "proj"))
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	deny, allow := sandboxJailPaths(st, root, "/work/proj")
	if !slices.Contains(deny, root) {
		t.Errorf("state root %q not denied with a store present (deny=%v)", root, deny)
	}
	if !slices.Contains(deny, st.StateDir()) {
		t.Errorf("per-directory state dir not denied (deny=%v)", deny)
	}
	if !slices.Contains(allow, "/work/proj") {
		t.Errorf("project dir not read-allowed (allow=%v)", allow)
	}
	// Without a store: the state root is still denied.
	deny2, _ := sandboxJailPaths(nil, root, "/work/proj")
	if !slices.Contains(deny2, root) {
		t.Errorf("state root %q not denied without a store (deny=%v)", root, deny2)
	}
}

// TestSandboxProjectVolumeReadOnly is the bug review 1 round 1
// regression: the container backend must mount the project directory
// READ-ONLY — an untrusted child must not be able to rewrite the
// schema and ride the daemon's auto-reload into policy control.
func TestSandboxProjectVolumeReadOnly(t *testing.T) {
	t.Parallel()
	got := sandboxProjectVolume("/work/proj")
	if got != "/work/proj:/work/proj:ro" {
		t.Errorf("project volume = %q, want the :ro bind mount", got)
	}
}

// TestProxyTunnelRefusesTokenFlag is the bug review 1 round 1
// regression: the --token flag is GONE (the token is env/stdin-only —
// argv is visible in the process list and readable by a sandbox-exec
// child); passing it must fail as an unknown flag, never run.
func TestProxyTunnelRefusesTokenFlag(t *testing.T) {
	t.Parallel()
	code, _, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "tunnel", "--server", "ws://127.0.0.1:1/tunnel", "--token", "deadbeef")
	if code == 0 {
		t.Error("proxy tunnel --token succeeded; the flag must be gone (env/stdin only)")
	}
	if !strings.Contains(stderr, "token") {
		t.Errorf("stderr does not mention the rejected flag: %s", stderr)
	}
}

// TestProxyRunExposeNonLoopbackWarns is the bug review 1 round 1
// regression: a non-loopback --expose-addr serves the bearer token in
// cleartext — the run must warn (a TLS terminator is required).
func TestProxyRunExposeNonLoopbackWarns(t *testing.T) {
	t.Parallel()
	dir, stateDir := e11s4Paths(t)
	issueToken(t, dir, stateDir)
	code, _, stderr := runProxyCLI(t, nil, nil, nil,
		"proxy", "run", "--expose", "--expose-addr", "0.0.0.0:0",
		"--path", dir, "--state-dir", stateDir,
		"--", "sh", "-c", "echo child-done")
	if code != 0 {
		t.Fatalf("--expose --expose-addr 0.0.0.0:0 run: exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "NOT loopback") || !strings.Contains(stderr, "cleartext") {
		t.Errorf("non-loopback --expose-addr lacks the cleartext-token warning: %s", stderr)
	}
	// The default loopback bind must NOT warn (no false alarm).
	code, _, stderr = runProxyCLI(t, nil, nil, nil,
		"proxy", "run", "--expose", "--path", dir, "--state-dir", stateDir,
		"--", "sh", "-c", "echo child-done")
	if code != 0 {
		t.Fatalf("loopback --expose run: exit %d, stderr: %s", code, stderr)
	}
	if strings.Contains(stderr, "NOT loopback") {
		t.Errorf("loopback --expose warned spuriously: %s", stderr)
	}
}

// TestBuildChildEnvDropsSensitiveWithoutPlaceholder is the bug review
// 1 round 1 defense-in-depth check (question b): NewPolicy guarantees
// a non-empty placeholder for every sensitive item (an empty
// @placeholder is a parse error; the generic fallback always yields
// one), so the sensitive-without-placeholder branch of buildChildEnv
// is unreachable from a compiled policy — but if a future path ever
// produces one, the child env must DROP the item (fail closed), never
// carry the real value.
func TestBuildChildEnvDropsSensitiveWithoutPlaceholder(t *testing.T) {
	t.Parallel()
	res := resolve.Result{"API_KEY": "real-secret-value", "PUBLIC": "public-value"}
	decide := func(key string) (envspec.ProxyMode, bool, bool, string) {
		switch key {
		case "API_KEY":
			return envspec.ProxyModeNone, true, false, "" // sensitive, NO placeholder (unreachable from NewPolicy)
		default:
			return envspec.ProxyModeNone, false, false, ""
		}
	}
	env := buildChildEnv(res, decide, "http://127.0.0.1:1", nil)
	for _, entry := range env {
		if strings.HasPrefix(entry, "API_KEY=") {
			t.Errorf("buildChildEnv leaked a sensitive item without a placeholder: %q", entry)
		}
	}
	if !slices.Contains(env, "PUBLIC=public-value") {
		t.Error("non-sensitive item missing from the child env")
	}
}

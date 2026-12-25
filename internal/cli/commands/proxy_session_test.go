package commands

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/proxy"
)

// fixtureDir writes the fixture into a temp dir and returns it.
func fixtureDir(t *testing.T, fixture string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return dir
}

// runProxyCLI executes the proxy command group with injected terminal
// detection (coarse redaction gate + real-terminal reload gate) and
// signal delivery.
func runProxyCLI(t *testing.T, isTTY func(io.Writer) bool, humanTTY func(io.Writer) bool, sighup func(pid int) error, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	if isTTY == nil {
		isTTY = defaultIsTTY
	}
	if humanTTY == nil {
		humanTTY = humanTerminal
	}
	if sighup == nil {
		sighup = sendSIGHUP
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newProxyCommand(&outBuf, &errBuf, isTTY, humanTTY, sighup))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// runProxyRunWith runs `proxy run` against an explicit dir/state-dir
// (the fixture helper uses its own temp dirs).
func runProxyRunWith(t *testing.T, dir, stateDir string, cmd []string) (code int, stdout, stderr string) {
	t.Helper()
	args := append([]string{"proxy", "run", "--path", dir, "--state-dir", stateDir}, "--")
	args = append(args, cmd...)
	return runProxyCLI(t, nil, nil, nil, args...)
}

// startFixtureDaemon starts an in-process daemon for the fixture dir
// and waits until it is live.
func startFixtureDaemon(t *testing.T, dir, stateDir string) (*proxy.SessionStore, *proxy.Daemon) {
	t.Helper()
	store, err := proxy.NewSessionStore(stateDir, dir)
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	policy, err := proxy.NewPolicy(cfg, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	d, err := proxy.StartDaemon(proxy.DaemonOptions{
		Store:      store,
		Policy:     policy,
		PublicHost: func(string) bool { return true },
	})
	if err != nil {
		t.Fatalf("StartDaemon: %v", err)
	}
	go func() { _ = d.Serve() }()
	t.Cleanup(func() { _ = d.Stop() })
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		info, err := store.LiveDaemon(t.Context())
		if err != nil {
			t.Fatalf("LiveDaemon: %v", err)
		}
		if info != nil {
			return store, d
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("daemon never became live")
	return nil, nil
}

func TestProxyRunCreatesSessionAndAudit(t *testing.T) {
	t.Parallel()
	dir := fixtureDir(t, proxyFixture)
	stateDir := filepath.Join(t.TempDir(), "state")
	code, _, stderr := runProxyRunWith(t, dir, stateDir, []string{"sh", "-c", "true"})
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	store, err := proxy.NewSessionStore(stateDir, dir)
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	sess, err := store.LoadSession()
	if err != nil {
		t.Fatalf("no session record: %v", err)
	}
	if sess.ID == "" || sess.Fingerprint == "" {
		t.Errorf("session record incomplete: %+v", sess)
	}
	if sess.EndedAt.IsZero() {
		t.Error("session not ended after the run")
	}
	data, err := os.ReadFile(store.AuditFile())
	if err != nil {
		t.Fatalf("no audit log: %v", err)
	}
	log := string(data)
	if !strings.Contains(log, proxy.AuditSessionStart) || !strings.Contains(log, proxy.AuditSessionEnd) {
		t.Errorf("audit log lacks session lifecycle:\n%s", log)
	}
	if strings.Contains(log, "hunter2proxy") {
		t.Errorf("audit log leaks the secret:\n%s", log)
	}
}

func TestProxyRunAttachesToDaemon(t *testing.T) {
	t.Parallel()
	dir := fixtureDir(t, proxyFixture)
	stateDir := filepath.Join(t.TempDir(), "state")
	store, _ := startFixtureDaemon(t, dir, stateDir)
	info, err := store.LiveDaemon(t.Context())
	if err != nil || info == nil {
		t.Fatalf("daemon not live: %v", err)
	}
	daemonURL := "http://" + info.Host + ":" + itoaPort(info.Port)
	sess, err := store.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	wantPlaceholder := sess.Items["PROXY_API_KEY"].Placeholder

	// The child attaches: it gets the DAEMON's proxy URL and CA, and
	// the daemon's placeholder surface — no second proxy starts.
	code, stdout, stderr := runProxyRunWith(t, dir, stateDir,
		[]string{"sh", "-c", `echo "PROXY=$HTTP_PROXY"; echo "KEY=$PROXY_API_KEY"; echo "CA=$(echo "$GOLOCK_PROXY_CA_PEM" | head -1)"`})
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "PROXY="+daemonURL) {
		t.Errorf("child not attached to the daemon (want %s):\n%s", daemonURL, stdout)
	}
	if !strings.Contains(stdout, "KEY="+wantPlaceholder) {
		t.Errorf("child placeholder does not match the daemon session (want %s):\n%s", wantPlaceholder, stdout)
	}
	if !strings.Contains(stdout, "CA=-----BEGIN CERTIFICATE-----") {
		t.Errorf("daemon CA not wired:\n%s", stdout)
	}
	if strings.Contains(stdout, "hunter2proxy") {
		t.Errorf("child saw the secret:\n%s", stdout)
	}
}

// TestProxyRunAttachRefusedOnSchemaDrift pins the HIGH-severity fix:
// a schema edit AFTER the daemon started changes the fingerprint, and
// the daemon's session record never learns the new items (hot reload
// refuses fingerprint drift). Attaching would derive the child surface
// from the stale record and hand the child the REAL value of the new
// item (the attach decision used to run BEFORE the policy was compiled,
// with no fingerprint check); the run must refuse the attach and
// continue inline (fresh policy → placeholder for the new item).
func TestProxyRunAttachRefusedOnSchemaDrift(t *testing.T) {
	t.Parallel()
	dir := fixtureDir(t, proxyFixture)
	stateDir := filepath.Join(t.TempDir(), "state")
	store, _ := startFixtureDaemon(t, dir, stateDir)
	info, err := store.LiveDaemon(t.Context())
	if err != nil || info == nil {
		t.Fatalf("daemon not live: %v", err)
	}
	daemonURL := "http://" + info.Host + ":" + itoaPort(info.Port)

	// Schema drift: a NEW sensitive item after the daemon started.
	drift := proxyFixture + "\n# @sensitive\nPROXY_NEW_KEY=sk-drift-secret\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(drift), 0o644); err != nil {
		t.Fatalf("write drifted fixture: %v", err)
	}

	code, stdout, stderr := runProxyRunWith(t, dir, stateDir,
		[]string{"sh", "-c", `echo "PROXY=$HTTP_PROXY"; echo "NEW=$PROXY_NEW_KEY"`})
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if strings.Contains(stdout, "sk-drift-secret") {
		t.Errorf("schema-drifted attach leaked the new item's secret:\n%s", stdout)
	}
	if strings.Contains(stdout, "PROXY="+daemonURL) {
		t.Errorf("child attached to the drifted daemon despite the fingerprint mismatch:\n%s", stdout)
	}
	// The inline fallback: the new item carries its generic placeholder
	// (fresh policy), and the drift warning is surfaced.
	if !strings.Contains(stdout, "NEW="+proxy.PlaceholderPrefix+"PROXY_NEW_KEY_") {
		t.Errorf("new item not placeholdered by the inline run:\n%s", stdout)
	}
	if !strings.Contains(stderr, "drift") {
		t.Errorf("drift warning missing:\n%s", stderr)
	}
}

// TestProxyRunInlineFallbackKeepsDaemonSessionRecord pins the fix: a
// schema edit under a LIVE daemon makes run #1 refuse the attach and
// run inline — the inline fallback must NOT overwrite the daemon's
// session.json (different ID, different run suffix) nor end it.
// Otherwise run #2 would load the overwritten record, pass the drift
// check and silently attach to the daemon with placeholder suffixes
// the daemon's old policy cannot substitute.
func TestProxyRunInlineFallbackKeepsDaemonSessionRecord(t *testing.T) {
	t.Parallel()
	dir := fixtureDir(t, proxyFixture)
	stateDir := filepath.Join(t.TempDir(), "state")
	store, _ := startFixtureDaemon(t, dir, stateDir)
	info, err := store.LiveDaemon(t.Context())
	if err != nil || info == nil {
		t.Fatalf("daemon not live: %v", err)
	}
	daemonURL := "http://" + info.Host + ":" + itoaPort(info.Port)
	sessBefore, err := store.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}

	// Schema drift under the live daemon: run #1 refuses the attach
	// and runs inline.
	drift := proxyFixture + "\n# @sensitive\nPROXY_NEW_KEY=sk-drift-secret\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(drift), 0o644); err != nil {
		t.Fatalf("write drifted fixture: %v", err)
	}
	if code, _, stderr := runProxyRunWith(t, dir, stateDir, []string{"sh", "-c", "true"}); code != 0 {
		t.Fatalf("run #1: %d, %s", code, stderr)
	}
	// The daemon's session record survived the inline fallback: same
	// ID, not ended.
	sessAfter, err := store.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession after run #1: %v", err)
	}
	if sessAfter.ID != sessBefore.ID || sessAfter.ID != info.SessionID {
		t.Errorf("inline fallback overwrote the daemon's session record: %s != %s (daemon %s)",
			sessAfter.ID, sessBefore.ID, info.SessionID)
	}
	if !sessAfter.EndedAt.IsZero() {
		t.Error("inline fallback ended the daemon's session record")
	}

	// Run #2 (schema still drifted): it must NOT silently attach to
	// the daemon — the record still describes the pre-drift schema,
	// so the drift gate refuses the attach again, WITH a warning.
	code, stdout, stderr := runProxyRunWith(t, dir, stateDir,
		[]string{"sh", "-c", `echo "PROXY=$HTTP_PROXY"`})
	if code != 0 {
		t.Fatalf("run #2: %d, %s", code, stderr)
	}
	if strings.Contains(stdout, "PROXY="+daemonURL) {
		t.Errorf("run #2 silently attached to the daemon through a stale record:\n%s", stdout)
	}
	if !strings.Contains(stderr, "drift") {
		t.Errorf("run #2 lacks the drift warning:\n%s", stderr)
	}
}

func TestProxyReloadAgentRefusedAndLogged(t *testing.T) {
	t.Parallel()
	dir := fixtureDir(t, proxyFixture)
	stateDir := filepath.Join(t.TempDir(), "state")
	// A run first, so a session record + audit log exist.
	if code, _, stderr := runProxyRunWith(t, dir, stateDir, []string{"sh", "-c", "true"}); code != 0 {
		t.Fatalf("setup run: %d, %s", code, stderr)
	}
	// Agent context (no terminal): the reload is refused...
	code, _, stderr := runProxyCLI(t, func(io.Writer) bool { return false }, func(io.Writer) bool { return false }, func(int) error {
		t.Error("an agent reload must never signal the daemon")
		return nil
	}, "proxy", "reload", "--path", dir, "--state-dir", stateDir)
	if code == 0 {
		t.Error("agent reload accepted")
	}
	if !strings.Contains(stderr, "not a human terminal") {
		t.Errorf("stderr = %q", stderr)
	}
	// ...and the refusal is logged.
	store, err := proxy.NewSessionStore(stateDir, dir)
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	data, err := os.ReadFile(store.AuditFile())
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(data), proxy.AuditReloadRefused) {
		t.Errorf("refusal not logged:\n%s", data)
	}
	if strings.Contains(string(data), "hunter2proxy") {
		t.Errorf("audit log leaks the secret:\n%s", data)
	}
}

func TestProxyReloadHumanTerminalSignalsDaemon(t *testing.T) {
	t.Parallel()
	dir := fixtureDir(t, proxyFixture)
	stateDir := filepath.Join(t.TempDir(), "state")
	store, _ := startFixtureDaemon(t, dir, stateDir)
	var signalled int
	code, stdout, stderr := runProxyCLI(t, func(io.Writer) bool { return true }, func(io.Writer) bool { return true }, func(pid int) error {
		signalled = pid
		return nil
	}, "proxy", "reload", "--path", dir, "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if signalled != os.Getpid() {
		t.Errorf("signalled pid = %d, want the in-process daemon pid %d", signalled, os.Getpid())
	}
	if !strings.Contains(stdout, "reload signal sent") {
		t.Errorf("stdout = %q", stdout)
	}
	info, err := store.LiveDaemon(t.Context())
	if err != nil || info == nil {
		t.Errorf("daemon lost during reload: %v", err)
	}
}

// TestProxyReloadRefusesDevNullStdin pins the fix: the RELOAD gate is
// a real terminal check — /dev/null stdin (the agent context under
// systemd, nohup and CI) is refused and logged even though the coarse
// char-device approximation (defaultIsTTY) would pass it.
//
// NOT t.Parallel(): the test mutates the global os.Stdin, which must
// not race with concurrently running tests.
func TestProxyReloadRefusesDevNullStdin(t *testing.T) {
	dir := fixtureDir(t, proxyFixture)
	stateDir := filepath.Join(t.TempDir(), "state")
	// A run first, so a session record + audit log exist.
	if code, _, stderr := runProxyRunWith(t, dir, stateDir, []string{"sh", "-c", "true"}); code != 0 {
		t.Fatalf("setup run: %d, %s", code, stderr)
	}
	// /dev/null is a character device: the coarse check passes it.
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	t.Cleanup(func() { _ = devNull.Close() })
	if !defaultIsTTY(devNull) {
		t.Skip("this platform classifies /dev/null as a non-terminal; the gate is trivially satisfied")
	}
	saved := os.Stdin
	os.Stdin = devNull
	t.Cleanup(func() { os.Stdin = saved })
	signalled := false
	code, _, stderr := runProxyCLI(t, nil, humanTerminal, func(int) error {
		signalled = true
		return nil
	}, "proxy", "reload", "--path", dir, "--state-dir", stateDir)
	if code == 0 {
		t.Error("reload from /dev/null stdin accepted")
	}
	if signalled {
		t.Error("the daemon was signalled despite the /dev/null stdin")
	}
	if !strings.Contains(stderr, "not a human terminal") {
		t.Errorf("stderr = %q", stderr)
	}
	// The refusal is logged.
	store, err := proxy.NewSessionStore(stateDir, dir)
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	data, err := os.ReadFile(store.AuditFile())
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(data), proxy.AuditReloadRefused) {
		t.Errorf("refusal not logged:\n%s", data)
	}
}

func TestProxyGrantLifecycle(t *testing.T) {
	t.Parallel()
	// A fixture whose rule carries approval with maxDuration=10m.
	fixture := `# golock E11S2 grant fixture
# @sensitive
# @proxy={domain="api.example.com", approval={each="host", maxDuration="10m"}}
PROXY_API_KEY=hunter2proxy
`
	dir := fixtureDir(t, fixture)
	stateDir := filepath.Join(t.TempDir(), "state")
	// The rule ID: compile the policy like the CLI does.
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	policy, err := proxy.NewPolicy(cfg, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	ruleID := policy.Rules()[0].ID
	// A session ID for the session-lifetime grant.
	sessionID := "sess-grant-test"

	// grant add (session lifetime, explicit session).
	code, stdout, stderr := runProxyCLI(t, nil, nil, nil, "proxy", "grant", "add",
		"--path", dir, "--state-dir", stateDir,
		"--rule", ruleID, "--host", "api.example.com", "--lifetime", "session", "--session", sessionID)
	if code != 0 {
		t.Fatalf("grant add: %d, %s", code, stderr)
	}
	if !strings.Contains(stdout, "grant created") {
		t.Errorf("stdout = %q", stdout)
	}
	// grant list shows it.
	code, stdout, stderr = runProxyCLI(t, nil, nil, nil, "proxy", "grant", "list", "--path", dir, "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("grant list: %d, %s", code, stderr)
	}
	if !strings.Contains(stdout, ruleID) || !strings.Contains(stdout, "session") {
		t.Errorf("grant list lacks the grant:\n%s", stdout)
	}
	// grant add (duration lifetime) is CAPPED by the schema maxDuration.
	code, _, stderr = runProxyCLI(t, nil, nil, nil, "proxy", "grant", "add",
		"--path", dir, "--state-dir", stateDir,
		"--rule", ruleID, "--host", "api.example.com", "--lifetime", "duration", "--duration", "1h")
	if code != 0 {
		t.Fatalf("duration grant add: %d, %s", code, stderr)
	}
	store, err := proxy.NewSessionStore(stateDir, dir)
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	gs, err := proxy.NewGrantStore(store.GrantsFile())
	if err != nil {
		t.Fatalf("reopen grant store: %v", err)
	}
	var durationGrant *proxy.Grant
	for _, g := range gs.List() {
		if g.Lifetime == proxy.ApprovalDuration {
			durationGrant = &g
		}
	}
	if durationGrant == nil {
		t.Fatal("duration grant not persisted")
	}
	if limit := time.Now().Add(10 * time.Minute); durationGrant.ExpiresAt.After(limit.Add(time.Minute)) {
		t.Errorf("duration grant %v exceeds the maxDuration cap", durationGrant.ExpiresAt)
	}
	// grant revoke.
	key := durationGrant.Key
	code, _, stderr = runProxyCLI(t, nil, nil, nil, "proxy", "grant", "revoke", "--path", dir, "--state-dir", stateDir, "--key", key)
	if code != 0 {
		t.Fatalf("grant revoke: %d, %s", code, stderr)
	}
	code, _, _ = runProxyCLI(t, nil, nil, nil, "proxy", "grant", "revoke", "--path", dir, "--state-dir", stateDir, "--key", key)
	if code == 0 {
		t.Error("revoking a missing grant succeeded")
	}
	// An unknown rule ID is refused.
	code, _, stderr = runProxyCLI(t, nil, nil, nil, "proxy", "grant", "add",
		"--path", dir, "--state-dir", stateDir,
		"--rule", "deadbeef", "--host", "api.example.com", "--lifetime", "session", "--session", sessionID)
	if code == 0 || !strings.Contains(stderr, "not found") {
		t.Errorf("unknown rule accepted: code=%d stderr=%q", code, stderr)
	}
}

func TestProxyStatusOutput(t *testing.T) {
	t.Parallel()
	dir := fixtureDir(t, proxyFixture)
	stateDir := filepath.Join(t.TempDir(), "state")
	// Not running: status reports the (absent) daemon.
	code, stdout, stderr := runProxyCLI(t, nil, nil, nil, "proxy", "status", "--path", dir, "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("status: %d, %s", code, stderr)
	}
	if !strings.Contains(stdout, "not running") {
		t.Errorf("stdout = %q", stdout)
	}
	// Running: status reports the daemon + session.
	startFixtureDaemon(t, dir, stateDir)
	code, stdout, stderr = runProxyCLI(t, nil, nil, nil, "proxy", "status", "--path", dir, "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("status: %d, %s", code, stderr)
	}
	if !strings.Contains(stdout, "running (pid") || !strings.Contains(stdout, "session:") {
		t.Errorf("stdout lacks the daemon session:\n%s", stdout)
	}
}

func TestProxyAuditViewer(t *testing.T) {
	t.Parallel()
	dir := fixtureDir(t, proxyFixture)
	stateDir := filepath.Join(t.TempDir(), "state")
	if code, _, stderr := runProxyRunWith(t, dir, stateDir, []string{"sh", "-c", "true"}); code != 0 {
		t.Fatalf("setup run: %d, %s", code, stderr)
	}
	// Table view.
	code, stdout, stderr := runProxyCLI(t, nil, nil, nil, "proxy", "audit", "--path", dir, "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("audit: %d, %s", code, stderr)
	}
	if !strings.Contains(stdout, proxy.AuditSessionStart) || !strings.Contains(stdout, proxy.AuditSessionEnd) {
		t.Errorf("audit viewer lacks the lifecycle entries:\n%s", stdout)
	}
	if strings.Contains(stdout, "hunter2proxy") {
		t.Errorf("audit viewer leaks the secret:\n%s", stdout)
	}
	// Raw JSON view.
	code, stdout, stderr = runProxyCLI(t, nil, nil, nil, "proxy", "audit", "--json", "--path", dir, "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("audit --json: %d, %s", code, stderr)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(stdout), "\n") {
		var e proxy.AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Errorf("non-NDJSON line %q: %v", line, err)
		}
	}
}

// itoaPort renders a port (test-local helper).
func itoaPort(p int) string {
	if p == 0 {
		return "0"
	}
	var b []byte
	for p > 0 {
		b = append([]byte{byte('0' + p%10)}, b...)
		p /= 10
	}
	return string(b)
}

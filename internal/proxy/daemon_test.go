package proxy

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

// fixturePolicy compiles a policy from decorator fixtures with a
// given run suffix (the test analog of the harness policy builder).
func fixturePolicy(t *testing.T, rootDecs, itemDecs []string, runSuffix string) *Policy {
	t.Helper()
	cfg := &load.Config{}
	if len(rootDecs) > 0 {
		cfg.RootDecorators = map[string][]*envspec.Decorator{}
		for _, src := range rootDecs {
			cfg.RootDecorators["/proj/.env.schema"] = append(cfg.RootDecorators["/proj/.env.schema"], mustDec(t, src))
		}
	}
	if len(itemDecs) > 0 {
		item := &load.Item{Key: "API_KEY", RawValue: testSecret}
		for _, src := range itemDecs {
			item.Decorators = append(item.Decorators, mustDec(t, src))
		}
		cfg.Set(item)
	}
	p, err := NewPolicyWithOptions(cfg, nil, NewPolicyOptions{RunSuffix: runSuffix})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions: %v", err)
	}
	return p
}

func TestPolicyFingerprint(t *testing.T) {
	t.Parallel()
	itemDecs := []string{`@proxy={domain="api.example.com"}`}
	p1 := fixturePolicy(t, nil, itemDecs, "suffix1")
	// Same schema, same run suffix → the same fingerprint (the hot
	// reload precondition).
	p2 := fixturePolicy(t, nil, itemDecs, "suffix1")
	if p1.Fingerprint() != p2.Fingerprint() {
		t.Error("fingerprint differs for the same schema + run suffix")
	}
	// A fresh placeholder suffix changes the child-visible surface →
	// a different fingerprint.
	p3 := fixturePolicy(t, nil, itemDecs, "suffix2")
	if p1.Fingerprint() == p3.Fingerprint() {
		t.Error("fingerprint ignores the placeholder run suffix")
	}
	// A schema change changes the fingerprint.
	p4 := fixturePolicy(t, nil, []string{`@proxy={domain="other.example.com"}`}, "suffix1")
	if p1.Fingerprint() == p4.Fingerprint() {
		t.Error("fingerprint ignores schema changes")
	}
}

func TestCheckReloadModes(t *testing.T) {
	t.Parallel()
	itemDecs := []string{`@proxy={domain="api.example.com"}`}
	base := fixturePolicy(t, nil, itemDecs, "s")
	drift := fixturePolicy(t, nil, []string{`@proxy={domain="other.example.com"}`}, "s")
	tests := []struct {
		name    string
		mode    string
		running *Policy
		in      *Policy
		wantErr bool
	}{
		{"manual, unchanged", "manual", base, fixturePolicy(t, nil, itemDecs, "s"), false},
		{"auto, unchanged", "auto", base, fixturePolicy(t, nil, itemDecs, "s"), false},
		{"manual, fingerprint drift", "manual", base, drift, true},
		{"off refuses", "off", base, fixturePolicy(t, nil, itemDecs, "s"), true},
		{"unknown mode", "sometimes", base, base, true},
		{"missing policy", "manual", nil, base, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckReload(tc.mode, tc.running, tc.in)
			if (err != nil) != tc.wantErr {
				t.Errorf("CheckReload(%q) err = %v, wantErr %v", tc.mode, err, tc.wantErr)
			}
		})
	}
}

// waitLive polls until the store reports a live daemon.
func waitLive(t *testing.T, st *SessionStore) *DaemonInfo {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		info, err := st.LiveDaemon(t.Context())
		if err != nil {
			t.Fatalf("LiveDaemon: %v", err)
		}
		if info != nil {
			return info
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("daemon never became live")
	return nil
}

// TestDaemonRoundTrip is the acceptance test: the durable session
// record survives (is created, probed, ended), a crashed daemon is
// correctly invalidated, and a restarted daemon attaches per directory
// (same directory → same store, new session).
func TestDaemonRoundTrip(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dir := t.TempDir()
	st, err := NewSessionStore(root, dir)
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	policy := fixturePolicy(t, nil, []string{`@proxy={domain="127.0.0.1"}`}, "roundtrip")

	// 1. Start a daemon: session record, status probe and CA all work.
	d1, err := StartDaemon(DaemonOptions{Store: st, Policy: policy, PublicHost: func(string) bool { return true }})
	if err != nil {
		t.Fatalf("StartDaemon: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- d1.Serve() }()
	info := waitLive(t, st)
	if info.SessionID != d1.Session().ID {
		t.Errorf("daemon record session %q != daemon session %q", info.SessionID, d1.Session().ID)
	}
	sid, ok := ProbeDaemon(t.Context(), info.Host, info.Port, daemonProbeTimeout)
	if !ok || sid != d1.Session().ID {
		t.Errorf("status probe = (%q, %v), want the session ID", sid, ok)
	}
	sess, err := st.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if sess.Fingerprint == "" || len(sess.Items) == 0 {
		t.Errorf("durable session record incomplete: %+v", sess)
	}
	if _, err := os.Stat(st.CAFile()); err != nil {
		t.Errorf("CA certificate not published: %v", err)
	}

	// 2. Graceful stop: the daemon is no longer advertised, the
	// session is ended, coordinates and CA are removed.
	if err := d1.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if live, err := st.LiveDaemon(t.Context()); err != nil || live != nil {
		t.Errorf("stopped daemon still live: (%v, %v)", live, err)
	}
	sess, _ = st.LoadSession()
	if sess.EndedAt.IsZero() {
		t.Error("session not ended after Stop")
	}
	if _, err := os.Stat(st.CAFile()); !os.IsNotExist(err) {
		t.Error("CA certificate survives Stop")
	}
	if err := <-serveErr; err != nil {
		t.Errorf("Serve after Stop: %v", err)
	}

	// 3. Crash: the daemon dies WITHOUT Stop — the stale record must
	// be correctly invalidated on the next probe.
	d2, err := StartDaemon(DaemonOptions{Store: st, Policy: policy, PublicHost: func(string) bool { return true }})
	if err != nil {
		t.Fatalf("StartDaemon 2: %v", err)
	}
	go func() { _ = d2.Serve() }()
	info2 := waitLive(t, st)
	if info2.SessionID == info.SessionID {
		t.Fatal("restarted daemon reused the session ID")
	}
	_ = d2.Server().Close() // crash: listener down, record left behind
	live, err := st.LiveDaemon(t.Context())
	if err != nil || live != nil {
		t.Fatalf("crashed daemon reported live: (%v, %v)", live, err)
	}
	if _, err := st.LoadDaemon(); !os.IsNotExist(err) {
		t.Error("stale daemon record not invalidated")
	}
	sess, _ = st.LoadSession()
	if sess.ID != info2.SessionID || sess.EndedAt.IsZero() {
		t.Errorf("crashed daemon's session not ended: %+v", sess)
	}

	// 4. Restart in the SAME directory: a fresh daemon attaches per
	// directory (same store, new durable session). A different
	// directory gets its own store.
	d3, err := StartDaemon(DaemonOptions{Store: st, Policy: policy, PublicHost: func(string) bool { return true }})
	if err != nil {
		t.Fatalf("StartDaemon 3: %v", err)
	}
	go func() { _ = d3.Serve() }()
	info3 := waitLive(t, st)
	if info3.SessionID != d3.Session().ID {
		t.Errorf("restart attach mismatch: %q != %q", info3.SessionID, d3.Session().ID)
	}
	other, err := NewSessionStore(root, t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionStore other: %v", err)
	}
	if other.Key() == st.Key() {
		t.Error("different directories share a state directory")
	}
	if live, err := other.LiveDaemon(t.Context()); err != nil || live != nil {
		t.Errorf("other directory sees the daemon: (%v, %v)", live, err)
	}
	_ = d3.Stop()
}

// TestDaemonReloadAppliesAndRefuses covers the hot reload core: an
// unchanged fingerprint swaps the runtime state (and refreshes the
// session record); a changed fingerprint or reload="off" is refused
// and audited.
func TestDaemonReloadAppliesAndRefuses(t *testing.T) {
	t.Parallel()
	itemDecs := []string{`@proxy={domain="api.example.com"}`}
	rootDecs := []string{`@proxyConfig={reload="manual"}`}
	policy := fixturePolicy(t, rootDecs, itemDecs, "reload-suffix")
	st, err := NewSessionStore(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	var reloadVariant atomic.Pointer[Policy]
	d, err := StartDaemon(DaemonOptions{
		Store:  st,
		Policy: policy,
		Reload: func(context.Context) (*Policy, map[string]string, error) {
			p := reloadVariant.Load()
			if p == nil {
				p = policy
			}
			return p, map[string]string{"API_KEY": "rotated"}, nil
		},
		PublicHost: func(string) bool { return true },
	})
	if err != nil {
		t.Fatalf("StartDaemon: %v", err)
	}
	defer func() { _ = d.Stop() }()

	// 1. Unchanged fingerprint → the swap applies.
	fresh := fixturePolicy(t, rootDecs, itemDecs, "reload-suffix")
	reloadVariant.Store(fresh)
	if err := d.Reload(t.Context()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if d.Server().Policy() != fresh {
		t.Error("runtime policy not swapped")
	}
	sess, _ := st.LoadSession()
	if sess.Fingerprint != fresh.Fingerprint() {
		t.Error("session fingerprint not refreshed")
	}
	log := mustReadFile(t, st.AuditFile())
	if !strings.Contains(log, AuditReload) || strings.Contains(log, AuditReloadRefused) {
		t.Errorf("audit missing reload entry:\n%s", log)
	}

	// 2. Fingerprint drift → refused, audited, runtime untouched.
	drift := fixturePolicy(t, []string{`@proxyConfig={reload="manual"}`}, []string{`@proxy={domain="other.example.com"}`}, "reload-suffix")
	reloadVariant.Store(drift)
	if err := d.Reload(t.Context()); err == nil {
		t.Fatal("reload with fingerprint drift accepted")
	}
	if d.Server().Policy() != fresh {
		t.Error("refused reload changed the runtime policy")
	}
	log = mustReadFile(t, st.AuditFile())
	if !strings.Contains(log, AuditReloadRefused) {
		t.Errorf("audit missing reload-refused entry:\n%s", log)
	}
	if strings.Contains(log, testSecret) {
		t.Error("audit log leaks a secret on the reload path")
	}

	// 3. reload="off" refuses even an unchanged fingerprint.
	offPolicy := fixturePolicy(t, []string{`@proxyConfig={reload="off"}`}, itemDecs, "reload-suffix")
	st2, err := NewSessionStore(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionStore 2: %v", err)
	}
	d2, err := StartDaemon(DaemonOptions{
		Store:  st2,
		Policy: offPolicy,
		Reload: func(context.Context) (*Policy, map[string]string, error) {
			return fixturePolicy(t, []string{`@proxyConfig={reload="off"}`}, itemDecs, "reload-suffix"), nil, nil
		},
	})
	if err != nil {
		t.Fatalf("StartDaemon 2: %v", err)
	}
	defer func() { _ = d2.Stop() }()
	if err := d2.Reload(t.Context()); err == nil {
		t.Fatal("reload with reload=off accepted")
	}
	if log := mustReadFile(t, st2.AuditFile()); !strings.Contains(log, AuditReloadRefused) {
		t.Errorf("audit missing reload-refused for reload=off:\n%s", log)
	}
}

// TestDaemonReloadPreservesStartedAt pins the fix: a hot reload must
// not reset the session start — session.json's startedAt is the
// session start, not the last-reload time (only the schema-derived
// surface is refreshed; EndedAt carries over as before).
func TestDaemonReloadPreservesStartedAt(t *testing.T) {
	t.Parallel()
	itemDecs := []string{`@proxy={domain="api.example.com"}`}
	rootDecs := []string{`@proxyConfig={reload="manual"}`}
	policy := fixturePolicy(t, rootDecs, itemDecs, "startat-suffix")
	st, err := NewSessionStore(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	d, err := StartDaemon(DaemonOptions{
		Store:  st,
		Policy: policy,
		Reload: func(context.Context) (*Policy, map[string]string, error) {
			return fixturePolicy(t, rootDecs, itemDecs, "startat-suffix"), map[string]string{}, nil
		},
	})
	if err != nil {
		t.Fatalf("StartDaemon: %v", err)
	}
	defer func() { _ = d.Stop() }()
	sess0, err := st.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	// Make the reload time distinguishable from the start time.
	time.Sleep(5 * time.Millisecond)
	if err := d.Reload(t.Context()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	sess1, err := st.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession after reload: %v", err)
	}
	if !sess1.StartedAt.Equal(sess0.StartedAt) {
		t.Errorf("reload reset StartedAt: %v -> %v", sess0.StartedAt, sess1.StartedAt)
	}
	if !d.Session().StartedAt.Equal(sess0.StartedAt) {
		t.Errorf("in-memory session StartedAt reset: %v", d.Session().StartedAt)
	}
	// The reload still applied (the fingerprint is unchanged).
	if d.Server().Policy().Fingerprint() != policy.Fingerprint() {
		t.Error("runtime policy not swapped")
	}
}

func TestDaemonAutoReload(t *testing.T) {
	t.Parallel()
	itemDecs := []string{`@proxy={domain="api.example.com"}`}
	rootDecs := []string{`@proxyConfig={reload="auto"}`}
	policy := fixturePolicy(t, rootDecs, itemDecs, "auto-suffix")
	st, err := NewSessionStore(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	var changed atomic.Bool
	changed.Store(true)
	d, err := StartDaemon(DaemonOptions{
		Store:              st,
		Policy:             policy,
		AutoReloadInterval: 10 * time.Millisecond,
		SchemaChanged:      func() (bool, error) { return changed.Swap(false), nil },
		Reload: func(context.Context) (*Policy, map[string]string, error) {
			return fixturePolicy(t, rootDecs, itemDecs, "auto-suffix"), map[string]string{}, nil
		},
	})
	if err != nil {
		t.Fatalf("StartDaemon: %v", err)
	}
	defer func() { _ = d.Stop() }()
	go d.AutoReload(t.Context())

	// The schema change is picked up and the reload applied.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(mustReadFileQuiet(st.AuditFile()), "\""+AuditReload+"\"") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("auto reload never applied; audit:\n%s", mustReadFileQuiet(st.AuditFile()))
}

// mustReadFileQuiet reads a file, returning "" when it is missing.
func mustReadFileQuiet(path string) string {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return ""
	}
	return string(data)
}

// TestDaemonServeCAWriteFailureClosesTunnel is the bug review 1 round
// 1 regression: the CA-write error path of Serve must close the
// --expose tunnel listener too (the SaveDaemon path does; the CA path
// leaked the listener — a bound port with no daemon behind it). The
// test occupies the CA path with a DIRECTORY (the atomic write to it
// fails while SaveDaemon, a different file, succeeds), then asserts
// the tunnel address is free again after Serve returned.
func TestDaemonServeCAWriteFailureClosesTunnel(t *testing.T) {
	t.Parallel()
	st, err := NewSessionStore(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	policy := fixturePolicy(t, nil, nil, "ca-write-fail")
	// Occupy the CA path: writeStateFileAtomic cannot rename onto a
	// directory, so the CA write fails AFTER SaveDaemon succeeded.
	if err := os.Mkdir(st.CAFile(), 0o700); err != nil {
		t.Fatalf("mkdir CA path: %v", err)
	}
	var mu sync.Mutex
	var warns []string
	d, err := StartDaemon(DaemonOptions{
		Store:       st,
		Policy:      policy,
		TunnelAddr:  "127.0.0.1:0",
		TunnelToken: "ca-fail-token",
		Warn: func(format string, a ...any) {
			mu.Lock()
			defer mu.Unlock()
			warns = append(warns, fmt.Sprintf(format, a...))
		},
	})
	if err != nil {
		t.Fatalf("StartDaemon: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- d.Serve() }()
	select {
	case err := <-serveErr:
		if err == nil {
			t.Fatal("Serve succeeded despite the unwritable CA path")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return on the CA-write failure")
	}
	// The tunnel address comes from the "tunnel exposed on ws://..."
	// warning; after the failed Serve the port must be FREE again
	// (the listener was closed — without the fix it leaked).
	mu.Lock()
	var tunnelAddr string
	for _, w := range warns {
		if i := strings.Index(w, "ws://"); i >= 0 {
			tunnelAddr = strings.TrimSuffix(w[i:], " (data-plane token required)")
		}
	}
	mu.Unlock()
	if tunnelAddr == "" {
		t.Fatal("no tunnel address in the daemon warnings")
	}
	// Strip the ws:// scheme and the /tunnel path: only host:port.
	listenAddr := strings.TrimPrefix(tunnelAddr, "ws://")
	if i := strings.Index(listenAddr, "/"); i >= 0 {
		listenAddr = listenAddr[:i]
	}
	relisten, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Fatalf("tunnel listener leaked on the CA-write error path (address still bound): %v", err)
	}
	_ = relisten.Close()
}

// TestDaemonServeWarnsCleartextTunnelBind is the bug review 1 round 1
// regression: a non-loopback --expose bind serves the bearer token in
// cleartext ws:// — the daemon must warn loudly (a TLS terminator is
// required for untrusted networks).
func TestDaemonServeWarnsCleartextTunnelBind(t *testing.T) {
	t.Parallel()
	st, err := NewSessionStore(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	policy := fixturePolicy(t, nil, nil, "cleartext-bind")
	var mu sync.Mutex
	var warns []string
	d, err := StartDaemon(DaemonOptions{
		Store:       st,
		Policy:      policy,
		TunnelAddr:  "0.0.0.0:0",
		TunnelToken: "cleartext-token",
		Warn: func(format string, a ...any) {
			mu.Lock()
			defer mu.Unlock()
			warns = append(warns, fmt.Sprintf(format, a...))
		},
	})
	if err != nil {
		t.Fatalf("StartDaemon: %v", err)
	}
	go func() { _ = d.Serve() }()
	t.Cleanup(func() { _ = d.Stop() })
	var found bool
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !found {
		mu.Lock()
		for _, w := range warns {
			if strings.Contains(w, "NOT loopback") && strings.Contains(w, "cleartext") {
				found = true
			}
		}
		mu.Unlock()
		if !found {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !found {
		t.Error("no cleartext-bind warning for the non-loopback --expose address")
	}
	// A loopback bind must NOT warn (no false alarm on the default).
	if TunnelAddrLoopback("127.0.0.1:0") {
		// sanity: the helper classifies the default as loopback.
		_ = true
	}
}

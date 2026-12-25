package proxy

// The per-directory proxy DAEMON (WP E11S2).
//
// Model (clean-room decision, documented in docs/tasks/E11S2.log.md):
// `proxy start` launches a background process ("daemon") that owns the
// session, the in-memory CA, the audit log and the standing grants for
// one project directory. The daemon listens on a loopback port and
// answers a minimal status path on it (daemonStatusPath) so liveness
// is a probe, never a PID trust. Later `proxy run` invocations in the
// same directory ATTACH to the live daemon (child wiring: the daemon's
// proxy URL + its CA certificate from the state directory) instead of
// starting their own broker.
//
// Hot reload: the daemon applies SIGHUP-driven reloads (operator-
// initiated, terminal-gated by the CLI) and — with a positive
// AutoReloadInterval and a wired SchemaChanged — polls for schema
// changes and reloads automatically. Every reload passes CheckReload
// (reload mode + unchanged schema fingerprint); refusals are audited,
// never silent.

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
)

// DaemonOptions configures a daemon. Store and Policy are required.
type DaemonOptions struct {
	// Store is the per-directory state store (session/audit/grants).
	Store *SessionStore
	// Policy is the compiled policy the daemon starts with.
	Policy *Policy
	// Secrets are the resolved values (memory only).
	Secrets map[string]string
	// Reload reloads the schema and returns a fresh policy (compiled
	// with the RUNNING run suffix — the caller reuses
	// Policy.RunSuffix() via NewPolicyWithOptions) and the fresh
	// secrets. Required for any reload; without it reloads are
	// refused.
	Reload func(ctx context.Context) (*Policy, map[string]string, error)
	// CA reuses an existing CA (tests); nil generates one.
	CA *CA
	// UpstreamRootCAs / PublicHost / Warn / BodyLimit / ScrubMaxBytes
	// pass through to the server.
	UpstreamRootCAs *x509.CertPool
	PublicHost      func(string) bool
	Warn            func(format string, args ...any)
	BodyLimit       int64
	ScrubMaxBytes   int64
	// AutoReloadInterval enables the automatic reload poll when > 0
	// (SchemaChanged must be wired); 0 disables it.
	AutoReloadInterval time.Duration
	// SchemaChanged reports whether the schema changed since the last
	// check (the CLI wires a data-source mtime check). Required when
	// AutoReloadInterval > 0.
	SchemaChanged func() (bool, error)
}

// Daemon is a running per-directory proxy daemon.
type Daemon struct {
	store         *SessionStore
	server        *Server
	audit         *AuditLogger
	reloadFn      func(ctx context.Context) (*Policy, map[string]string, error)
	schemaChanged func() (bool, error)
	autoInterval  time.Duration
	warn          func(format string, args ...any)

	mu      sync.Mutex
	session *Session
	closed  bool
}

// StartDaemon creates the session record, the audit log and the
// standing-grant store for the store's directory and builds the proxy
// server. Serve writes the daemon coordinates + CA and serves.
func StartDaemon(opts DaemonOptions) (*Daemon, error) {
	if opts.Store == nil {
		return nil, fmt.Errorf("proxy: DaemonOptions.Store is required")
	}
	if opts.Policy == nil {
		return nil, fmt.Errorf("proxy: DaemonOptions.Policy is required")
	}
	warn := opts.Warn
	if warn == nil {
		warn = func(string, ...any) {}
	}
	sess := SessionFromPolicy(uuid.NewString(), opts.Store.Dir(), opts.Policy)
	if err := opts.Store.SaveSession(sess); err != nil {
		return nil, err
	}
	audit, err := NewAuditLogger(opts.Store.AuditFile(), sess.ID)
	if err != nil {
		return nil, err
	}
	_ = audit.Log(AuditEntry{Decision: AuditSessionStart, Reason: "daemon"})
	grants, err := NewGrantStore(opts.Store.GrantsFile())
	if err != nil {
		_ = audit.Close()
		return nil, err
	}
	server, err := NewServer(ServerOptions{
		Policy:          opts.Policy,
		Secrets:         opts.Secrets,
		UpstreamRootCAs: opts.UpstreamRootCAs,
		PublicHost:      opts.PublicHost,
		BodyLimit:       opts.BodyLimit,
		ScrubMaxBytes:   opts.ScrubMaxBytes,
		Warn:            warn,
		CA:              opts.CA,
		Audit:           audit,
		SessionID:       sess.ID,
		Grants:          grants,
		// No approval provider: the daemon is fail-closed — approvals
		// come from standing grants (the `proxy grant` CLI) only.
	})
	if err != nil {
		_ = audit.Close()
		return nil, err
	}
	return &Daemon{
		store:         opts.Store,
		server:        server,
		audit:         audit,
		reloadFn:      opts.Reload,
		schemaChanged: opts.SchemaChanged,
		autoInterval:  opts.AutoReloadInterval,
		warn:          warn,
		session:       sess,
	}, nil
}

// Serve listens on a loopback port, publishes the daemon coordinates
// and the CA certificate, and serves until Stop or a listener error.
func (d *Daemon) Serve() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("proxy: daemon listen: %w", err)
	}
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("proxy: daemon address: %w", err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		_ = ln.Close()
		return fmt.Errorf("proxy: daemon port: %w", err)
	}
	d.mu.Lock()
	sessID := d.session.ID
	d.mu.Unlock()
	if err := d.store.SaveDaemon(&DaemonInfo{
		PID:       os.Getpid(),
		Host:      host,
		Port:      port,
		SessionID: sessID,
		StartedAt: time.Now().UTC(),
	}); err != nil {
		_ = ln.Close()
		return err
	}
	// The CA certificate is published for attaching children (0600;
	// same-user trust boundary — documented decision; E11S4 adds the
	// full data-plane protection).
	if err := writeStateFileAtomic(d.store.CAFile(), d.server.CA().PEM()); err != nil {
		_ = d.store.ClearDaemon()
		_ = ln.Close()
		return err
	}
	// The status endpoint answers only requests whose Host is the
	// daemon's own address (child requests carry other Hosts).
	d.server.setStatusHostPort(net.JoinHostPort(host, portStr))
	return d.server.Serve(ln)
}

// Session returns the daemon's current session record.
func (d *Daemon) Session() *Session {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.session
}

// Server returns the daemon's proxy server (tests, status wiring).
func (d *Daemon) Server() *Server { return d.server }

// Reload applies a hot reload (E11S2): the wired Reload function
// produces a fresh policy (same run suffix → stable placeholders) and
// fresh secrets; CheckReload gates the swap on the reload mode and the
// unchanged schema fingerprint. Refusals are audited (reload-refused)
// and returned; the running state is never touched on refusal.
func (d *Daemon) Reload(ctx context.Context) error {
	if d.reloadFn == nil {
		err := fmt.Errorf("proxy: reload refused: no reload function wired")
		d.auditRefused("no reload function wired")
		return err
	}
	incoming, secrets, err := d.reloadFn(ctx)
	if err != nil {
		d.auditRefused("schema reload failed: " + err.Error())
		return fmt.Errorf("proxy: reload: %w", err)
	}
	running := d.server.Policy()
	if err := CheckReload(running.Reload(), running, incoming); err != nil {
		d.auditRefused(err.Error())
		return err
	}
	d.server.Swap(incoming, secrets)
	d.mu.Lock()
	old := d.session
	d.session = SessionFromPolicy(old.ID, old.Dir, incoming)
	// A reload refreshes the schema-derived surface only: the session
	// keeps its ORIGINAL start (and end) time — session.json's
	// startedAt is the session start, not the last-reload time.
	d.session.StartedAt = old.StartedAt
	d.session.EndedAt = old.EndedAt
	sess := d.session
	d.mu.Unlock()
	if err := d.store.SaveSession(sess); err != nil {
		return err
	}
	return d.audit.Log(AuditEntry{Decision: AuditReload, Reason: "hot reload applied"})
}

// auditRefused logs a reload refusal.
func (d *Daemon) auditRefused(reason string) {
	_ = d.audit.Log(AuditEntry{Decision: AuditReloadRefused, Reason: reason})
}

// AutoReload polls SchemaChanged on the daemon's interval and applies
// a hot reload whenever the schema changed (the reload="auto" surface;
// CheckReload still gates every swap). It runs until ctx is done;
// refusals are audited, not fatal. A daemon without a wired
// SchemaChanged no-ops.
func (d *Daemon) AutoReload(ctx context.Context) {
	if d.autoInterval <= 0 || d.schemaChanged == nil {
		return
	}
	t := time.NewTicker(d.autoInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			changed, err := d.schemaChanged()
			if err != nil || !changed {
				continue
			}
			if err := d.Reload(ctx); err != nil {
				d.warn("auto reload refused: %v", err)
			}
		}
	}
}

// Stop shuts the daemon down: the server closes, the session is ended
// and the daemon coordinates + CA certificate are removed (a dead
// daemon must never be advertised).
func (d *Daemon) Stop() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	d.mu.Unlock()
	_ = d.server.Close()
	_ = d.audit.Log(AuditEntry{Decision: AuditSessionEnd, Reason: "daemon stop"})
	_ = d.audit.Close()
	_ = d.store.EndSession()
	_ = d.store.ClearDaemon()
	_ = os.Remove(d.store.CAFile())
	return nil
}

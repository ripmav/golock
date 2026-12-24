package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// runtimeState is the atomically swappable runtime surface of a
// Server: the policy and the secrets derived from it. Hot reload
// (E11S2) swaps the whole state at once; readers always see a
// consistent policy/secrets/scrub combination.
type runtimeState struct {
	policy       *Policy
	secrets      map[string]string
	scrubSecrets map[string]string
	scrubOrdered []string
}

// Server is the credential-broker proxy. It terminates child
// connections (CONNECT + plain HTTP), mints per-host certificates from
// the ephemeral CA for the MITM leg, applies the rules engine, the
// substitution and the transforms at the network boundary, gates
// approvals, writes the per-session audit log and scrubs small
// response bodies (defense in depth). Secrets are held in memory only.
type Server struct {
	rt        atomic.Pointer[runtimeState]
	ca        *CA
	minter    *CertMinter
	publicFn  func(string) bool
	transport *http.Transport
	bodyLimit int64
	scrubMax  int64
	warn      func(format string, args ...any)

	// audit is the per-session audit log (nil disables auditing).
	audit *AuditLogger
	// sessionID tags audit entries.
	sessionID string
	// provider is the approval provider (nil = fail-closed: every
	// approval-required request is denied unless a standing grant
	// covers it).
	provider ApprovalProvider
	// grants is the standing-grant store (nil disables standing
	// grants).
	grants *GrantStore

	// statusHostPort, when set (daemon mode), enables the loopback
	// status endpoint: GET daemonStatusPath with Host equal to the
	// daemon's own address answers the session ID (liveness probe).
	// Child requests carry other Hosts and never hit it.
	statusHostPort string

	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	closed   bool
	httpSrv  *http.Server
	listener net.Listener
}

// state returns the current runtime state.
func (s *Server) state() *runtimeState { return s.rt.Load() }

// ServerOptions configures a Server. The zero value is not useful:
// Policy is required (Secrets may be an empty map).
type ServerOptions struct {
	// Policy is the compiled proxy policy (required).
	Policy *Policy
	// Secrets maps item keys to their resolved values (in memory
	// only; never persisted).
	Secrets map[string]string
	// UpstreamRootCAs replaces the system trust store for upstream
	// certificate verification (tests point it at a local test CA;
	// production leaves it nil and verifies against the system pool).
	UpstreamRootCAs *x509.CertPool
	// PublicHost overrides the public-host gate (tests inject an
	// always-public checker for loopback origins); nil = IsPublicHost.
	PublicHost func(host string) bool
	// BodyLimit bounds request bodies read for body substitution
	// (default DefaultBodyLimit).
	BodyLimit int64
	// ScrubMaxBytes bounds response bodies buffered for scrubbing
	// (default DefaultScrubMaxBytes).
	ScrubMaxBytes int64
	// Warn receives non-fatal findings (nil discards).
	Warn func(format string, args ...any)
	// CA reuses an existing ephemeral CA (tests); nil generates one.
	CA *CA
	// Audit is the per-session audit log (nil disables auditing; the
	// log records request coordinates and decisions, never values).
	Audit *AuditLogger
	// SessionID tags audit entries (the durable session record ID).
	SessionID string
	// Provider is the approval provider for approval-required rules
	// (nil = fail-closed: requests requiring an approval are denied
	// unless a standing grant covers them).
	Provider ApprovalProvider
	// Grants is the standing-grant store (nil disables standing
	// grants; only the provider path can then approve).
	Grants *GrantStore
}

// NewServer builds a Server. The ephemeral CA is generated per server
// (per run) unless one is supplied.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Policy == nil {
		return nil, fmt.Errorf("proxy: ServerOptions.Policy is required")
	}
	if opts.Warn == nil {
		opts.Warn = func(string, ...any) {}
	}
	ca := opts.CA
	if ca == nil {
		var err error
		ca, err = NewCA()
		if err != nil {
			return nil, err
		}
	}
	publicFn := opts.PublicHost
	if publicFn == nil {
		publicFn = IsPublicHost
	}
	bodyLimit := opts.BodyLimit
	if bodyLimit <= 0 {
		bodyLimit = DefaultBodyLimit
	}
	scrubMax := opts.ScrubMaxBytes
	if scrubMax <= 0 {
		scrubMax = DefaultScrubMaxBytes
	}
	// Upstream trust: the system pool, or the supplied anchors when
	// the caller replaces the trust store (test hook).
	pool := opts.UpstreamRootCAs
	if pool == nil {
		sysPool, err := x509.SystemCertPool()
		if err != nil || sysPool == nil {
			sysPool = x509.NewCertPool()
		}
		pool = sysPool
	}
	s := &Server{
		ca:        ca,
		minter:    NewCertMinter(ca),
		publicFn:  publicFn,
		bodyLimit: bodyLimit,
		scrubMax:  scrubMax,
		warn:      opts.Warn,
		conns:     map[net.Conn]struct{}{},
		audit:     opts.Audit,
		sessionID: opts.SessionID,
		provider:  opts.Provider,
		grants:    opts.Grants,
	}
	s.setRuntime(opts.Policy, opts.Secrets)
	s.transport = &http.Transport{
		// Direct connection: the proxy dials upstreams itself.
		Proxy: nil,
		// HTTP/1.1 only upstream (§7.2: MITM only HTTP/1.1).
		ForceAttemptHTTP2: false,
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		},
		DialContext:     (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:    64,
		IdleConnTimeout: 90 * time.Second,
	}
	s.httpSrv = &http.Server{
		Handler:  s,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	return s, nil
}

// CA returns the server's ephemeral CA (children are wired with its
// PEM).
func (s *Server) CA() *CA { return s.ca }

// Policy returns the server's current policy.
func (s *Server) Policy() *Policy { return s.state().policy }

// setRuntime installs a policy + secrets as the current runtime state
// (deriving the scrub map).
func (s *Server) setRuntime(policy *Policy, secrets map[string]string) {
	if secrets == nil {
		secrets = map[string]string{}
	}
	scrubSecrets, scrubOrdered := policy.ScrubMap(secrets)
	s.rt.Store(&runtimeState{
		policy:       policy,
		secrets:      secrets,
		scrubSecrets: scrubSecrets,
		scrubOrdered: scrubOrdered,
	})
}

// Swap hot-swaps the policy and secrets (E11S2 hot reload). Callers
// MUST gate the swap (CheckReload: reload mode + unchanged schema
// fingerprint); the swap itself is atomic — in-flight requests keep
// the state they evaluated against.
func (s *Server) Swap(policy *Policy, secrets map[string]string) {
	s.setRuntime(policy, secrets)
}

// Serve serves the proxy on ln until Close is called.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		// Serve raced with Close: nothing to do, clean termination.
		s.mu.Unlock()
		return nil
	}
	s.listener = ln
	s.mu.Unlock()
	err := s.httpSrv.Serve(ln)
	// A clean shutdown (Close) surfaces as ErrServerClosed or as the
	// closed-listener error; both are normal terminations.
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Close shuts the proxy down: the listener and every tracked child
// connection (MITM TLS legs and tunnels) are closed.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	_ = s.httpSrv.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	return nil
}

func (s *Server) track(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.conns[c] = struct{}{}
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, c)
}

// setStatusHostPort enables the daemon status endpoint for the given
// listener address (called before Serve; no concurrent reader yet).
func (s *Server) setStatusHostPort(hostPort string) { s.statusHostPort = hostPort }

// ServeHTTP dispatches proxy requests: the daemon status probe, CONNECT
// (HTTPS) and absolute-form plain HTTP.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.statusHostPort != "" && r.Method == http.MethodGet && r.URL.Path == daemonStatusPath && r.Host == s.statusHostPort {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, "{\"sessionId\":%q}\n", s.sessionID)
		return
	}
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handlePlain(w, r)
}

// handleConnect implements the CONNECT method: block/egress/public
// gating, then either a blind tunnel (no MITM) or a MITM leg with a
// per-host certificate.
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitConnectHost(r.Host)
	if err != nil {
		http.Error(w, "proxy: bad CONNECT target", http.StatusBadRequest)
		return
	}
	hostPort := net.JoinHostPort(host, port)

	st := s.state()
	switch {
	case st.policy.HostBlocked(host):
		s.auditRecord(AuditEntry{Host: host, Method: "CONNECT", Path: "/-", Decision: AuditBlock, Reason: "host blocked by rule"})
		http.Error(w, "proxy: host blocked by rule", http.StatusForbidden)
		return
	case st.policy.Egress() == EgressStrict && !st.policy.MatchHost(host):
		s.auditRecord(AuditEntry{Host: host, Method: "CONNECT", Path: "/-", Decision: AuditStrictDeny, Reason: "egress strict, no rule matches host"})
		http.Error(w, "proxy: egress strict, no rule matches host", http.StatusForbidden)
		return
	case !s.publicFn(host):
		// Non-public host: never MITM, never inject. Tunnel blindly
		// (the child talks TLS to the real host with its
		// placeholders; no secret crosses this boundary).
		s.auditRecord(AuditEntry{Host: host, Method: "CONNECT", Path: "/-", Decision: AuditTunnel, Reason: "non-public host, blind tunnel"})
		s.tunnel(w, hostPort)
		return
	case st.policy.Egress() == EgressPermissive && !st.policy.MatchHost(host):
		// Permissive, unmatched: tunnel blindly; placeholders pass
		// through untouched.
		s.auditRecord(AuditEntry{Host: host, Method: "CONNECT", Path: "/-", Decision: AuditTunnel, Reason: "no matching rule, blind tunnel"})
		s.tunnel(w, hostPort)
		return
	}
	s.mitm(w, host, hostPort)
}

// tunnel establishes a blind TCP tunnel (no TLS termination).
func (s *Server) tunnel(w http.ResponseWriter, hostPort string) {
	conn, bufrw, ok := s.hijack(w)
	if !ok {
		return
	}
	_, _ = bufrw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
	_ = bufrw.Flush()
	go s.relay(conn, hostPort)
}

// mitm terminates TLS for the CONNECT target with a per-host
// certificate (SNI-based selection) and serves HTTP/1.1 on the leg.
func (s *Server) mitm(w http.ResponseWriter, host, hostPort string) {
	conn, bufrw, ok := s.hijack(w)
	if !ok {
		return
	}
	_, _ = bufrw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
	_ = bufrw.Flush()

	tlsConn := tls.Server(conn, &tls.Config{
		// SNI-based certificate selection: the per-host certificate is
		// chosen from the ClientHello SNI, falling back to the CONNECT
		// target.
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := info.ServerName
			if name == "" {
				name = host
			}
			cert, err := s.minter.Get(name)
			if err != nil {
				return nil, err
			}
			return &cert, nil
		},
		// HTTP/1.1 only: no ALPN h2 is offered on the MITM leg.
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		s.warn("MITM handshake for %s failed: %v", hostPort, err)
		_ = conn.Close()
		return
	}
	// Track the TLS leg; http.Server closes it when the client hangs
	// up, which untracks it.
	tracked := &trackedConn{Conn: tlsConn, s: s}
	s.track(tracked)
	s.serveMITMConn(tracked, hostPort)
}

// serveMITMConn serves HTTP/1.1 requests on one MITM TLS connection.
// A single-connection listener feeds exactly one connection to
// http.Server; Serve returns once the connection is handed over, and
// the connection's own goroutine serves it until the client hangs up
// (then http.Server closes it, untracking it).
func (s *Server) serveMITMConn(tlsConn net.Conn, hostPort string) {
	ln := &singleConnListener{conn: tlsConn}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.serveMITMRequest(w, r, hostPort)
		}),
		// No HTTP/2 upgrade on the MITM leg (HTTP/1.1 only).
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:     log.New(io.Discard, "", 0),
	}
	_ = srv.Serve(ln)
}

// serveMITMRequest evaluates, substitutes, transforms (E11S3) and
// forwards one request on a MITM leg.
func (s *Server) serveMITMRequest(w http.ResponseWriter, r *http.Request, hostPort string) {
	reqPath := CanonicalizePath(r.URL.Path)
	// On a MITM leg the request URL is origin-form (no host); the
	// authoritative host is the CONNECT target.
	host := strings.ToLower(HostnameOrAddr(hostPort))
	st := s.state()
	dec := st.policy.Evaluate(r.Method, host, reqPath)

	switch {
	case dec.Block:
		s.auditRecord(AuditEntry{Host: host, Method: r.Method, Path: reqPath, Decision: AuditBlock, Reason: "blocked by rule"})
		http.Error(w, "proxy: blocked by rule", http.StatusForbidden)
		return
	case dec.StrictDeny:
		s.auditRecord(AuditEntry{Host: host, Method: r.Method, Path: reqPath, Decision: AuditStrictDeny, Reason: "egress strict, no matching rule"})
		http.Error(w, "proxy: egress strict, no matching rule", http.StatusForbidden)
		return
	}

	// Read + hash the body AS RECEIVED (placeholders and all): the
	// audit binding and the approval request bind the exact request.
	// The body is restored for the substitution path.
	var bodyHash string
	if r.Body != nil {
		data, err := io.ReadAll(io.LimitReader(r.Body, auditBodyLimit+1))
		if err != nil {
			http.Error(w, "proxy: cannot read request body", http.StatusBadRequest)
			return
		}
		bodyHash = HashRequestBody(data)
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(data), r.Body))
	}

	// Approval gate (E11S2): fail-closed — without an approval the
	// request is refused BEFORE any secret is substituted.
	if approved, ruleID, reason := s.checkApproval(r, dec, host, reqPath, bodyHash); !approved {
		s.auditRecord(AuditEntry{Host: host, Method: r.Method, Path: reqPath, BodyHash: bodyHash, Rule: ruleID, Decision: AuditApprovalDenied, Reason: reason})
		http.Error(w, "proxy: approval required", http.StatusForbidden)
		return
	}

	secrets := st.policy.SecretMapForKeys(dec.Keys, st.secrets)
	mutator := NewRequestMutator(secrets, dec.Targets)
	if err := mutator.Apply(r, s.bodyLimit); err != nil {
		if errors.Is(err, ErrTargetConflict) {
			http.Error(w, "proxy: multiple secrets in one substitution target", http.StatusForbidden)
		} else {
			s.warn("substitution failed for %s: %v", hostPort, err)
			http.Error(w, "proxy: substitution failed", http.StatusBadGateway)
		}
		return
	}
	// Transform gate (E11S3): every matched rule's transform consumes
	// its credential AT THE BOUNDARY and authenticates the FINAL
	// outbound request (after substitution). Fail-closed: a request
	// the boundary cannot authenticate is refused — an unsigned /
	// unauthenticated request never leaves for a transform rule. The
	// audit reason is value-free by construction (see applyTransforms).
	// The runtime-state snapshot captured at the top of this request is
	// passed through: one request uses exactly ONE policy/secrets
	// generation (a hot reload in between must not mix them).
	if auditReason, err := s.applyTransforms(r, dec, hostPort, st); err != nil {
		s.auditRecord(AuditEntry{Host: host, Method: r.Method, Path: reqPath, BodyHash: bodyHash, Rule: ruleIDs(dec), Decision: AuditTransformDenied, Reason: auditReason})
		s.warn("transform failed for %s: %v", hostPort, err)
		http.Error(w, "proxy: transform failed", http.StatusBadGateway)
		return
	}
	s.auditRecord(AuditEntry{Host: host, Method: r.Method, Path: reqPath, BodyHash: bodyHash, Rule: ruleIDs(dec), Decision: AuditAllow, Keys: slices.Clone(dec.Keys)})

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&url.URL{Scheme: "https", Host: hostPort})
		},
		Transport:      s.transport,
		ModifyResponse: s.scrubResponse,
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			s.warn("upstream error for %s: %v", hostPort, err)
			http.Error(rw, "proxy: upstream error", http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

// scrubResponse is the ModifyResponse defense-in-depth scrubber: known
// secrets are replaced by their placeholders before the response
// reaches the child. Chunked (unknown-length) bodies are stream-scrubbed
// with a bounded holdback; compressed bodies and bodies larger than
// scrubMax are skipped with a warning (documented gap — response
// headers and protocol upgrades are out of scrubbing scope).
func (s *Server) scrubResponse(resp *http.Response) error {
	st := s.state()
	if len(st.scrubOrdered) == 0 {
		return nil
	}
	host := ""
	if resp.Request != nil {
		host = resp.Request.URL.Host
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		// Encoded bodies are not scrubbed: the secrets would not be
		// findable in the compressed bytes (fail open, documented).
		s.warn("response scrub skipped for %s: encoded body (%s) is not scrubbed", host, enc)
		return nil
	}
	if resp.ContentLength < 0 {
		// Chunked / unknown length: stream-scrub with a bounded
		// holdback (internal/streamredact design) instead of skipping.
		// The scrubbed length is unknown, so drop the announced framing
		// and let the server re-frame the response.
		resp.Body = newScrubReader(resp.Body, st.scrubOrdered, st.scrubSecrets)
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		return nil
	}
	if resp.ContentLength > s.scrubMax {
		// Oversized: skipped with a warning (documented gap; extending
		// the stream scrubber to oversized bodies is a follow-up).
		s.warn("response scrub skipped for %s: body of %d bytes exceeds the %d byte scrub limit", host, resp.ContentLength, s.scrubMax)
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, s.scrubMax+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > s.scrubMax {
		// ContentLength lied; restore and skip scrubbing (warn so the
		// gap is visible).
		s.warn("response scrub skipped for %s: body exceeded the %d byte scrub limit", host, s.scrubMax)
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(data), resp.Body))
		return nil
	}
	scrubbed := ScrubBody(st.scrubOrdered, st.scrubSecrets, data)
	// The body length may change: keep the announced Content-Length in
	// sync (a stale header makes the server reset the connection).
	resp.Header.Set("Content-Length", strconv.Itoa(len(scrubbed)))
	resp.Body = io.NopCloser(bytes.NewReader(scrubbed))
	resp.ContentLength = int64(len(scrubbed))
	return nil
}

// scrubChunk is the read chunk size of the streaming scrubber.
const scrubChunk = 32 << 10

// auditBodyLimit bounds the request body HashRequestBody hashes in
// full; larger bodies are recorded as "oversize" (the body hash is an
// audit/approval binding, not a completeness guarantee).
const auditBodyLimit = 64 << 10

// auditRecord logs one entry (a nil audit log disables auditing);
// logging failures are warnings — the broker never dies over a full
// disk, but the finding is surfaced.
func (s *Server) auditRecord(e AuditEntry) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Log(e); err != nil {
		s.warn("audit log: %v", err)
	}
}

// ruleIDs renders the matched rule IDs for the audit trail.
func ruleIDs(dec Decision) string {
	if len(dec.Matched) == 0 {
		return ""
	}
	ids := make([]string, 0, len(dec.Matched))
	for _, r := range dec.Matched {
		ids = append(ids, r.ID)
	}
	return strings.Join(ids, ",")
}

// checkApproval enforces the approval gate for one request (E11S2).
// EVERY matched approval rule must approve: dec.Keys is the union of
// the matched rules' keys, so an approval for one rule never carries
// the secrets of a stricter rule — any denial denies the request. A
// once-grant is consumed only after every rule has approved (a denied
// request must not burn it; the consumption is durable — a persist
// failure denies). The provider path is FAIL-CLOSED: a nil provider, a
// provider error or a provider denial all deny. The returned reason is
// value-free (audit + error messages).
func (s *Server) checkApproval(r *http.Request, dec Decision, host, reqPath, bodyHash string) (approved bool, ruleID, reason string) {
	var pendingOnce []Grant
	// queuedOnce guards against duplicate consumption: two
	// structurally identical rules compile to the SAME rule ID (the
	// ID excludes neither the duplication nor identical fields), so
	// both copies land in dec.Matched and Match returns the SAME
	// once-grant for both. Queueing the grant twice would make the
	// second Consume see it already used and DENY a legitimate
	// request; each grant key is consumed at most once.
	queuedOnce := map[string]bool{}
	for _, rule := range dec.Matched {
		if rule.Approval == nil || !rule.Approval.Enabled {
			continue
		}
		req := NewApprovalRequest(rule.ID, *rule.Approval, r.Method, host, reqPath, bodyHash, time.Now())
		if s.grants != nil {
			if g, ok := s.grants.Match(req, s.sessionID, time.Now()); ok {
				if g.Lifetime == ApprovalOnce {
					// Consumption is deferred until every rule has
					// approved; a duplicated rule ID must not queue
					// the same grant key twice.
					if !queuedOnce[g.Key] {
						queuedOnce[g.Key] = true
						pendingOnce = append(pendingOnce, g)
					}
				}
				continue
			}
		}
		if s.provider == nil {
			return false, rule.ID, "no approval provider available (fail-closed)"
		}
		ok, err := s.provider.Approve(r.Context(), req)
		if err != nil {
			return false, rule.ID, "approval provider unavailable (fail-closed)"
		}
		if !ok {
			return false, rule.ID, "approval provider denied"
		}
	}
	// Every matched approval rule approved: consume the deferred
	// once-grants. A consumption failure (revoked in the meantime,
	// concurrently used, or not persistable) denies the request —
	// fail-closed.
	for _, g := range pendingOnce {
		if !s.grants.Consume(g.Key) {
			return false, g.RuleID, "once grant could not be consumed (revoked, concurrently used or not persistable)"
		}
	}
	return true, "", ""
}

// scrubReader stream-scrubs known secrets out of a response body of
// unknown length (chunked). It mirrors the internal/streamredact
// holdback design with the same longest-first exact-string matching
// contract as ScrubBody: bytes are buffered, scrubbed and released,
// while a trailing run that is a proper prefix of a registered secret
// is held back until a later read (or the end of the stream) decides
// it. At end of stream a held-back partial secret is masked with the
// replacement of the secret it extends (fail-safe, like the
// streamredact drain).
//
// A scrubReader is single-use (one response body) and not safe for
// concurrent use.
type scrubReader struct {
	r       io.ReadCloser
	ordered []string          // secrets, longest-first
	toPh    map[string]string // secret -> placeholder
	maxHold int               // one byte shorter than the longest secret

	chunk []byte // scratch buffer for underlying reads
	raw   []byte // unscrubbed bytes not yet decided
	out   []byte // scrubbed bytes ready to read
	err   error  // first underlying error, if any
	eof   bool
}

// newScrubReader returns a scrubReader over r, replacing every
// occurrence of the longest-first ordered secrets with their
// placeholder.
func newScrubReader(r io.ReadCloser, ordered []string, toPh map[string]string) *scrubReader {
	maxHold := 0
	if len(ordered) > 0 {
		maxHold = len(ordered[0]) - 1
	}
	return &scrubReader{
		r:       r,
		ordered: ordered,
		toPh:    toPh,
		maxHold: maxHold,
		chunk:   make([]byte, scrubChunk),
	}
}

// Read implements io.Reader: it returns scrubbed bytes, blocking on
// the underlying body as needed and holding back any tail that could
// still grow into a secret.
func (z *scrubReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(z.out) == 0 && !z.eof {
		z.fill()
	}
	if len(z.out) > 0 {
		n := copy(p, z.out)
		z.out = z.out[n:]
		return n, nil
	}
	if z.err != nil {
		return 0, z.err
	}
	return 0, io.EOF
}

// Close closes the underlying body.
func (z *scrubReader) Close() error { return z.r.Close() }

// fill pulls one chunk from the underlying body, scrubs everything
// except the held-back partial-secret tail into out, and ends the
// stream at EOF or error (masking a residual partial secret).
func (z *scrubReader) fill() {
	n, err := z.r.Read(z.chunk)
	if n > 0 {
		z.raw = append(z.raw, z.chunk[:n]...)
		hold := z.retention()
		if flushable := len(z.raw) - hold; flushable > 0 {
			z.out = append(z.out, ScrubBody(z.ordered, z.toPh, z.raw[:flushable])...)
			z.raw = append(z.raw[:0], z.raw[flushable:]...)
		}
	}
	if err == nil {
		return
	}
	if !errors.Is(err, io.EOF) {
		z.err = err
	}
	// End of stream: flush the retained tail. Retention only holds a
	// proper prefix of a secret, so the tail cannot contain a complete
	// secret; mask it (fail-safe) like the streamredact drain.
	if len(z.raw) > 0 {
		z.out = append(z.out, z.maskTail(z.raw)...)
		z.raw = z.raw[:0]
	}
	z.eof = true
}

// retention returns how many trailing bytes of raw form a proper
// prefix of a registered secret (capped at one byte shorter than the
// longest secret): they cannot be decided yet and must not be
// released raw.
func (z *scrubReader) retention() int {
	limit := min(z.maxHold, len(z.raw))
	for n := limit; n > 0; n-- {
		tail := string(z.raw[len(z.raw)-n:])
		for _, sec := range z.ordered {
			if len(sec) > n && strings.HasPrefix(sec, tail) {
				return n
			}
		}
	}
	return 0
}

// maskTail replaces a residual tail (an incomplete secret prefix, see
// retention) with the replacement of the first registered secret it
// extends; a tail that continues no secret is released as-is
// (unreachable through the retention path).
func (z *scrubReader) maskTail(tail []byte) []byte {
	s := string(tail)
	for _, sec := range z.ordered {
		if len(sec) > len(s) && strings.HasPrefix(sec, s) {
			return []byte(z.toPh[sec])
		}
	}
	return tail
}

// handlePlain forwards plain-HTTP (absolute-form) proxy requests
// WITHOUT substitution and WITHOUT transforms: secrets are never sent
// in the clear (§7.2 injection is for verified public TLS hosts only;
// a transform would put a credential-derived header — e.g. HTTP Basic
// — on a clear-text wire, so transform rules do not apply here).
// Block and strict egress gates still apply — with the same
// request-level method/path scoping as the MITM leg, so a strict rule
// with a path glob cannot be bypassed over plain HTTP.
func (s *Server) handlePlain(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Hostname()
	// Request-level policy evaluation (same engine as the MITM leg).
	// dec.Keys is deliberately ignored: plain HTTP is never
	// substituted, only refused.
	st := s.state()
	reqPath := CanonicalizePath(r.URL.Path)
	dec := st.policy.Evaluate(r.Method, strings.ToLower(host), reqPath)
	switch {
	case dec.Block || st.policy.HostBlocked(host):
		s.auditRecord(AuditEntry{Host: host, Method: r.Method, Path: reqPath, Decision: AuditBlock, Reason: "blocked by rule"})
		http.Error(w, "proxy: blocked by rule", http.StatusForbidden)
		return
	case dec.StrictDeny || (st.policy.Egress() == EgressStrict && !st.policy.MatchHost(host)):
		s.auditRecord(AuditEntry{Host: host, Method: r.Method, Path: reqPath, Decision: AuditStrictDeny, Reason: "egress strict, no rule matches host"})
		http.Error(w, "proxy: egress strict, no rule matches host", http.StatusForbidden)
		return
	}
	// Approval gate (E11S2): the same fail-closed gate as the MITM leg
	// (a rule's approval requirement cannot be bypassed over plain
	// HTTP).
	var bodyHash string
	if r.Body != nil {
		data, err := io.ReadAll(io.LimitReader(r.Body, auditBodyLimit+1))
		if err != nil {
			http.Error(w, "proxy: cannot read request body", http.StatusBadRequest)
			return
		}
		bodyHash = HashRequestBody(data)
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(data), r.Body))
	}
	if approved, ruleID, reason := s.checkApproval(r, dec, strings.ToLower(host), reqPath, bodyHash); !approved {
		s.auditRecord(AuditEntry{Host: host, Method: r.Method, Path: reqPath, BodyHash: bodyHash, Rule: ruleID, Decision: AuditApprovalDenied, Reason: reason})
		http.Error(w, "proxy: approval required", http.StatusForbidden)
		return
	}
	s.auditRecord(AuditEntry{Host: host, Method: r.Method, Path: reqPath, BodyHash: bodyHash, Rule: ruleIDs(dec), Decision: AuditAllow})
	rp := &httputil.ReverseProxy{
		// The URL is already absolute (plain-HTTP proxy request); no
		// rewriting needed.
		Rewrite:   func(*httputil.ProxyRequest) {},
		Transport: s.transport,
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			s.warn("upstream error for %s: %v", r.URL.Host, err)
			http.Error(rw, "proxy: upstream error", http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

// hijack hijacks the child connection; it returns false (after a 500)
// when hijacking is unavailable.
func (s *Server) hijack(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, bool) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy: connection hijacking unavailable", http.StatusInternalServerError)
		return nil, nil, false
	}
	conn, bufrw, err := hj.Hijack()
	if err != nil {
		http.Error(w, "proxy: hijack failed", http.StatusInternalServerError)
		return nil, nil, false
	}
	return conn, bufrw, true
}

// relay blindly copies bytes between the child connection and the
// upstream (no TLS termination, no substitution).
func (s *Server) relay(client net.Conn, hostPort string) {
	s.track(client)
	defer func() {
		s.untrack(client)
		_ = client.Close()
	}()
	upstream, err := net.DialTimeout("tcp", hostPort, 30*time.Second)
	if err != nil {
		s.warn("tunnel dial %s failed: %v", hostPort, err)
		return
	}
	s.track(upstream)
	defer func() {
		s.untrack(upstream)
		_ = upstream.Close()
	}()
	go func() {
		_, _ = io.Copy(upstream, client)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	_, _ = io.Copy(client, upstream)
}

// splitConnectHost splits a CONNECT authority ("host:port") into host
// and port; a bare host (including bare IPv6) defaults to port 443.
func splitConnectHost(authority string) (host, port string, err error) {
	if authority == "" {
		return "", "", fmt.Errorf("proxy: empty CONNECT authority")
	}
	h, p, err := net.SplitHostPort(authority)
	if err != nil {
		return authority, "443", nil
	}
	return h, p, nil
}

// HostnameOrAddr returns the host part of a "host:port" pair (bare
// hosts pass through).
func HostnameOrAddr(hostPort string) string {
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		return h
	}
	return hostPort
}

// trackedConn wraps a connection so the server can close it on
// shutdown and untrack it when it closes itself.
type trackedConn struct {
	net.Conn
	s    *Server
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { c.s.untrack(c.Conn) })
	return c.Conn.Close()
}

// singleConnListener yields exactly one connection to http.Server and
// reports closure afterwards, so Serve unwinds while the connection's
// own goroutine keeps serving it until the client hangs up.
type singleConnListener struct {
	conn   net.Conn
	served atomic.Bool
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.served.CompareAndSwap(false, true) {
		return l.conn, nil
	}
	return nil, net.ErrClosed
}

func (l *singleConnListener) Addr() net.Addr { return l.conn.RemoteAddr() }
func (l *singleConnListener) Close() error   { return nil }

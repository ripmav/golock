package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

const testSecret = "REAL-VALUE-1"

// capturedRequest is what the fake origin saw.
type capturedRequest struct {
	Method  string
	Path    string
	Query   string
	Host    string
	Proto   string
	Headers http.Header
	Body    string
}

// harnessOpts customizes a test harness.
type harnessOpts struct {
	// rootDecs are header (root) decorator sources, e.g.
	// `@proxyConfig={egress="strict"}`.
	rootDecs []string
	// itemDecs are the API_KEY item's decorator sources; the default
	// is a single attached rule for the loopback origin.
	itemDecs []string
	// publicHost overrides the public-host gate (nil = the default
	// IsPublicHost checker).
	publicHost func(string) bool
	// originChunked makes the origin answer with a chunked body
	// (written in small flushed pieces, which also splits secrets
	// across chunk boundaries).
	originChunked bool
	// auditPath, when set, enables the per-session audit log there
	// (E11S2 tests); sessionID/provider/grants wire the approval and
	// audit surface of the server.
	auditPath string
	sessionID string
	provider  ApprovalProvider
	grants    *GrantStore
	// secrets overrides the resolved-values map handed to the server
	// (nil = the default API_KEY/OTHER_KEY map); the transform tests
	// use it for credential-format and credential-unavailable paths.
	secrets map[string]string
	// originBody is echoed back by the origin ("" = the default ok
	// JSON); set BEFORE the server starts (the handler reads it
	// concurrently) — the encoded-credential scrub test uses it.
	originBody string
	// bodyLimit overrides the server body limit (0 = the default);
	// the oversized-transform test uses a tiny limit.
	bodyLimit int64
}

// testHarness wires: fake origin (TLS, certificate minted by the test
// CA for 127.0.0.1) + proxy server (same CA, upstream trust = the CA)
// + child client (trusts the CA, routes through the proxy). Everything
// stays on loopback; no internet is used.
type testHarness struct {
	t        *testing.T
	ca       *CA
	caPool   *x509.CertPool
	policy   *Policy
	proxyURL *url.URL
	server   *Server
	originLn net.Listener

	originMu sync.Mutex
	captured capturedRequest
	// audit is the harness audit logger (nil when auditing is off).
	audit *AuditLogger
	// auditPath is the audit log location ("" = auditing off).
	auditPath string
	// originBody is echoed back by the origin (default: ok JSON).
	originBody string
	// originChunked forces chunked response framing (see harnessOpts).
	originChunked bool
}

func newHarness(t *testing.T, opts harnessOpts) *testHarness {
	t.Helper()
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	caPool, err := ca.CertPool()
	if err != nil {
		t.Fatalf("CertPool: %v", err)
	}

	// Policy from a fixture config: API_KEY with the given
	// decorators (default: an attached rule for 127.0.0.1).
	cfg := &load.Config{}
	if len(opts.rootDecs) > 0 {
		cfg.RootDecorators = map[string][]*envspec.Decorator{}
		for _, src := range opts.rootDecs {
			cfg.RootDecorators["/proj/.env.schema"] = append(cfg.RootDecorators["/proj/.env.schema"], mustDec(t, src))
		}
	}
	itemDecs := opts.itemDecs
	if itemDecs == nil {
		itemDecs = []string{`@proxy={domain="127.0.0.1", keys=["OTHER_KEY"]}`}
	}
	item := &load.Item{Key: "API_KEY", RawValue: testSecret}
	for _, src := range itemDecs {
		item.Decorators = append(item.Decorators, mustDec(t, src))
	}
	cfg.Set(item)
	// A second sensitive item so tests can exercise multi-placeholder
	// conflicts.
	cfg.Set(&load.Item{Key: "OTHER_KEY", RawValue: "REAL-VALUE-2"})
	policy, err := NewPolicy(cfg, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	h := &testHarness{t: t, ca: ca, caPool: caPool, policy: policy, originChunked: opts.originChunked, auditPath: opts.auditPath, originBody: opts.originBody}

	// Fake origin: TLS server whose certificate is minted by the test
	// CA for 127.0.0.1; the proxy verifies it against that CA.
	originCert, err := ca.Issue("127.0.0.1", time.Now().Add(-time.Hour), time.Now().Add(72*time.Hour))
	if err != nil {
		t.Fatalf("origin cert: %v", err)
	}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h.originMu.Lock()
		h.captured = capturedRequest{
			Method:  r.Method,
			Path:    r.URL.Path,
			Query:   r.URL.RawQuery,
			Host:    r.Host,
			Proto:   r.Proto,
			Headers: r.Header.Clone(),
			Body:    string(body),
		}
		h.originMu.Unlock()
		respBody := h.originBody
		if respBody == "" {
			respBody = `{"status":"ok"}`
		}
		w.Header().Set("Content-Type", "application/json")
		if h.originChunked {
			// Chunked framing: write the body in small flushed pieces
			// (the flushes force chunked encoding; the 4-byte pieces
			// also split secrets across chunk boundaries).
			flusher, _ := w.(http.Flusher)
			for i := 0; i < len(respBody); i += 4 {
				_, _ = io.WriteString(w, respBody[i:min(i+4, len(respBody))])
				if flusher != nil {
					flusher.Flush()
				}
			}
		} else {
			_, _ = io.WriteString(w, respBody)
		}
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{originCert}}
	origin.StartTLS()
	h.originLn = origin.Listener
	t.Cleanup(func() { origin.Close() })

	// Proxy server.
	var audit *AuditLogger
	if opts.auditPath != "" {
		var err error
		audit, err = NewAuditLogger(opts.auditPath, opts.sessionID)
		if err != nil {
			t.Fatalf("NewAuditLogger: %v", err)
		}
		t.Cleanup(func() { _ = audit.Close() })
		h.audit = audit
	}
	// Resolved values handed to the server (the harness default or the
	// test override).
	serverSecrets := opts.secrets
	if serverSecrets == nil {
		serverSecrets = map[string]string{
			"API_KEY":   testSecret,
			"OTHER_KEY": "REAL-VALUE-2",
		}
	}
	server, err := NewServer(ServerOptions{
		Policy:          policy,
		Secrets:         serverSecrets,
		BodyLimit:       opts.bodyLimit,
		CA:              ca,
		UpstreamRootCAs: caPool,
		PublicHost:      opts.publicHost,
		Audit:           audit,
		SessionID:       opts.sessionID,
		Provider:        opts.provider,
		Grants:          opts.grants,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h.server = server
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(proxyLn) }()
	t.Cleanup(func() {
		_ = server.Close()
		select {
		case err := <-serveErr:
			if err != nil {
				t.Errorf("proxy Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("proxy Serve did not return after Close")
		}
	})
	h.proxyURL = &url.URL{Scheme: "http", Host: proxyLn.Addr().String()}
	return h
}

func newTestHarness(t *testing.T, itemDecs ...string) *testHarness {
	t.Helper()
	// The default harness runs on loopback with the public-host gate
	// overridden to always-public (the gate itself is tested by
	// TestServerNonPublicHostNeverInjected with the default checker).
	// The default harness audits into a temp file (session
	// "test-session"): every harness run exercises the audit path,
	// and the never-values leak test can inspect the log.
	opts := harnessOpts{
		publicHost: func(string) bool { return true },
		auditPath:  filepath.Join(t.TempDir(), "audit.log"),
		sessionID:  "test-session",
	}
	if len(itemDecs) > 0 {
		opts.itemDecs = itemDecs
	}
	return newHarness(t, opts)
}

// childClient returns the "untrusted child" HTTP client: it only
// trusts the ephemeral CA and routes through the proxy.
func (h *testHarness) childClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(h.proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: h.caPool},
		},
		Timeout: 10 * time.Second,
	}
}

func (h *testHarness) originAddr() string { return h.originLn.Addr().String() }

func (h *testHarness) placeholder() string {
	return h.policy.Item("API_KEY").Placeholder
}

func (h *testHarness) otherPlaceholder() string {
	return h.policy.Item("OTHER_KEY").Placeholder
}

func (h *testHarness) capturedRequest() capturedRequest {
	h.originMu.Lock()
	defer h.originMu.Unlock()
	return h.captured
}

func (h *testHarness) setOriginBody(body string) {
	h.originMu.Lock()
	h.originBody = body
	h.originMu.Unlock()
}

// TestServerEndToEndInjection is the core acceptance test: a matched
// request gets the REAL value injected at the network boundary; the
// child (which only ever held the placeholder) never sees the secret.
// It also pins HTTP/1.1 on the matched host and Host preservation.
func TestServerEndToEndInjection(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}

	captured := h.capturedRequest()
	if got := captured.Headers.Get("Authorization"); got != "Bearer "+testSecret {
		t.Errorf("origin saw Authorization %q, want the real value injected", got)
	}
	if strings.Contains(string(body), testSecret) {
		t.Errorf("response leaked the secret: %s", body)
	}
	if captured.Proto != "HTTP/1.1" {
		t.Errorf("origin proto = %q, want HTTP/1.1 (MITM is HTTP/1.1 only)", captured.Proto)
	}
	if captured.Host != h.originAddr() {
		t.Errorf("origin Host = %q, want %q", captured.Host, h.originAddr())
	}
	// The child never received the secret anywhere in the exchange.
	if strings.Contains(string(body), testSecret) {
		t.Errorf("child saw the secret in the response: %s", body)
	}
}

func TestServerNeverSubstituteHeadersEndToEnd(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	ph := h.placeholder()
	req.Header.Set("Authorization", "Bearer "+ph)
	req.Header.Set("Cookie", "session="+ph)
	req.Header.Set("X-Forwarded-For", ph)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	captured := h.capturedRequest()
	if got := captured.Headers.Get("Authorization"); got != "Bearer "+testSecret {
		t.Errorf("Authorization = %q, want injected", got)
	}
	if got := captured.Headers.Get("Cookie"); got != "session="+ph {
		t.Errorf("Cookie = %q, want the placeholder untouched", got)
	}
	// X-Forwarded-* is a never-substitute header: the mutator never
	// substitutes into it (unit-tested). ReverseProxy's Rewrite path
	// strips client-provided forwarding headers (Go's security
	// default), so the origin sees none — either way the secret must
	// not appear there.
	if got := captured.Headers.Get("X-Forwarded-For"); strings.Contains(got, testSecret) {
		t.Errorf("X-Forwarded-For = %q, must never carry the secret", got)
	}
}

func TestServerConflictIs403(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	// Two distinct placeholders in one header target violate the
	// one-substitution-per-target rule → 403.
	req.Header.Set("X-Multi", h.placeholder()+"|"+h.otherPlaceholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
	if h.capturedRequest().Method != "" {
		t.Error("origin was called despite the 403")
	}
}

func TestServerPathQueryBodySubstitution(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t,
		`@proxy={domain="127.0.0.1", substituteIn=["path", "query", "body:*"]}`,
	)
	client := h.childClient()
	ph := h.placeholder()

	req, err := http.NewRequest("POST",
		"https://"+h.originAddr()+"/v1/"+ph+"/data?token="+ph+"&other=keep",
		strings.NewReader(`{"k":"`+ph+`","keep":"x"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	captured := h.capturedRequest()
	if captured.Path != "/v1/"+testSecret+"/data" {
		t.Errorf("path = %q", captured.Path)
	}
	if captured.Query != "other=keep&token="+url.QueryEscape(testSecret) {
		t.Errorf("query = %q", captured.Query)
	}
	if !strings.Contains(captured.Body, testSecret) || strings.Contains(captured.Body, ph) {
		t.Errorf("body = %q, want substituted", captured.Body)
	}
	if !strings.Contains(captured.Body, "keep") {
		t.Errorf("body = %q, want untouched parts kept", captured.Body)
	}
}

func TestServerStrictUnmatchedRefused(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{
		rootDecs:   []string{`@proxyConfig={egress="strict"}`},
		publicHost: func(string) bool { return true },
	})
	client := h.childClient()

	// Plain HTTP to a host with no matching rule: refused with 403 by
	// the proxy (no dial needed).
	resp, err := client.Get("http://127.0.0.2:9/anything")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("plain status = %d, want 403", resp.StatusCode)
	}

	// CONNECT to a host with no matching rule: refused with 403.
	_, err = client.Get("https://127.0.0.2:9/anything")
	if err == nil {
		t.Fatal("expected the CONNECT to be refused")
	}
	if !strings.Contains(err.Error(), "403") && !strings.Contains(strings.ToLower(err.Error()), "forbidden") {
		t.Errorf("CONNECT error = %v, want a 403 refusal", err)
	}

	// The matched host still works in strict mode.
	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("matched Do: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("matched status = %d, want 200", resp2.StatusCode)
	}
	if got := h.capturedRequest().Headers.Get("Authorization"); got != "Bearer "+testSecret {
		t.Errorf("matched Authorization = %q", got)
	}
}

func TestServerStrictMatchedHostUnmatchedPath403(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{
		rootDecs:   []string{`@proxyConfig={egress="strict"}`},
		itemDecs:   []string{`@proxy={domain="127.0.0.1", path="/v1/*"}`},
		publicHost: func(string) bool { return true },
	})
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v2/secret", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403 (strict, path does not match)", resp.StatusCode)
	}
	if h.capturedRequest().Method != "" {
		t.Error("origin was called despite the 403")
	}
}

func TestServerBlockRuleWins(t *testing.T) {
	t.Parallel()
	t.Run("CONNECT-level block", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t, harnessOpts{
			itemDecs: []string{`@proxy={domain="127.0.0.1", block=true}`},
		})
		client := h.childClient()
		_, err := client.Get("https://" + h.originAddr() + "/v1/data")
		if err == nil {
			t.Fatal("expected the CONNECT to be refused")
		}
		if !strings.Contains(err.Error(), "403") && !strings.Contains(strings.ToLower(err.Error()), "forbidden") {
			t.Errorf("error = %v, want a 403 refusal", err)
		}
	})
	t.Run("trailing-dot host is blocked by a wildcard block rule", func(t *testing.T) {
		t.Parallel()
		// Regression (bug review 1, HIGH): "CONNECT evil.com.:443" with
		// "block *.evil.com" must be refused. Without trailing-dot
		// normalization in MatchDomain the dotted host slipped past the
		// block gate, was treated as public (IsPublicHost trims the
		// dot) and MITM'd — and Go's x509.VerifyHostname accepts a SAN
		// evil.com for evil.com. — so the injected secret would have
		// reached the excluded host.
		h := newHarness(t, harnessOpts{
			publicHost: func(string) bool { return true },
			itemDecs:   []string{`@proxy={domain="*.evil.com", block=true}`},
		})
		client := h.childClient()
		_, err := client.Get("https://evil.com.:443/v1/data")
		if err == nil {
			t.Fatal("expected the CONNECT to evil.com. to be refused")
		}
		if !strings.Contains(err.Error(), "403") && !strings.Contains(strings.ToLower(err.Error()), "forbidden") {
			t.Errorf("error = %v, want a 403 refusal", err)
		}
	})
	t.Run("multi-dot host is blocked by a wildcard block rule", func(t *testing.T) {
		t.Parallel()
		// Regression (bug review 1, round 2): "CONNECT evil.com..:443"
		// with "block *.evil.com" must be refused. TrimSuffix removed
		// only ONE dot, so the double-dot form slipped past the block
		// gate and was MITM'd with secrets injected.
		h := newHarness(t, harnessOpts{
			publicHost: func(string) bool { return true },
			itemDecs:   []string{`@proxy={domain="*.evil.com", block=true}`},
		})
		client := h.childClient()
		_, err := client.Get("https://evil.com..:443/v1/data")
		if err == nil {
			t.Fatal("expected the CONNECT to evil.com.. to be refused")
		}
		if !strings.Contains(err.Error(), "403") && !strings.Contains(strings.ToLower(err.Error()), "forbidden") {
			t.Errorf("error = %v, want a 403 refusal", err)
		}
	})
	t.Run("zone-dot block rule blocks the bare host", func(t *testing.T) {
		t.Parallel()
		// Mirror face: a block rule written with a trailing zone dot is
		// not inert — it blocks the bare host.
		h := newHarness(t, harnessOpts{
			publicHost: func(string) bool { return true },
			itemDecs:   []string{`@proxy={domain="127.0.0.1.", block=true}`},
		})
		client := h.childClient()
		_, err := client.Get("https://" + h.originAddr() + "/v1/data")
		if err == nil {
			t.Fatal("expected the CONNECT to be refused (zone-dot block rule)")
		}
		if !strings.Contains(err.Error(), "403") && !strings.Contains(strings.ToLower(err.Error()), "forbidden") {
			t.Errorf("error = %v, want a 403 refusal", err)
		}
	})
	t.Run("path-scoped block rule blocks the host at CONNECT", func(t *testing.T) {
		t.Parallel()
		// A block rule's domain matches at CONNECT time (the path is
		// unknown there), so the whole host is refused — block always
		// wins, at the coarsest available granularity.
		h := newHarness(t, harnessOpts{
			publicHost: func(string) bool { return true },
			itemDecs: []string{
				`@proxy={domain="127.0.0.1", path="/admin/*", block=true}`,
				`@proxy={domain="127.0.0.1", path="/v1/*"}`,
			},
		})
		client := h.childClient()
		_, err := client.Get("https://" + h.originAddr() + "/v1/data")
		if err == nil {
			t.Fatal("expected the CONNECT to be refused (block rule matches the domain)")
		}
		if !strings.Contains(err.Error(), "403") && !strings.Contains(strings.ToLower(err.Error()), "forbidden") {
			t.Errorf("error = %v, want a 403 refusal", err)
		}
	})
}

func TestServerPermissiveUnmatchedTunnelsBlindly(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)

	// A plain echo listener on a rule-less loopback address: the IPv6
	// loopback [::1] does not match the rule domain (127.0.0.1) but is
	// loopback-resolvable on every platform (127.0.0.2 is not
	// guaranteed, e.g. macOS — a skip there would silently drop this
	// coverage, so a listen failure is a hard error).
	echoLn, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatalf("listen [::1]: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	// CONNECT through the proxy to the rule-less host: permissive mode
	// tunnels blindly (no MITM, no substitution) — the echo server
	// receives the raw bytes.
	conn, err := net.DialTimeout("tcp", h.proxyURL.Host, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	target := echoLn.Addr().String()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("writing CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	status, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("reading CONNECT response: %v", err)
	}
	if status.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200 (tunnel, not 403)", status.StatusCode)
	}
	payload := "HELLO-" + h.placeholder()
	if _, err := fmt.Fprint(conn, payload); err != nil {
		t.Fatalf("writing: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("reading echo: %v", err)
	}
	if string(buf) != payload {
		t.Errorf("echo = %q, want %q (bytes must pass through unsubstituted)", buf, payload)
	}
}

func TestServerPlainHTTPPassesThroughUnsubstituted(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	client := h.childClient()

	// A plain-HTTP origin (the TLS origin cannot serve plain HTTP).
	var plainMu sync.Mutex
	var plainCaptured http.Header
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainMu.Lock()
		plainCaptured = r.Header.Clone()
		plainMu.Unlock()
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}))
	defer plain.Close()

	// Plain HTTP through the proxy: forwarded WITHOUT injection (secrets
	// never travel in the clear); the placeholder passes through.
	ph := h.placeholder()
	req, err := http.NewRequest("GET", plain.URL+"/plain", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	plainMu.Lock()
	got := plainCaptured.Get("Authorization")
	plainMu.Unlock()
	if got != "Bearer "+ph {
		t.Errorf("Authorization = %q, want the placeholder untouched (no injection on plain HTTP)", got)
	}
}

func TestServerStrictPlainHTTPPathScoped403(t *testing.T) {
	t.Parallel()
	// Regression (bug review 1, MED): in strict mode a rule scoped to
	// path="/v1/*" must refuse plain-HTTP requests to other paths too
	// (request-level Evaluate, same engine as the MITM leg) — not just
	// rule-less hosts.
	h := newHarness(t, harnessOpts{
		rootDecs:   []string{`@proxyConfig={egress="strict"}`},
		itemDecs:   []string{`@proxy={domain="127.0.0.1", path="/v1/*"}`},
		publicHost: func(string) bool { return true },
	})
	client := h.childClient()

	// A plain-HTTP origin on the matched host.
	var plainMu sync.Mutex
	var plainCaptured http.Header
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainMu.Lock()
		plainCaptured = r.Header.Clone()
		plainMu.Unlock()
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}))
	defer plain.Close()

	// Unmatched path on the matched host in strict mode: 403.
	resp, err := client.Get(plain.URL + "/v2/secret")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("unmatched-path plain status = %d, want 403 (strict, path does not match)", resp.StatusCode)
	}
	plainMu.Lock()
	called := plainCaptured != nil
	plainMu.Unlock()
	if called {
		t.Error("plain origin was called despite the 403")
	}

	// Matched path: forwarded WITHOUT substitution (plain HTTP never
	// carries secrets).
	ph := h.placeholder()
	req, err := http.NewRequest("GET", plain.URL+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+ph)
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("matched-path plain status = %d, want 200", resp2.StatusCode)
	}
	plainMu.Lock()
	got := plainCaptured.Get("Authorization")
	plainMu.Unlock()
	if got != "Bearer "+ph {
		t.Errorf("Authorization = %q, want the placeholder untouched (no injection on plain HTTP)", got)
	}
}

func TestServerNonPublicHostNeverInjected(t *testing.T) {
	t.Parallel()
	// Default public-host gate: 127.0.0.1 is NOT public, so even with
	// an explicit rule for it the proxy tunnels blindly and never
	// injects. The child still completes TLS (the origin certificate is
	// minted by the same CA and trusted by the child) — but the origin
	// sees the placeholder, proving injection was refused.
	h := newHarness(t, harnessOpts{ /* publicHost nil → IsPublicHost */ })
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	ph := h.placeholder()
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	captured := h.capturedRequest()
	if got := captured.Headers.Get("Authorization"); got != "Bearer "+ph {
		t.Errorf("Authorization = %q, want the placeholder (injection refused on a non-public host)", got)
	}
}

func TestServerChildNotTrustingCAFails(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	// A child that does NOT trust the ephemeral CA cannot validate the
	// per-host certificate: the MITM chain is only trusted via the CA.
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(h.proxyURL)},
		Timeout:   10 * time.Second,
	}
	_, err := client.Get("https://" + h.originAddr() + "/v1/data")
	if err == nil {
		t.Fatal("expected a TLS verification failure for a child not trusting the CA")
	}
}

func TestServerResponseScrubbing(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	// Defense in depth: an upstream echoing a secret back gets it
	// scrubbed to the placeholder before the child sees it.
	h.setOriginBody(`{"token":"` + testSecret + `"}`)
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), testSecret) {
		t.Errorf("child saw the secret in the response: %s", body)
	}
	if !strings.Contains(string(body), h.placeholder()) {
		t.Errorf("response = %q, want the scrubbed placeholder", body)
	}
}

func TestServerChunkedResponseScrubbed(t *testing.T) {
	t.Parallel()
	// Regression (bug review 1, MED): a chunked (unknown-length) body
	// echoing a secret used to skip response scrubbing entirely, so the
	// secret reached the child verbatim. The stream scrubber must catch
	// it — including when the 4-byte harness chunks split the secret.
	h := newHarness(t, harnessOpts{
		publicHost:    func(string) bool { return true },
		originChunked: true,
	})
	h.setOriginBody(`{"token":"` + testSecret + `","pad":"0123456789abcdef"}`)
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), testSecret) {
		t.Errorf("child saw the secret in the chunked response: %s", body)
	}
	if !strings.Contains(string(body), h.placeholder()) {
		t.Errorf("response = %q, want the scrubbed placeholder", body)
	}
}

// chunkPipe is an io.Reader yielding pre-split chunks (one per Read),
// then io.EOF — used to drive the streaming scrubber with secrets
// split across chunk boundaries.
type chunkPipe struct{ chunks [][]byte }

func (c *chunkPipe) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	chunk := c.chunks[0]
	c.chunks = c.chunks[1:]
	n := copy(p, chunk)
	return n, nil
}

func TestScrubReaderStreamScrub(t *testing.T) {
	t.Parallel()
	ordered := []string{"REAL-VALUE-1", "SHORT"}
	toPh := map[string]string{"REAL-VALUE-1": "PH1", "SHORT": "PH2"}

	t.Run("secret split across chunks is scrubbed", func(t *testing.T) {
		t.Parallel()
		z := newScrubReader(io.NopCloser(&chunkPipe{chunks: [][]byte{
			[]byte("xxx REAL-"),
			[]byte("VALUE-1 yyy SHORT"),
		}}), ordered, toPh)
		got, err := io.ReadAll(z)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(got) != "xxx PH1 yyy PH2" {
			t.Errorf("got %q, want %q", got, "xxx PH1 yyy PH2")
		}
	})

	t.Run("partial secret at end of stream is masked", func(t *testing.T) {
		t.Parallel()
		z := newScrubReader(io.NopCloser(&chunkPipe{chunks: [][]byte{
			[]byte("abc REAL-VAL"),
		}}), ordered, toPh)
		got, err := io.ReadAll(z)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(got) != "abc PH1" {
			t.Errorf("got %q, want %q (the partial secret must be masked)", got, "abc PH1")
		}
	})

	t.Run("clean body passes through", func(t *testing.T) {
		t.Parallel()
		z := newScrubReader(io.NopCloser(&chunkPipe{chunks: [][]byte{
			[]byte(`{"status":"ok"}`),
		}}), ordered, toPh)
		got, err := io.ReadAll(z)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(got) != `{"status":"ok"}` {
			t.Errorf("got %q", got)
		}
	})

	t.Run("underlying error surfaces after buffered data", func(t *testing.T) {
		t.Parallel()
		z := newScrubReader(io.NopCloser(&errReader{first: []byte("data "), err: errBoom}), ordered, toPh)
		got, err := io.ReadAll(z)
		if !errors.Is(err, errBoom) {
			t.Fatalf("err = %v, want %v", err, errBoom)
		}
		if string(got) != "data " {
			t.Errorf("got %q, want the buffered data before the error", got)
		}
	})
}

var errBoom = errors.New("boom")

type errReader struct {
	first []byte
	err   error
	done  bool
}

func (e *errReader) Read(p []byte) (int, error) {
	if !e.done {
		e.done = true
		return copy(p, e.first), nil
	}
	return 0, e.err
}

func TestServerPerHostCertMinting(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	// The per-host certificate for the origin host is minted from the
	// ephemeral CA, verifies against it, and is cached (auto re-mint
	// tested in the cert unit tests).
	cert, err := h.server.minter.Get("127.0.0.1")
	if err != nil {
		t.Fatalf("minter.Get: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parsing leaf: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: h.caPool, CurrentTime: time.Now()}); err != nil {
		t.Errorf("per-host certificate does not verify against the CA: %v", err)
	}
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("leaf IP SANs = %v", leaf.IPAddresses)
	}
	// A second Get returns the cached certificate.
	cert2, err := h.server.minter.Get("127.0.0.1")
	if err != nil {
		t.Fatalf("minter.Get: %v", err)
	}
	if string(cert.Certificate[0]) != string(cert2.Certificate[0]) {
		t.Error("per-host certificate was not cached")
	}
}

func TestServerCAPEMHasNoPrivateKey(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	pem := h.ca.PEM()
	if !strings.Contains(string(pem), "BEGIN CERTIFICATE") {
		t.Error("CA PEM has no certificate block")
	}
	if strings.Contains(string(pem), "PRIVATE KEY") {
		t.Error("CA PEM contains a private key — secrets must stay in memory")
	}
}

func mustDec(t *testing.T, src string) *envspec.Decorator {
	t.Helper()
	dec, err := envspec.ParseDecorator(src)
	if err != nil {
		t.Fatalf("parsing decorator %q: %v", src, err)
	}
	return dec
}

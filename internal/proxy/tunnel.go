package proxy

// The WebSocket tunnel (WP E11S4): the data plane that exposes an
// --expose'd proxy to remote sandboxes.
//
// Design (clean-room decisions, documented in docs/tasks/E11S4.log.md):
//
//   - Each WS connection carries ONE proxied byte stream (like a
//     SOCKS-less stream bridge): the sandbox-side TunnelListener
//     accepts local child connections and dials the host-side
//     TunnelEndpoint over WebSocket; every accepted local connection
//     is bridged to a fresh WS connection. The bridge terminates at
//     the daemon's OWN loopback proxy listener, so everything through
//     the tunnel meets the proxy's rules engine, substitution and
//     approval gates unchanged — the tunnel is transport, never a
//     bypass.
//   - Authentication: the upgrade request must carry
//     `Authorization: Bearer <data-plane token>`; the token is
//     validated in constant time BEFORE the upgrade (an unauthenticated
//     peer never gets a WebSocket, and never reaches the proxy).
//   - The endpoint serves NOTHING but the tunnel on its own listener
//     (the daemon's main proxy listener stays loopback-only): no HTTP
//     API, no status path, no static content.
//   - TLS: the client dials ws:// or wss:// — for a tunnel across an
//     untrusted network use wss:// (the endpoint side terminates TLS
//     via whatever front-end the operator runs; golock ships the
//     loopback/listener binding and lets the operator put a TLS
//     terminator in front, documented).

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// tunnelPumpChunk bounds one streamed chunk (TCP -> WS message). The
// tunnel streams; chunking keeps memory bounded and latency low.
const tunnelPumpChunk = 32 * 1024

// TunnelEndpoint is the host side of the tunnel: an http.Handler that
// upgrades authenticated WebSocket connections and bridges each one to
// the local TCP target (ProxyURL — the daemon's own proxy listener).
type TunnelEndpoint struct {
	// ProxyURL is the local proxy the tunnel bridges to
	// (e.g. http://127.0.0.1:53000).
	ProxyURL string
	// Token is the issued data-plane token. An empty token refuses
	// every connection (fail-closed: never bridge unauthenticated).
	Token string
}

// ServeHTTP implements http.Handler: bearer-token check, WebSocket
// upgrade, then the stream bridge.
func (t *TunnelEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if t.Token == "" {
		// Fail-closed: an endpoint without a token bridges nothing.
		http.Error(w, "tunnel not configured", http.StatusServiceUnavailable)
		return
	}
	if !TokensEqual(bearerToken(r), t.Token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ws, err := wsUpgradeServer(w, r)
	if err != nil {
		http.Error(w, "websocket upgrade failed", http.StatusBadRequest)
		return
	}
	hostPort, err := tunnelTargetHostPort(t.ProxyURL)
	if err != nil {
		// The upgrade response already hijacked the connection: the
		// only channel left is the WebSocket itself — no http.Error
		// (a no-op on a hijacked writer); close and return.
		_ = ws.Close()
		return
	}
	target, err := net.DialTimeout("tcp", hostPort, 10*time.Second)
	if err != nil {
		_ = ws.WriteClose(1011, "target unreachable")
		_ = ws.Close()
		return
	}
	bridgeTunnel(ws, target)
}

// TunnelAddrLoopback reports whether a listener address binds loopback
// only (127.0.0.0/8 or ::1). An empty or non-IP host (e.g. ":8080" =
// all interfaces, "0.0.0.0:8080") is NOT loopback; an unparseable
// address is conservatively NOT loopback (the caller warns).
func TunnelAddrLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// tunnelTargetHostPort extracts the host:port from a proxy URL.
func tunnelTargetHostPort(proxyURL string) (string, error) {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return "", fmt.Errorf("proxy: parsing the tunnel target URL: %w", err)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		// Default ports for the bridge target are unusual, but accept
		// them for completeness.
		switch u.Scheme {
		case "http":
			host, port = u.Hostname(), "80"
		case "https":
			host, port = u.Hostname(), "443"
		default:
			return "", fmt.Errorf("proxy: tunnel target URL %q has no port", proxyURL)
		}
	}
	return net.JoinHostPort(host, port), nil
}

// bearerToken extracts the bearer token from an Authorization header.
func bearerToken(r *http.Request) string {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(h[len(prefix):])
}

// bridgeTunnel pumps one WS connection and one TCP connection against
// each other until either side ends; both are then closed. The
// returned channel is closed when the bridge fully ended.
func bridgeTunnel(ws *wsConn, target net.Conn) <-chan struct{} {
	var wg sync.WaitGroup
	wg.Add(2)
	finished := make(chan struct{})
	// close-once via sync.Once: both pumps defer closeDone, and two
	// pumps exiting at the same instant must not race on the conn
	// closes (bug review 1 round 1 — a double close of the done
	// channel panicked the daemon; the vestigial done channel was
	// removed in round 2 — nothing ever read it).
	var closeOnce sync.Once
	closeDone := func() {
		closeOnce.Do(func() {
			_ = ws.Close()
			_ = target.Close()
		})
	}
	// WS -> TCP.
	go func() {
		defer wg.Done()
		defer closeDone()
		for {
			op, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if op == wsOpClose {
				return
			}
			if _, werr := target.Write(data); werr != nil {
				return
			}
		}
	}()
	// TCP -> WS.
	go func() {
		defer wg.Done()
		defer closeDone()
		buf := make([]byte, tunnelPumpChunk)
		for {
			n, rerr := target.Read(buf)
			if n > 0 {
				if werr := ws.WriteMessage(wsOpBinary, buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		closeDone()
		close(finished)
	}()
	// finished is closed when the bridge fully ended (both pumps
	// exited and both conns closed); callers that must observe the end
	// (tests) wait on it, the serve path ignores it.
	return finished
}

// TunnelListener is the sandbox side of the tunnel: a local listener
// that bridges every accepted connection to the host-side
// TunnelEndpoint over a fresh WebSocket connection. Sandboxed children
// wire HTTP(S)_PROXY to the listener's address exactly as they would
// to a local proxy.
//
// The listener SELF-ACCEPTS: a background goroutine accepts local
// connections and queues them (like http.Server), so children may
// connect at any time; Accept pulls from the queue and establishes the
// WebSocket bridge.
type TunnelListener struct {
	ln      net.Listener
	wsURL   string
	token   string
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	cond    *sync.Cond
	queue   []net.Conn
	active  map[net.Conn]struct{}
	closed  bool
	closeWg sync.WaitGroup
}

// ListenTunnel starts the sandbox-side tunnel forwarder: local
// children connect to listenAddr (e.g. 127.0.0.1:0 for an ephemeral
// port); each connection is bridged to wsURL (the host endpoint, ws://
// or wss://) authenticated with token. The listener runs until Close
// or ctx cancellation.
func ListenTunnel(ctx context.Context, wsURL, token, listenAddr string) (*TunnelListener, error) {
	if strings.TrimSpace(wsURL) == "" {
		return nil, fmt.Errorf("proxy: tunnel: a server URL is required")
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("proxy: tunnel: a data-plane token is required (proxy token issue)")
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("proxy: tunnel listen: %w", err)
	}
	tctx, cancel := context.WithCancel(ctx)
	l := &TunnelListener{
		ln:     ln,
		wsURL:  wsURL,
		token:  token,
		ctx:    tctx,
		cancel: cancel,
		active: map[net.Conn]struct{}{},
	}
	l.cond = sync.NewCond(&l.mu)
	// Self-accept loop: children connect asynchronously; the queue
	// hands them to Accept (http.Server model).
	go l.acceptLoop()
	go func() {
		<-tctx.Done()
		_ = l.Close()
	}()
	return l, nil
}

// acceptLoop accepts local connections into the queue until the
// listener closes.
func (l *TunnelListener) acceptLoop() {
	for {
		local, err := l.ln.Accept()
		if err != nil {
			return // closed
		}
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			_ = local.Close()
			return
		}
		l.active[local] = struct{}{}
		l.queue = append(l.queue, local)
		l.cond.Signal()
		l.mu.Unlock()
	}
}

// Addr returns the listener address.
func (l *TunnelListener) Addr() net.Addr { return l.ln.Addr() }

// Accept implements net.Listener: it pulls the next queued local
// connection, dials the host endpoint and bridges the two; the
// returned conn is the local connection (the child uses it directly —
// the pumps live in goroutines and close it when the bridge ends).
func (l *TunnelListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	for len(l.queue) == 0 && !l.closed {
		l.cond.Wait()
	}
	if l.closed || len(l.queue) == 0 {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	local := l.queue[0]
	l.queue = l.queue[1:]
	l.mu.Unlock()
	return l.bridge(local)
}

// bridge dials the host endpoint for one local connection and pumps
// the two against each other until the bridge ends.
func (l *TunnelListener) bridge(local net.Conn) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(l.ctx, 10*time.Second)
	ws, derr := wsDialClient(dialCtx, l.wsURL, l.token)
	cancel()
	if derr != nil {
		l.forget(local)
		_ = local.Close()
		return nil, derr
	}
	l.closeWg.Go(func() {
		defer func() {
			l.forget(local)
			_ = ws.Close()
			_ = local.Close()
		}()
		// WS -> local.
		wsDone := make(chan struct{})
		go func() {
			defer close(wsDone)
			for {
				op, data, rerr := ws.ReadMessage()
				if rerr != nil || op == wsOpClose {
					_ = local.Close()
					return
				}
				if _, werr := local.Write(data); werr != nil {
					return
				}
			}
		}()
		// local -> WS.
		buf := make([]byte, tunnelPumpChunk)
		for {
			n, rerr := local.Read(buf)
			if n > 0 {
				if werr := ws.WriteMessage(wsOpBinary, buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		// The child ended its side (an HTTP/1.1 keep-alive child exits
		// right after its last response). Close the WS NOW, before
		// waiting for the WS pump: the WS pump has no idle deadline
		// and would otherwise stay parked on ReadMessage forever, so
		// wsDone would never close — the bridge goroutine, the ws fd
		// and the endpoint side (target/proxy conn) would leak and
		// Close() would hang on closeWg.Wait (bug review 1 round 2).
		// The close unblocks the WS pump (ReadMessage errors -> it
		// closes local -> wsDone closes) and the endpoint side too.
		_ = ws.Close()
		<-wsDone
	})
	return local, nil
}

// forget removes a connection from the active set.
func (l *TunnelListener) forget(c net.Conn) {
	l.mu.Lock()
	delete(l.active, c)
	l.mu.Unlock()
}

// Close shuts the listener and every active bridge.
func (l *TunnelListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	// Drop queued (not yet bridged) connections.
	for _, c := range l.queue {
		_ = c.Close()
		delete(l.active, c)
	}
	l.queue = nil
	active := make([]net.Conn, 0, len(l.active))
	for c := range l.active {
		active = append(active, c)
	}
	l.active = map[net.Conn]struct{}{}
	l.cond.Broadcast()
	l.mu.Unlock()
	err := l.ln.Close()
	l.cancel()
	for _, c := range active {
		_ = c.Close()
	}
	l.closeWg.Wait()
	return err
}

// TunnelDialOnce is a convenience for tests and simple forwarders: it
// bridges one request/response exchange through the tunnel — dial the
// endpoint, send the raw bytes, return the response bytes. It is NOT
// the production path (children use TunnelListener + HTTP_PROXY); it
// keeps the roundtrip acceptance test dependency-free.
func TunnelDialOnce(ctx context.Context, wsURL, token, payload string) (string, error) {
	ws, err := wsDialClient(ctx, wsURL, token)
	if err != nil {
		return "", err
	}
	defer func() { _ = ws.Close() }()
	if err := ws.WriteMessage(wsOpBinary, []byte(payload)); err != nil {
		return "", err
	}
	_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, data, rerr := ws.ReadMessage()
	if rerr != nil && !errorsIsEOF(rerr) {
		return "", rerr
	}
	return string(data), nil
}

// errorsIsEOF reports io.EOF (a clean end-of-stream).
func errorsIsEOF(err error) bool { return err == io.EOF }

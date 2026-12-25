package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// tunnelFixture stands up the full local tunnel: an httptest echo
// backend, the host-side TunnelEndpoint in front of it and the
// sandbox-side TunnelListener dialing the endpoint. No real internet
// is touched (E11S4 acceptance: local loopback/httptest only).
func tunnelFixture(t *testing.T, token string) (listenerAddr string, backendHits *int) {
	t.Helper()
	var hits int
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = fmt.Fprintf(w, "hello from %s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	endpoint := &TunnelEndpoint{ProxyURL: backend.URL, Token: token}
	front := httptest.NewServer(endpoint)
	t.Cleanup(front.Close)
	wsURL := "ws://" + strings.TrimPrefix(front.URL, "http://") + "/tunnel"
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	ln, err := ListenTunnel(ctx, wsURL, token, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTunnel: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	// Run the forwarder accept loop (as the `proxy tunnel` CLI does):
	// the bridge pumps live in goroutines; the accepted conns are
	// consumed and dropped.
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn
		}
	}()
	return ln.Addr().String(), &hits
}

func TestTunnelRoundtrip(t *testing.T) {
	t.Parallel()
	const token = "test-token-1"
	listenerAddr, hits := tunnelFixture(t, token)
	conn, err := net.DialTimeout("tcp", listenerAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	req := "GET /api/data HTTP/1.1\r\nHost: backend.example\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(resp), "hello from /api/data") {
		t.Errorf("tunnel roundtrip response = %q", resp)
	}
	if *hits == 0 {
		t.Error("the backend never saw the request")
	}
}

func TestTunnelRoundtripMultipleConnections(t *testing.T) {
	t.Parallel()
	const token = "test-token-2"
	listenerAddr, hits := tunnelFixture(t, token)
	for range 5 {
		conn, err := net.DialTimeout("tcp", listenerAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial listener: %v", err)
		}
		req := "GET /multi HTTP/1.1\r\nHost: backend.example\r\nConnection: close\r\n\r\n"
		if _, err := io.WriteString(conn, req); err != nil {
			_ = conn.Close()
			t.Fatalf("write: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 512)
		if _, err := conn.Read(buf); err != nil {
			_ = conn.Close()
			t.Fatalf("read: %v", err)
		}
		_ = conn.Close()
	}
	if *hits != 5 {
		t.Errorf("backend hits = %d, want 5 (one WS connection per child connection)", *hits)
	}
}

func TestTunnelRejectsBadToken(t *testing.T) {
	t.Parallel()
	const token = "test-token-3"
	_, hits := tunnelFixture(t, token)
	// The listener dials with the RIGHT token; tamper with the
	// endpoint's expectation by using a wrong-token listener instead.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("backend saw a request through an unauthenticated tunnel")
	}))
	t.Cleanup(backend.Close)
	endpoint := &TunnelEndpoint{ProxyURL: backend.URL, Token: token}
	front := httptest.NewServer(endpoint)
	t.Cleanup(front.Close)
	wsURL := "ws://" + strings.TrimPrefix(front.URL, "http://") + "/tunnel"
	bad, err := ListenTunnel(t.Context(), wsURL, "wrong-token", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTunnel: %v", err)
	}
	t.Cleanup(func() { _ = bad.Close() })
	go func() {
		for {
			conn, err := bad.Accept()
			if err != nil {
				return
			}
			_ = conn
		}
	}()
	conn, err := net.DialTimeout("tcp", bad.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// The bridge fails (401 -> the upgrade is refused -> the dial of
	// the WS fails): the child connection is closed, never bridged.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	if n, err := conn.Read(buf); err == nil && n > 0 {
		t.Errorf("unauthenticated tunnel delivered %q", buf[:n])
	}
	if *hits != 0 {
		t.Errorf("backend hits = %d, want 0", *hits)
	}
}

func TestTunnelEndpointTokenGate(t *testing.T) {
	t.Parallel()
	endpoint := &TunnelEndpoint{ProxyURL: "http://127.0.0.1:1", Token: "secret-token"}
	front := httptest.NewServer(endpoint)
	t.Cleanup(front.Close)
	base := strings.TrimPrefix(front.URL, "http://")
	// No Authorization header: refused before the upgrade.
	resp, err := http.Get("http://" + base + "/tunnel")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
	// Wrong token: refused.
	req, err := http.NewRequest(http.MethodGet, "http://"+base+"/tunnel", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
	// Right token but no WebSocket upgrade: refused as a bad request
	// (the endpoint serves nothing but the tunnel).
	req, err = http.NewRequest(http.MethodGet, "http://"+base+"/tunnel", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer secret-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestTunnelEndpointFailClosedWithoutToken(t *testing.T) {
	t.Parallel()
	// An endpoint without a token bridges NOTHING (fail-closed).
	endpoint := &TunnelEndpoint{ProxyURL: "http://127.0.0.1:1"}
	front := httptest.NewServer(endpoint)
	t.Cleanup(front.Close)
	req, err := http.NewRequest(http.MethodGet, "http://"+strings.TrimPrefix(front.URL, "http://")+"/tunnel", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer anything")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", resp.StatusCode)
	}
}

func TestTunnelListenerRequiresToken(t *testing.T) {
	t.Parallel()
	if _, err := ListenTunnel(t.Context(), "ws://127.0.0.1:1/", "", "127.0.0.1:0"); err == nil {
		t.Error("ListenTunnel without a token succeeded")
	}
	if _, err := ListenTunnel(t.Context(), "", "tok", "127.0.0.1:0"); err == nil {
		t.Error("ListenTunnel without a server URL succeeded")
	}
}

func TestTunnelDialOnce(t *testing.T) {
	t.Parallel()
	const token = "test-token-4"
	// TunnelDialOnce dials the ENDPOINT directly (not the listener):
	// stand one up here.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "pong:"+r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	endpoint := &TunnelEndpoint{ProxyURL: backend.URL, Token: token}
	front := httptest.NewServer(endpoint)
	t.Cleanup(front.Close)
	wsURL := "ws://" + strings.TrimPrefix(front.URL, "http://") + "/tunnel"
	resp, err := TunnelDialOnce(t.Context(), wsURL, token, "GET /once HTTP/1.1\r\nHost: b\r\nConnection: close\r\n\r\n")
	if err != nil {
		t.Fatalf("TunnelDialOnce: %v", err)
	}
	if !strings.Contains(resp, "pong:/once") {
		t.Errorf("response = %q", resp)
	}
}

// TestBridgeTunnelConcurrentPumpExit is the bug review 1 round 1
// regression: both pumps defer closeDone; when they exit at the same
// instant the old select/default double-closed the done channel — a
// panic in a detached goroutine took the whole daemon down. The fix
// is a sync.Once; this stress loop drives many concurrent pump exits
// (both pipe ends closed up front) and asserts every bridge finishes
// cleanly (a double close panics the test process).
func TestBridgeTunnelConcurrentPumpExit(t *testing.T) {
	t.Parallel()
	for i := range 1000 {
		a, b := net.Pipe()
		ws := &wsConn{Conn: a, reader: bufio.NewReader(a), isClient: false, readLimit: wsMaxMessageBytes}
		// Close BOTH ends up front: both pumps' first read fails and
		// both call closeDone concurrently.
		_ = a.Close()
		_ = b.Close()
		finished := bridgeTunnel(ws, b)
		select {
		case <-finished:
		case <-time.After(10 * time.Second):
			t.Fatalf("bridge %d never finished", i)
		}
	}
}

// TestTunnelListenerCloseAfterAbandonedKeepAliveConn is the bug
// review 1 round 2 regression: an HTTP/1.1 keep-alive child finishes
// its request and exits (closes its local conn) right after the last
// response. The local->WS pump then exits and must not park forever
// on the WS pump (which has no idle deadline): the bridge closes the
// ws when the local side ends, the WS pump errors out, the bridge
// goroutine completes and the listener Close() returns promptly.
// Without the fix Close() hung on closeWg.Wait (net.Listener
// contract violation) and every abandoned child conn leaked ~2
// goroutines + fds per side.
func TestTunnelListenerCloseAfterAbandonedKeepAliveConn(t *testing.T) {
	t.Parallel()
	const token = "test-token-keepalive"
	// Keep-alive backend (httptest default): the child sends NO
	// "Connection: close" — the bridge stays open after the response.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "hello from %s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	endpoint := &TunnelEndpoint{ProxyURL: backend.URL, Token: token}
	front := httptest.NewServer(endpoint)
	t.Cleanup(front.Close)
	wsURL := "ws://" + strings.TrimPrefix(front.URL, "http://") + "/tunnel"
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	ln, err := ListenTunnel(ctx, wsURL, token, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTunnel: %v", err)
	}
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = conn
		}
	}()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	// One keep-alive request (no Connection: close): the child exits
	// after reading the response.
	if _, err := io.WriteString(conn, "GET /keepalive HTTP/1.1\r\nHost: backend.example\r\n\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 512)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if !strings.Contains(string(buf), "hello from /keepalive") {
		t.Fatalf("response = %q", buf)
	}
	// The child exits: close the local side and let the bridge settle.
	_ = conn.Close()
	// Close() must return promptly (the bridge goroutine ended, no
	// closeWg.Wait hang). Without the fix this select times out.
	closed := make(chan error, 1)
	go func() { closed <- ln.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close() hung after an abandoned keep-alive child conn (bridge leak regression)")
	}
}

// TestTunnelAddrLoopback covers the non-loopback-bind detection behind
// the --expose cleartext warning (bug review 1 round 1).
func TestTunnelAddrLoopback(t *testing.T) {
	t.Parallel()
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:0", true},
		{"127.0.0.1:8080", true},
		{"127.5.5.5:80", true}, // 127.0.0.0/8 is loopback
		{"[::1]:8080", true},
		{"0.0.0.0:8080", false},
		{"[::]:8080", false},
		{":8080", false}, // empty host = all interfaces
		{"10.0.0.1:8080", false},
		{"192.168.1.1:443", false},
		{"garbage", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := TunnelAddrLoopback(tc.addr); got != tc.want {
			t.Errorf("TunnelAddrLoopback(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

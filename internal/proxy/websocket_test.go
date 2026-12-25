package proxy

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWSFormatAcceptKey(t *testing.T) {
	t.Parallel()
	// RFC 6455 §1.3 example.
	got := wsFormatAcceptKey("dGhlIHNhbXBsZSBub25jZQ==")
	if got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Errorf("accept key = %q, want the RFC example value", got)
	}
}

// wsPipePair returns a client/server wsConn pair over a TCP loopback
// (NOT net.Pipe: net.Pipe is synchronous and would deadlock the
// write-then-read test pattern; the kernel buffer of a loopback TCP
// conn does not).
func wsPipePair(t *testing.T) (*wsConn, *wsConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
		close(accepted)
	}()
	t.Cleanup(func() { _ = ln.Close() })
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	var b net.Conn
	select {
	case b = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("accept timed out")
	}
	client := &wsConn{Conn: a, reader: bufio.NewReader(a), isClient: true, readLimit: wsMaxMessageBytes}
	server := &wsConn{Conn: b, reader: bufio.NewReader(b), isClient: false, readLimit: wsMaxMessageBytes}
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	return client, server
}

func TestWSMessageRoundtripMasked(t *testing.T) {
	t.Parallel()
	client, server := wsPipePair(t)
	payload := []byte("hello tunnel \xc3\xa4\xc3\xb6\xc3\xbc") // German umlauts stay intact
	for _, op := range []wsOpCode{wsOpText, wsOpBinary} {
		if err := client.WriteMessage(op, payload); err != nil {
			t.Fatalf("client write: %v", err)
		}
		gotOp, got, err := server.ReadMessage()
		if err != nil {
			t.Fatalf("server read: %v", err)
		}
		if gotOp != op {
			t.Errorf("opcode = %#x, want %#x", gotOp, op)
		}
		if !bytes.Equal(got, payload) {
			t.Errorf("payload = %q, want %q", got, payload)
		}
		// Server -> client (unmasked outbound on the server side).
		if err := server.WriteMessage(wsOpBinary, got); err != nil {
			t.Fatalf("server write: %v", err)
		}
		_, back, err := client.ReadMessage()
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		if !bytes.Equal(back, payload) {
			t.Errorf("roundtrip payload = %q", back)
		}
	}
}

func TestWSControlFrames(t *testing.T) {
	t.Parallel()
	client, server := wsPipePair(t)
	// ReadMessage answers pings with pongs automatically (RFC 6455
	// §5.5.3) and keeps reading: run the server read loop in a
	// goroutine, ping from the client, observe the pong at the frame
	// level, then close.
	type closeResult struct {
		op   wsOpCode
		data []byte
		err  error
	}
	resCh := make(chan closeResult, 1)
	go func() {
		op, data, err := server.ReadMessage()
		resCh <- closeResult{op: op, data: data, err: err}
	}()
	if err := client.WriteMessage(wsOpPing, []byte("ping")); err != nil {
		t.Fatalf("ping write: %v", err)
	}
	op, _, payload, err := client.wsReadFrame()
	if err != nil {
		t.Fatalf("client pong read: %v", err)
	}
	if op != wsOpPong || string(payload) != "ping" {
		t.Errorf("client saw op=%#x payload=%q, want pong 'ping'", op, payload)
	}
	// Close surfaces as wsOpClose with the status code (the server
	// read loop delivers it from the same ReadMessage call).
	if err := client.WriteClose(1000, "bye"); err != nil {
		t.Fatalf("close write: %v", err)
	}
	res := <-resCh
	if res.err != nil {
		t.Fatalf("server read: %v", res.err)
	}
	if res.op != wsOpClose {
		t.Fatalf("server saw op=%#x, want close", res.op)
	}
	if len(res.data) < 2 || res.data[0] != 0x03 || res.data[1] != 0xE8 || string(res.data[2:]) != "bye" {
		t.Errorf("close payload = %q, want 1000 'bye'", res.data)
	}
}

func TestWSContinuationAccumulates(t *testing.T) {
	t.Parallel()
	client, server := wsPipePair(t)
	// Two continuation fragments (unfragmented-by-hand: first frame
	// without FIN carrying a data opcode is not possible per RFC —
	// fragments carry FIN only on the last frame; wsWriteFrame always
	// sets FIN, so exercise the accumulation path directly on the
	// wire bytes.)
	var wire bytes.Buffer
	// First fragment: FIN=0, opcode=text, masked (client).
	writeTestFrame(&wire, 0x01, false, []byte("part1-"))
	// Final fragment: FIN=1, opcode=continuation.
	writeTestFrame(&wire, 0x00, true, []byte("part2"))
	if _, err := client.Write(wire.Bytes()); err != nil {
		t.Fatalf("write: %v", err)
	}
	op, data, err := server.ReadMessage()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if op != wsOpText || string(data) != "part1-part2" {
		t.Errorf("op=%#x data=%q, want text 'part1-part2'", op, data)
	}
}

// writeTestFrame writes one masked frame onto w (test helper for the
// fragmentation path).
func writeTestFrame(w *bytes.Buffer, firstByte byte, fin bool, payload []byte) {
	b0 := firstByte
	if fin {
		b0 |= 0x80
	}
	_, _ = w.Write([]byte{b0, 0x80 | byte(len(payload))})
	mask := []byte{1, 2, 3, 4}
	_, _ = w.Write(mask)
	masked := make([]byte, len(payload))
	for i, b := range payload {
		masked[i] = b ^ mask[i%4]
	}
	_, _ = w.Write(masked)
}

func TestWSRejectsOversizedAndInvalidFrames(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		wire []byte
	}{
		{"reserved bits", []byte{0xC8, 0x00}}, // RSV1 bit set
		{"oversized 64-bit length", append([]byte{0x82, 0x7f}, bytes.Repeat([]byte{0xFF}, 8)...)},
		{"control frame too long", append([]byte{0x89, 0x7E, 0x00, 0x7E}, bytes.Repeat([]byte{0x41}, 126)...)},
		{"truncated header", []byte{0x81}},
		// Unknown opcodes are protocol violations (bug review 1 round
		// 1): they must never be mistaken for data frames (the tunnel
		// would bridge their payload as stream bytes).
		{"unknown data opcode 0x3", []byte{0x83, 0x00}},
		{"unknown control opcode 0xB", []byte{0x8B, 0x00}},
		{"unknown opcode 0xF", []byte{0xFF, 0x00}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := &wsConn{reader: bufio.NewReader(bytes.NewReader(tc.wire)), isClient: false, readLimit: wsMaxMessageBytes}
			if _, _, _, err := c.wsReadFrame(); err == nil {
				t.Errorf("wsReadFrame accepted invalid frame %v", tc.wire)
			}
		})
	}
}

// TestWSRejectsMidMessageDataFrame is the bug review 1 round 1
// regression: a data frame while a fragmented message is in flight
// (msgOp != 0) is a protocol violation — including the empty-payload
// interleaving an accumulated-length check would miss.
func TestWSRejectsMidMessageDataFrame(t *testing.T) {
	t.Parallel()
	t.Run("data frame mid-message", func(t *testing.T) {
		t.Parallel()
		var wire bytes.Buffer
		writeTestFrame(&wire, 0x01, false, []byte("part1")) // text, FIN=0
		writeTestFrame(&wire, 0x02, true, []byte("oops"))   // binary, FIN=1 — interleaved
		c := &wsConn{reader: bufio.NewReader(&wire), isClient: false, readLimit: wsMaxMessageBytes}
		if _, _, err := c.ReadMessage(); err == nil {
			t.Error("ReadMessage accepted an interleaved data frame")
		}
	})
	t.Run("empty first fragment then data frame", func(t *testing.T) {
		t.Parallel()
		var wire bytes.Buffer
		writeTestFrame(&wire, 0x01, false, nil) // text, FIN=0, EMPTY payload
		writeTestFrame(&wire, 0x01, true, []byte("tail"))
		c := &wsConn{reader: bufio.NewReader(&wire), isClient: false, readLimit: wsMaxMessageBytes}
		if _, _, err := c.ReadMessage(); err == nil {
			t.Error("ReadMessage accepted an empty-fragment interleaved data frame")
		}
	})
}

func TestWSUpgradeServerValidatesHandshake(t *testing.T) {
	t.Parallel()
	// A plain (non-upgrade) request must not upgrade.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, err := wsUpgradeServer(rec, req); err == nil {
		t.Error("upgrade succeeded without Upgrade header")
	}
	// httptest.NewRecorder is not hijackable: even a valid handshake
	// request fails cleanly (the real path uses a live server).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Version", "13")
	if _, err := wsUpgradeServer(rec, req); err == nil {
		t.Error("upgrade succeeded on a non-hijackable writer")
	}
	// Wrong version is refused.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Version", "8")
	if _, err := wsUpgradeServer(rec, req); err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("upgrade with version 8: err = %v, want version error", err)
	}
}

func TestWSDialClientRefusesNonUpgrade(t *testing.T) {
	t.Parallel()
	// A plain HTTP server (no upgrade) must be refused cleanly.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/"
	ctx := context.Background()
	if _, err := wsDialClient(ctx, wsURL, "token"); err == nil {
		t.Error("dial succeeded against a non-upgrading server")
	}
	// Bad scheme is refused before any dial.
	if _, err := wsDialClient(ctx, "ftp://example.invalid/", ""); err == nil {
		t.Error("dial succeeded with a bad scheme")
	}
}

func TestWSDialClientHandshakeAgainstUpgrade(t *testing.T) {
	t.Parallel()
	// A minimal server that performs the handshake and echoes one
	// binary frame back (validates the client side end to end).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := wsUpgradeServer(w, r)
		if err != nil {
			http.Error(w, "upgrade failed", http.StatusBadRequest)
			return
		}
		defer func() { _ = ws.Close() }()
		// The client frames are masked; read one message, echo it.
		op, data, rerr := ws.ReadMessage()
		if rerr != nil {
			return
		}
		_ = ws.WriteMessage(op, data)
		// Keep the conn alive briefly so the echo arrives.
		_, _, _ = ws.ReadMessage()
	}))
	t.Cleanup(srv.Close)
	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/tunnel"
	ctx := context.Background()
	ws, err := wsDialClient(ctx, wsURL, "sometoken")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	if err := ws.WriteMessage(wsOpBinary, []byte("echo me")); err != nil {
		t.Fatalf("write: %v", err)
	}
	op, data, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if op != wsOpBinary || string(data) != "echo me" {
		t.Errorf("echo = op:%#x %q", op, data)
	}
	// The bearer token gate is tested at the TunnelEndpoint level
	// (this test validates the client handshake/echo path).
}

// TestWSDialClientClearsHandshakeDeadline is the HIGH-priority bug
// review 1 round 1 regression: the handshake write deadline must NOT
// survive the handshake. TunnelListener.bridge passes a 10s dial
// context; without clearing the deadline every WS write on the bridged
// conn failed 10s in (the bridges went half-dead; sub-second tests
// missed it). The test bounds the handshake with a SHORT deadline and
// then outlives it before writing.
func TestWSDialClientClearsHandshakeDeadline(t *testing.T) {
	t.Parallel()
	// Server: upgrade, then echo messages until the conn ends.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := wsUpgradeServer(w, r)
		if err != nil {
			http.Error(w, "upgrade failed", http.StatusBadRequest)
			return
		}
		defer func() { _ = ws.Close() }()
		for {
			op, data, rerr := ws.ReadMessage()
			if rerr != nil {
				return
			}
			if op == wsOpClose {
				return
			}
			if werr := ws.WriteMessage(op, data); werr != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/"
	// A short deadline bounds the HANDSHAKE only (the handshake is a
	// loopback roundtrip; 500ms is ample even on a loaded machine).
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	ws, err := wsDialClient(ctx, wsURL, "sometoken")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	// Outlive the (now cleared) deadline: a surviving deadline would
	// fail this write with deadline-exceeded.
	time.Sleep(700 * time.Millisecond)
	if err := ws.WriteMessage(wsOpBinary, []byte("after deadline")); err != nil {
		t.Fatalf("write after the handshake deadline passed: %v (the deadline survived the handshake)", err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	op, data, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if op != wsOpBinary || string(data) != "after deadline" {
		t.Errorf("echo = op:%#x %q, want the binary payload back", op, data)
	}
}

// FuzzWebSocketFrameRead feeds arbitrary bytes into the frame reader:
// it must return an error or a frame, never panic (go-testing: fuzz
// the parsers/decoders).
func FuzzWebSocketFrameRead(f *testing.F) {
	f.Add([]byte{0x81, 0x00})
	f.Add([]byte{0x82, 0x82, 1, 2, 3, 4, 'h', 'i'})
	f.Add([]byte{0x88, 0x02, 0x03, 0xE8})
	f.Add([]byte{0x81, 0x7e, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o'})
	f.Fuzz(func(t *testing.T, data []byte) {
		c := &wsConn{reader: bufio.NewReader(bytes.NewReader(data)), isClient: false, readLimit: wsMaxMessageBytes}
		// A single frame read must never panic; errors are fine.
		_, _, _, _ = c.wsReadFrame()
	})
}

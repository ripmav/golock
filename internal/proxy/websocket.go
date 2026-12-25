package proxy

// A minimal RFC 6455 WebSocket implementation, hand-rolled on the
// standard library (WP E11S4).
//
// Why hand-rolled: the story's dependency budget is kong + google/uuid
// only, and net/http has no WebSocket support. The tunnel needs a
// small, well-understood subset — server upgrade, client handshake,
// binary/text frames with masking, ping/pong, close — nothing more:
//
//   - no extensions (no permessage-deflate, no mux): the tunnel pumps
//     opaque byte streams, one WS connection per proxied TCP stream;
//   - no fragmentation support beyond continuation accumulation on
//     read (writers emit single-shot messages);
//   - no 64-bit payload beyond the protocol limit guard.
//
// Security notes (documented decision): frame sizes are bounded
// (wsMaxMessageBytes) so a peer cannot drive the process out of
// memory; the reader unmasks in place and REJECTS opcodes outside the
// RFC 6455 §5.2 set (unknown opcodes are protocol violations, never
// bridged as data); control frames are handled per RFC 6455 §5.5
// (payload <= 125 bytes). The fuzzer (FuzzWebSocketFrameRead) covers
// the decode path.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// wsGUID is the RFC 6455 §1.3 magic GUID for the handshake accept key.
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// wsMaxMessageBytes bounds one inbound message (a peer cannot drive
// the process out of memory). The tunnel pumps in small chunks; the
// bound is generous for headers/URLs and tight against abuse.
const wsMaxMessageBytes = 4 << 20

// wsOpCode is a WebSocket opcode (RFC 6455 §5.2).
type wsOpCode byte

// The opcodes this implementation handles.
const (
	wsOpContinuation wsOpCode = 0x0
	wsOpText         wsOpCode = 0x1
	wsOpBinary       wsOpCode = 0x2
	wsOpClose        wsOpCode = 0x8
	wsOpPing         wsOpCode = 0x9
	wsOpPong         wsOpCode = 0xA
)

// wsError marks a protocol violation.
var errWSProtocol = errors.New("proxy: websocket protocol violation")

// wsFormatAcceptKey computes the Sec-WebSocket-Accept value for a
// client key (RFC 6455 §1.3: base64(sha1(key + GUID))).
func wsFormatAcceptKey(key string) string {
	h := sha1.New() // #nosec G401/G505: RFC 6455 mandates SHA-1 for the handshake.
	_, _ = io.WriteString(h, key+wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// wsConn is a WebSocket connection: a net.Conn plus frame framing.
// The mask direction follows the role — a client masks every outbound
// frame (RFC 6455 §5.1), a server never masks.
type wsConn struct {
	net.Conn
	reader   *bufio.Reader
	isClient bool
	// readLimit caps the accumulated message size.
	readLimit int64
}

// wsReadFrame reads one frame and returns its opcode and unmasked
// payload. Unknown opcodes (outside the RFC 6455 §5.2 set) are
// refused as protocol violations; control frames are validated
// (payload <= 125, no fragmentation); data frames are returned as-is
// (the caller accumulates continuations).
func (c *wsConn) wsReadFrame() (op wsOpCode, fin bool, payload []byte, err error) {
	var head [2]byte
	if _, err = io.ReadFull(c.reader, head[:]); err != nil {
		return 0, false, nil, err
	}
	fin = head[0]&0x80 != 0
	op = wsOpCode(head[0] & 0x0F)
	if head[0]&0x70 != 0 {
		return 0, false, nil, fmt.Errorf("%w: reserved bits set", errWSProtocol)
	}
	// Opcodes outside the RFC 6455 §5.2 set are protocol violations:
	// an unknown opcode must never be mistaken for a data frame (the
	// tunnel would bridge its payload as stream bytes).
	switch op {
	case wsOpContinuation, wsOpText, wsOpBinary, wsOpClose, wsOpPing, wsOpPong:
	default:
		return 0, false, nil, fmt.Errorf("%w: unknown opcode %#x", errWSProtocol, op)
	}
	masked := head[1]&0x80 != 0
	length := int64(head[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.reader, ext[:]); err != nil {
			return 0, false, nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.reader, ext[:]); err != nil {
			return 0, false, nil, err
		}
		v := binary.BigEndian.Uint64(ext[:])
		if v > uint64(wsMaxMessageBytes)*64 {
			return 0, false, nil, fmt.Errorf("%w: frame length %d exceeds the bound", errWSProtocol, v)
		}
		length = int64(v)
	}
	if length > wsMaxMessageBytes {
		return 0, false, nil, fmt.Errorf("%w: frame length %d exceeds the bound", errWSProtocol, length)
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(c.reader, mask[:]); err != nil {
			return 0, false, nil, err
		}
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(c.reader, payload); err != nil {
		return 0, false, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	isControl := op >= wsOpClose
	if isControl && (!fin || length > 125) {
		return 0, false, nil, fmt.Errorf("%w: invalid control frame (opcode %#x)", errWSProtocol, op)
	}
	return op, fin, payload, nil
}

// wsWriteFrame writes one frame (masked when the connection is a
// client, per RFC 6455 §5.1).
func (c *wsConn) wsWriteFrame(op wsOpCode, fin bool, payload []byte) error {
	if len(payload) > wsMaxMessageBytes {
		return fmt.Errorf("%w: outbound payload %d exceeds the bound", errWSProtocol, len(payload))
	}
	var head []byte
	b0 := byte(op)
	if fin {
		b0 |= 0x80
	}
	head = append(head, b0)
	n := len(payload)
	switch {
	case n < 126:
		head = append(head, byte(n))
	case n <= 0xFFFF:
		head = append(head, 126, byte(n>>8), byte(n))
	default:
		head = append(head, 127, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(head[2:], uint64(n))
	}
	var mask [4]byte
	if c.isClient {
		if _, err := rand.Read(mask[:]); err != nil {
			return fmt.Errorf("proxy: websocket masking key: %w", err)
		}
		head[1] |= 0x80
	}
	if _, err := c.Write(head); err != nil {
		return err
	}
	if c.isClient {
		masked := make([]byte, n)
		for i := range payload {
			masked[i] = payload[i] ^ mask[i%4]
		}
		if _, err := c.Write(append(mask[:], masked...)); err != nil {
			return err
		}
		return nil
	}
	if _, err := c.Write(payload); err != nil {
		return err
	}
	return nil
}

// ReadMessage reads one logical message (accumulating continuation
// frames). Control frames are handled inline: pings are answered with
// pongs, closes are returned as wsOpClose (the caller decides the
// handshake), pongs are ignored.
func (c *wsConn) ReadMessage() (op wsOpCode, data []byte, err error) {
	var accumulated []byte
	var msgOp wsOpCode
	for {
		op, fin, payload, rerr := c.wsReadFrame()
		if rerr != nil {
			return 0, nil, rerr
		}
		switch op {
		case wsOpPing:
			if werr := c.wsWriteFrame(wsOpPong, true, payload); werr != nil {
				return 0, nil, werr
			}
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			return wsOpClose, payload, nil
		case wsOpText, wsOpBinary:
			// A data frame while a fragmented message is in flight
			// (msgOp != 0) is a protocol violation — including the
			// empty-payload interleaving an accumulated-length check
			// would miss.
			if msgOp != 0 {
				return 0, nil, fmt.Errorf("%w: interleaved data frames", errWSProtocol)
			}
			msgOp = op
		case wsOpContinuation:
			if msgOp == 0 {
				return 0, nil, fmt.Errorf("%w: unexpected continuation frame", errWSProtocol)
			}
		}
		if len(accumulated)+len(payload) > int(c.readLimit) {
			return 0, nil, fmt.Errorf("%w: message exceeds the read bound", errWSProtocol)
		}
		accumulated = append(accumulated, payload...)
		if fin {
			return msgOp, accumulated, nil
		}
	}
}

// WriteMessage writes one single-shot data message (the tunnel pumps
// in small chunks; no fragmentation is emitted).
func (c *wsConn) WriteMessage(op wsOpCode, data []byte) error {
	return c.wsWriteFrame(op, true, data)
}

// WriteClose sends a close frame (best effort; the caller closes the
// conn afterwards).
func (c *wsConn) WriteClose(code uint16, reason string) error {
	payload := make([]byte, 0, 2+len(reason))
	payload = append(payload, byte(code>>8), byte(code))
	payload = append(payload, reason...)
	return c.wsWriteFrame(wsOpClose, true, payload)
}

// wsUpgradeServer performs the server side of the handshake (RFC
// 6455 §1.2/1.3): it validates the request, hijacks the connection
// and writes the 101 response. The caller owns the returned conn.
func wsUpgradeServer(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil, fmt.Errorf("%w: missing Upgrade: websocket", errWSProtocol)
	}
	if !headerHasToken(r.Header.Get("Connection"), "upgrade") {
		return nil, fmt.Errorf("%w: missing Connection: upgrade", errWSProtocol)
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		return nil, fmt.Errorf("%w: missing Sec-WebSocket-Key", errWSProtocol)
	}
	if v := r.Header.Get("Sec-WebSocket-Version"); v != "" && v != "13" {
		return nil, fmt.Errorf("%w: unsupported WebSocket version %q", errWSProtocol, v)
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, fmt.Errorf("proxy: websocket upgrade needs a hijackable response writer")
	}
	conn, bufrw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("proxy: hijacking the websocket connection: %w", err)
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsFormatAcceptKey(key) + "\r\n\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: writing the websocket upgrade response: %w", err)
	}
	return &wsConn{Conn: conn, reader: bufrw.Reader, isClient: false, readLimit: wsMaxMessageBytes}, nil
}

// headerHasToken reports whether a comma-separated header lists token
// (case-insensitive; Connection carries "keep-alive, Upgrade").
func headerHasToken(header, token string) bool {
	for part := range strings.SplitSeq(header, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// wsDialClient performs the client side of the handshake: it dials
// ws:// or wss:// (TLS with the system pool for wss), sends the
// upgrade request (optionally with a bearer token) and validates the
// 101 response + accept key.
func wsDialClient(ctx context.Context, rawURL, bearerToken string) (*wsConn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("proxy: parsing the tunnel URL: %w", err)
	}
	var scheme string
	switch u.Scheme {
	case "ws", "http":
		scheme = "ws"
	case "wss", "https":
		scheme = "wss"
	default:
		return nil, fmt.Errorf("proxy: tunnel URL scheme %q: want ws:// or wss://", u.Scheme)
	}
	hostPort := u.Host
	if u.Port() == "" {
		if scheme == "wss" {
			hostPort = net.JoinHostPort(u.Hostname(), "443")
		} else {
			hostPort = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	raw, derr := dialer.DialContext(ctx, "tcp", hostPort)
	if derr != nil {
		return nil, fmt.Errorf("proxy: dialing the tunnel endpoint: %w", derr)
	}
	if scheme == "wss" {
		tlsConn := tls.Client(raw, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("proxy: tunnel TLS handshake: %w", err)
		}
		conn = tlsConn
	} else {
		conn = raw
	}
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: websocket key: %w", err)
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&req, "Host: %s\r\n", u.Host)
	req.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
	fmt.Fprintf(&req, "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", key)
	if bearerToken != "" {
		fmt.Fprintf(&req, "Authorization: Bearer %s\r\n", bearerToken)
	}
	req.WriteString("\r\n")
	if err := wsSetWriteDeadline(conn, ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: sending the websocket upgrade: %w", err)
	}
	// Parse the 101 response manually (line by line): http.ReadResponse
	// has body/buffering quirks around 101 that could swallow the first
	// frame bytes; the manual parse consumes exactly the header block.
	br := bufio.NewReader(conn)
	statusLine, rerr := br.ReadString('\n')
	if rerr != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: reading the websocket upgrade response: %w", rerr)
	}
	line := strings.TrimRight(statusLine, "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: websocket upgrade response: not an HTTP status line: %q", line)
	}
	statusCode, cerr := strconv.Atoi(parts[1])
	if cerr != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: websocket upgrade response: bad status code %q", parts[1])
	}
	if statusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: tunnel endpoint refused the upgrade: %s", line)
	}
	fields := map[string]string{}
	for {
		hline, herr := br.ReadString('\n')
		if herr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy: reading the websocket upgrade headers: %w", herr)
		}
		hline = strings.TrimRight(hline, "\r\n")
		if hline == "" {
			break
		}
		if k, v, ok := strings.Cut(hline, ":"); ok {
			fields[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	if got := fields["sec-websocket-accept"]; got != wsFormatAcceptKey(key) {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: bad Sec-WebSocket-Accept", errWSProtocol)
	}
	// The write deadline bounded the HANDSHAKE ONLY: clear it, or the
	// returned conn carries the caller's (e.g. a short dial context's)
	// deadline into the bridge — every later write would fail with
	// deadline-exceeded once it passed (the tunnel bridges went
	// half-dead; bug review 1 round 1).
	if err := conn.SetWriteDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: clearing the tunnel write deadline: %w", err)
	}
	return &wsConn{Conn: conn, reader: br, isClient: true, readLimit: wsMaxMessageBytes}, nil
}

// wsSetWriteDeadline applies the context deadline (if any) to the
// connection's write side.
func wsSetWriteDeadline(conn net.Conn, ctx context.Context) error {
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetWriteDeadline(deadline); err != nil {
			return fmt.Errorf("proxy: setting the tunnel write deadline: %w", err)
		}
	}
	return nil
}

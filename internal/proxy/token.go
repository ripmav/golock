package proxy

// The data-plane token (WP E11S4): the bearer secret authenticating
// the WebSocket tunnel of an --expose'd proxy.
//
// Design (clean-room decisions, documented in docs/tasks/E11S4.log.md):
//
//   - One token per project-directory state directory (issued by
//     `proxy token issue`, stored 0600 next to the session records).
//     The tunnel endpoint validates the bearer token in constant time;
//     an unauthenticated tunnel connection is refused before the
//     upgrade.
//   - The token is a SECRET: `proxy status` never prints it, no child
//     environment ever carries it (both leak-tested), and the tunnel
//     client reads it from the GOLOCK_PROXY_TUNNEL_TOKEN environment
//     variable or stdin — never from a command line that lands in
//     shell history or the process list.
//   - The token gates the tunnel only: it authenticates the bridge to
//     the LOCAL proxy; the proxy's own rules engine, substitution and
//     approval gates apply unchanged to everything through it.

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// dataPlaneTokenBytes is the token entropy: 32 random bytes (256
// bit), hex-encoded (64 characters).
const dataPlaneTokenBytes = 32

// TunnelTokenEnvVar carries the data-plane token to a tunnel client
// (the sandbox-side forwarder) without putting it on a command line
// (D9 naming: GOLOCK_*).
const TunnelTokenEnvVar = "GOLOCK_PROXY_TUNNEL_TOKEN"

// NewDataPlaneToken generates a fresh data-plane token (256 bit of
// crypto/rand, hex-encoded).
func NewDataPlaneToken() (string, error) {
	buf := make([]byte, dataPlaneTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("proxy: generating the data-plane token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// IssueDataPlaneToken generates a token and stores it 0600 in the
// state directory (atomic write). Issuing refuses to overwrite an
// existing token (rotation is explicit: remove the file first) —
// silent rotation would lock out every running forwarder.
func IssueDataPlaneToken(store *SessionStore) (string, error) {
	if _, err := LoadDataPlaneToken(store); err == nil {
		return "", fmt.Errorf("proxy: a data-plane token already exists for %s (remove %s to rotate)", store.Dir(), store.DataPlaneTokenFile())
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	token, err := NewDataPlaneToken()
	if err != nil {
		return "", err
	}
	if err := writeStateFileAtomic(store.DataPlaneTokenFile(), []byte(token+"\n")); err != nil {
		return "", err
	}
	return token, nil
}

// LoadDataPlaneToken reads the stored token. A missing token surfaces
// as fs.ErrNotExist (callers turn it into the "run proxy token issue"
// hint).
func LoadDataPlaneToken(store *SessionStore) (string, error) {
	data, err := os.ReadFile(store.DataPlaneTokenFile())
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("proxy: data-plane token file %s is empty", store.DataPlaneTokenFile())
	}
	return token, nil
}

// RevokeDataPlaneToken removes the stored token (a missing token is
// not an error). Revoking does not drop live tunnels instantly — it
// refuses the NEXT connection (the endpoint reloads the token per
// request).
func RevokeDataPlaneToken(store *SessionStore) error {
	err := os.Remove(store.DataPlaneTokenFile())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("proxy: revoking the data-plane token: %w", err)
	}
	return nil
}

// TokensEqual compares a presented token against the issued one in
// constant time (no length leak: both must be present and the compare
// is subtle.ConstantTimeCompare over equal lengths only).
func TokensEqual(presented, issued string) bool {
	if presented == "" || issued == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(issued)) == 1
}

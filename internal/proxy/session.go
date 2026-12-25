package proxy

// Durable session records and per-directory daemon state (WP E11S2).
//
// Design (clean-room decisions, documented in docs/tasks/E11S2.log.md):
//
//   - Every proxy run (inline `proxy run` or a background daemon)
//     records a durable SESSION: a JSON document with the session ID,
//     the project directory, the start time, the schema fingerprint
//     and the child-visible surface (per-item placeholders/modes). The
//     session record is the anchor for the per-session audit log and
//     for session-lifetime approvals; it never contains secret values.
//   - The proxy can run as a DAEMON per directory: `proxy start`
//     launches a background process that owns the session, the
//     in-memory CA and the audit log; later `proxy run` invocations in
//     the same directory ATTACH to the live daemon instead of starting
//     their own proxy.
//   - On-disk layout: one state directory per project directory,
//     keyed by a hash of the absolute project path:
//
//     <stateRoot>/<dirKey>/
//       session.json    the durable session record
//       daemon.json     live daemon coordinates (pid/host/port/session)
//       ca.pem          the daemon's CA certificate (0600; attached
//                       children trust it — same-user trust boundary,
//                       documented; the full data-plane protection is
//                       E11S4)
//       audit.log       the per-session audit log (NDJSON, rotated)
//       approvals.json  the standing grants (persistent approvals)
//
//   - daemon.json doubles as the liveness record: a state directory
//     without daemon.json has no live daemon. With daemon.json the
//     coordinates are probed (HTTP status ping + session ID match);
//     an unreachable or mismatched daemon is stale and the record is
//     invalidated (daemon.json removed, the dead session ended).
//
// Files are written atomically (temp file + rename) with 0600 mode.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ProxyStateDirEnvVar overrides the proxy state root (D9 naming:
// GOLOCK_*). Tests and unusual installs point it at a temp directory;
// the default root is $XDG_STATE_HOME/golock/proxy (or
// ~/.local/state/golock/proxy).
const ProxyStateDirEnvVar = "GOLOCK_PROXY_STATE_DIR"

// daemonProbeTimeout bounds the liveness probe of a daemon.
const daemonProbeTimeout = 3 * time.Second

// daemonStatusPath is the loopback control path the daemon answers on
// its proxy listener (only when the request Host is the listener's own
// address; child requests carry other Hosts).
const daemonStatusPath = "/__golock/proxy/status"

// SessionItem is the child-visible proxy decision for one schema item,
// as recorded in the session (never a secret value: placeholders and
// mode decisions only).
type SessionItem struct {
	// Placeholder is the placeholder the child holds for the item
	// (empty when the item has none).
	Placeholder string `json:"placeholder,omitempty"`
	// Sensitive reports the sensitivity decision.
	Sensitive bool `json:"sensitive,omitempty"`
	// Internal reports @internal (excluded from the child env).
	Internal bool `json:"internal,omitempty"`
	// Mode is the @proxy mode ("none", "passthrough" or "omit").
	Mode string `json:"mode,omitempty"`
}

// Session is the durable session record of one proxy run. It is
// schema-derived state only — NO secret values are ever recorded.
type Session struct {
	// ID is the random session identifier (uuid).
	ID string `json:"id"`
	// Dir is the absolute project directory the session serves.
	Dir string `json:"dir"`
	// StartedAt is the session start time (UTC).
	StartedAt time.Time `json:"startedAt"`
	// EndedAt is set when the session ended (daemon stop, run exit).
	// A session without EndedAt and a live daemon is the attach target.
	EndedAt time.Time `json:"endedAt,omitzero"`
	// Egress is the validated egress mode ("permissive"/"strict").
	Egress string `json:"egress"`
	// Reload is the validated reload mode ("off"/"manual"/"auto").
	Reload string `json:"reload"`
	// Fingerprint is the schema fingerprint of the running policy
	// (hot reload requires an unchanged fingerprint).
	Fingerprint string `json:"fingerprint"`
	// RunSuffix is the policy's per-run placeholder suffix. The
	// fingerprint is suffix-dependent (generic placeholders embed it),
	// so a fresh run that compares its schema fingerprint against this
	// record (hot reload, the attach drift gate) recompiles with THIS
	// suffix. It is not a secret: it shapes placeholders the child
	// holds anyway.
	RunSuffix string `json:"runSuffix,omitempty"`
	// Items maps item keys to their child-visible decisions.
	Items map[string]SessionItem `json:"items,omitempty"`
}

// DaemonInfo are the coordinates of a live proxy daemon, recorded in
// the state directory while the daemon runs.
type DaemonInfo struct {
	// PID is the daemon process ID (informational; liveness is probed,
	// not trusted from the PID alone).
	PID int `json:"pid"`
	// Host is the loopback host the daemon listens on.
	Host string `json:"host"`
	// Port is the loopback port the daemon listens on.
	Port int `json:"port"`
	// SessionID ties the daemon to its session record.
	SessionID string `json:"sessionId"`
	// StartedAt is the daemon start time (UTC).
	StartedAt time.Time `json:"startedAt"`
	// Tunnel is the --expose listener address (ws://host:port/tunnel)
	// when the daemon exposes the tunnel (E11S4); empty when the
	// daemon is loopback-only. The address is NOT a secret; the
	// data-plane token never appears here (leak-tested).
	Tunnel string `json:"tunnel,omitempty"`
}

// SessionStore is the on-disk state of one project directory: the
// session record, the daemon coordinates, the audit log, the CA and
// the standing grants all live under one per-directory state
// directory.
type SessionStore struct {
	root string
	dir  string
	key  string
}

// DefaultStateRoot returns the default proxy state root:
// $GOLOCK_PROXY_STATE_DIR when set, else
// $XDG_STATE_HOME/golock/proxy, else ~/.local/state/golock/proxy.
func DefaultStateRoot() (string, error) {
	if env := strings.TrimSpace(os.Getenv(ProxyStateDirEnvVar)); env != "" {
		return filepath.Join(env, "proxy"), nil
	}
	if base := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); base != "" {
		return filepath.Join(base, "golock", "proxy"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("proxy: state root: %w", err)
	}
	return filepath.Join(home, ".local", "state", "golock", "proxy"), nil
}

// NewSessionStore returns the session store for the project directory
// dir under the state root root, creating the per-directory state
// directory. dir is resolved to an absolute path; the state directory
// key is the first 16 hex characters of its SHA-256 (stable per
// directory, collision-safe enough for a local single-user store).
func NewSessionStore(root, dir string) (*SessionStore, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("proxy: resolving project directory: %w", err)
	}
	abs = filepath.Clean(abs)
	sum := sha256.Sum256([]byte(abs))
	st := &SessionStore{
		root: root,
		dir:  abs,
		key:  hex.EncodeToString(sum[:])[:16],
	}
	if err := os.MkdirAll(st.dirPath(), 0o700); err != nil {
		return nil, fmt.Errorf("proxy: creating state directory: %w", err)
	}
	return st, nil
}

// Dir returns the absolute project directory.
func (s *SessionStore) Dir() string { return s.dir }

// Key returns the state directory key.
func (s *SessionStore) Key() string { return s.key }

func (s *SessionStore) dirPath() string { return filepath.Join(s.root, s.key) }

// SessionFile returns the session record path.
func (s *SessionStore) SessionFile() string { return filepath.Join(s.dirPath(), "session.json") }

// DaemonFile returns the daemon coordinates path.
func (s *SessionStore) DaemonFile() string { return filepath.Join(s.dirPath(), "daemon.json") }

// AuditFile returns the audit log path.
func (s *SessionStore) AuditFile() string { return filepath.Join(s.dirPath(), "audit.log") }

// GrantsFile returns the standing-grants path.
func (s *SessionStore) GrantsFile() string { return filepath.Join(s.dirPath(), "approvals.json") }

// CAFile returns the daemon CA certificate path.
func (s *SessionStore) CAFile() string { return filepath.Join(s.dirPath(), "ca.pem") }

// DataPlaneTokenFile returns the data-plane token path (E11S4): the
// bearer token authenticating the WebSocket tunnel of an --expose'd
// proxy. It is a secret (0600) and is NEVER printed by `proxy status`
// nor placed in a child environment (leak-tested).
func (s *SessionStore) DataPlaneTokenFile() string {
	return filepath.Join(s.dirPath(), "dataplane.token")
}

// DaemonLogFile returns the daemon process log path (stdout/stderr of
// the background daemon; `proxy start` redirects them there).
func (s *SessionStore) DaemonLogFile() string { return filepath.Join(s.dirPath(), "daemon.log") }

// LoadSession reads the session record. A missing record surfaces as
// fs.ErrNotExist.
func (s *SessionStore) LoadSession() (*Session, error) {
	data, err := os.ReadFile(s.SessionFile())
	if err != nil {
		return nil, err
	}
	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, fmt.Errorf("proxy: parsing session record %s: %w", s.SessionFile(), err)
	}
	return &sess, nil
}

// SaveSession writes the session record atomically.
func (s *SessionStore) SaveSession(sess *Session) error {
	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return fmt.Errorf("proxy: encoding session record: %w", err)
	}
	return writeStateFileAtomic(s.SessionFile(), append(data, '\n'))
}

// EndSession marks the current session record ended (EndedAt = now).
// A missing record is not an error (nothing to end).
func (s *SessionStore) EndSession() error {
	sess, err := s.LoadSession()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if !sess.EndedAt.IsZero() {
		return nil
	}
	sess.EndedAt = time.Now().UTC()
	return s.SaveSession(sess)
}

// LoadDaemon reads the daemon coordinates. A missing record surfaces
// as fs.ErrNotExist.
func (s *SessionStore) LoadDaemon() (*DaemonInfo, error) {
	data, err := os.ReadFile(s.DaemonFile())
	if err != nil {
		return nil, err
	}
	var info DaemonInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("proxy: parsing daemon record %s: %w", s.DaemonFile(), err)
	}
	return &info, nil
}

// SaveDaemon writes the daemon coordinates atomically.
func (s *SessionStore) SaveDaemon(info *DaemonInfo) error {
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return fmt.Errorf("proxy: encoding daemon record: %w", err)
	}
	return writeStateFileAtomic(s.DaemonFile(), append(data, '\n'))
}

// ClearDaemon removes the daemon coordinates (a missing record is not
// an error).
func (s *SessionStore) ClearDaemon() error {
	err := os.Remove(s.DaemonFile())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("proxy: removing daemon record: %w", err)
	}
	return nil
}

// LiveDaemon probes the recorded daemon and returns its coordinates
// when it is alive, or nil when no daemon runs for this directory.
//
// Liveness is a probe, never a PID trust: the daemon is contacted on
// its loopback status path and must answer with its recorded session
// ID (a reused PID/port cannot impersonate the daemon without also
// holding the session ID). A stale record (unreachable daemon or
// session mismatch) is invalidated: daemon.json is removed and the
// dead session is ended — the durable record must never advertise a
// daemon that no longer runs.
func (s *SessionStore) LiveDaemon(ctx context.Context) (*DaemonInfo, error) {
	info, err := s.LoadDaemon()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	sessionID, ok := ProbeDaemon(ctx, info.Host, info.Port, daemonProbeTimeout)
	if ok && sessionID == info.SessionID {
		return info, nil
	}
	// Stale: invalidate the record and end the dead session.
	_ = s.ClearDaemon()
	if sess, serr := s.LoadSession(); serr == nil && sess.ID == info.SessionID && sess.EndedAt.IsZero() {
		_ = s.EndSession()
	}
	return nil, nil
}

// ProbeDaemon contacts the daemon status path on host:port and returns
// the session ID it reports. ok is false when the daemon is
// unreachable or does not answer the status path; a second attempt
// absorbs a single transient probe failure.
func ProbeDaemon(ctx context.Context, host string, port int, timeout time.Duration) (sessionID string, ok bool) {
	base := ctx
	if base == nil {
		base = context.Background()
	}
	for attempt := range 2 {
		probeCtx, cancel := context.WithTimeout(base, timeout)
		url := fmt.Sprintf("http://%s:%d%s", host, port, daemonStatusPath)
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, url, nil)
		if err == nil {
			resp, doErr := http.DefaultClient.Do(req)
			if doErr == nil {
				// Close per attempt (no defer inside the retry loop:
				// both attempts' bodies would otherwise stay open
				// until return).
				var body struct {
					SessionID string `json:"sessionId"`
				}
				decErr := json.NewDecoder(resp.Body).Decode(&body)
				_ = resp.Body.Close()
				if decErr == nil && resp.StatusCode == http.StatusOK {
					cancel()
					return body.SessionID, true
				}
			}
		}
		cancel()
		if attempt == 0 {
			select {
			case <-base.Done():
				return "", false
			case <-time.After(150 * time.Millisecond):
			}
		}
	}
	return "", false
}

// writeStateFileAtomic writes data to path via a temporary file in the
// same directory and an atomic rename, mode 0600 (state may carry
// placeholder mappings and grant keys — keep it owner-only).
func writeStateFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("proxy: creating temporary state file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("proxy: setting state file mode: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("proxy: writing state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("proxy: syncing state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("proxy: closing state file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("proxy: renaming state file: %w", err)
	}
	return nil
}

// SessionFromPolicy builds a session record for the given session ID
// and project directory from a compiled policy: the schema
// fingerprint and the child-visible surface (per-item placeholders,
// modes and decisions). The record carries NO secret values.
func SessionFromPolicy(id, dir string, p *Policy) *Session {
	items := make(map[string]SessionItem, len(p.items))
	for key, ip := range p.items {
		items[key] = SessionItem{
			Placeholder: ip.Placeholder,
			Sensitive:   ip.Sensitive,
			Internal:    ip.Internal,
			Mode:        ip.Mode.String(),
		}
	}
	return &Session{
		ID:          id,
		Dir:         dir,
		StartedAt:   time.Now().UTC(),
		Egress:      p.Egress().String(),
		Reload:      p.Reload(),
		Fingerprint: p.Fingerprint(),
		RunSuffix:   p.runSuffix,
		Items:       items,
	}
}

// StateDir returns the per-directory state directory path.
func (s *SessionStore) StateDir() string { return s.dirPath() }

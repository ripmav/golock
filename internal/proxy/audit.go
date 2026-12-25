package proxy

// Per-session audit log (WP E11S2, functional analysis §7.2).
//
// The audit log records what the proxy DID — host, method, path, body
// hash, matched rule IDs, decision and injected key NAMES — and NEVER
// any secret value. The never-values guarantee is structural: the
// AuditEntry type has no value field, the server only ever hands over
// request coordinates, rule IDs and key names, and a leak test
// asserts a known secret string never appears in the log (see
// audit_test.go).
//
// Format: NDJSON (one JSON object per line), append-only, size-rotated
// (DefaultAuditMaxBytes per file, DefaultAuditMaxFiles rotated files
// kept; the oldest is dropped). Location: the per-directory state
// directory (audit.log), 0600.
//
// The decision vocabulary (documented):
//
//   - allow          the request was forwarded (secrets injected per
//                    the matched rules, when any).
//   - block          a block=true rule refused the request.
//   - strict-deny    egress=strict refused an unmatched request.
//   - tunnel         the connection was tunneled blindly (no rule
//                    match or non-public host; nothing injected).
//   - approval-denied the request required an approval and none was
//                    available (fail-closed: missing provider,
//                    provider error, no matching grant).
//   - transform-denied the request required a transform and the
//                    boundary could not apply it (credential
//                    unavailable, body too large to sign, scheme
//                    failure) — fail-closed: an unauthenticated
//                    request is never forwarded.
//   - session-start / session-end   session lifecycle markers.
//   - reload         a hot reload was applied.
//   - reload-refused a reload was refused (agent terminal gate,
//                    schema fingerprint drift, reload mode off).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// Audit rotation defaults: 1 MiB per file, 3 rotated files kept.
const (
	DefaultAuditMaxBytes = 1 << 20
	DefaultAuditMaxFiles = 3
)

// Audit decisions (the vocabulary above).
const (
	AuditAllow           = "allow"
	AuditBlock           = "block"
	AuditStrictDeny      = "strict-deny"
	AuditTunnel          = "tunnel"
	AuditApprovalDenied  = "approval-denied"
	AuditTransformDenied = "transform-denied"
	AuditSessionStart    = "session-start"
	AuditSessionEnd      = "session-end"
	AuditReload          = "reload"
	AuditReloadRefused   = "reload-refused"
)

// AuditEntry is one audit log record: request coordinates and the
// decision — structurally NO secret values (see the package doc).
type AuditEntry struct {
	// Time is the event time (UTC, RFC 3339).
	Time time.Time `json:"ts"`
	// Session is the session ID (tagged automatically when the logger
	// was built with one).
	Session string `json:"session,omitempty"`
	// Host is the request host (lower case; "" for lifecycle events).
	Host string `json:"host,omitempty"`
	// Method is the upper-case HTTP method ("-" for CONNECT-level
	// events; "" for lifecycle events).
	Method string `json:"method,omitempty"`
	// Path is the canonicalized request path ("/-" for CONNECT-level
	// events).
	Path string `json:"path,omitempty"`
	// BodyHash is the hex SHA-256 of the request body as received
	// ("" empty, "oversize" beyond the hashing limit).
	BodyHash string `json:"bodyHash,omitempty"`
	// Rule lists the matched rule IDs (comma-joined; "" when none).
	Rule string `json:"rule,omitempty"`
	// Decision is the decision vocabulary entry (required).
	Decision string `json:"decision"`
	// Keys lists the injected item key NAMES (never values).
	Keys []string `json:"keys,omitempty"`
	// Reason carries a value-free explanation (denial reasons,
	// reload refusals).
	Reason string `json:"reason,omitempty"`
}

// AuditLogger appends audit entries to one NDJSON log file with size
// rotation. It is safe for concurrent use (one writer at a time via
// mutex; appends from separate processes are not expected — the CLI
// refuses agent reloads by appending its own entries, which are
// short O_APPEND writes).
type AuditLogger struct {
	path      string
	sessionID string
	maxBytes  int64
	maxFiles  int

	mu     sync.Mutex
	f      *os.File
	size   int64
	closed bool
}

// NewAuditLogger opens (creating if needed) the audit log at path for
// the session; sessionID tags every entry ("" leaves the field to the
// entry itself). Rotation defaults apply.
func NewAuditLogger(path, sessionID string) (*AuditLogger, error) {
	return NewAuditLoggerWithOptions(path, sessionID, DefaultAuditMaxBytes, DefaultAuditMaxFiles)
}

// NewAuditLoggerWithOptions opens the audit log with explicit rotation
// bounds (maxBytes <= 0 or maxFiles <= 0 select the defaults).
func NewAuditLoggerWithOptions(path, sessionID string, maxBytes int64, maxFiles int) (*AuditLogger, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultAuditMaxBytes
	}
	if maxFiles <= 0 {
		maxFiles = DefaultAuditMaxFiles
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("proxy: audit log directory: %w", err)
	}
	a := &AuditLogger{
		path:      path,
		sessionID: sessionID,
		maxBytes:  maxBytes,
		maxFiles:  maxFiles,
	}
	f, size, err := openAppend(path)
	if err != nil {
		return nil, err
	}
	a.f = f
	a.size = size
	return a, nil
}

// Log appends one entry. Time is defaulted to now (UTC); Session is
// defaulted to the logger's session. A logging failure is reported to
// the caller (the proxy treats audit failures as warnings — it never
// lets a full disk take the broker down, but the CLI surfaces them).
func (a *AuditLogger) Log(e AuditEntry) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Session == "" {
		e.Session = a.sessionID
	}
	data, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("proxy: encoding audit entry: %w", err)
	}
	data = append(data, '\n')
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return fmt.Errorf("proxy: audit log closed")
	}
	if a.size+int64(len(data)) > a.maxBytes {
		if err := a.rotateLocked(); err != nil {
			return err
		}
	}
	n, err := a.f.Write(data)
	if err != nil {
		return fmt.Errorf("proxy: writing audit log: %w", err)
	}
	a.size += int64(n)
	return nil
}

// rotateLocked shifts the rotated files (audit.log.1 -> audit.log.2,
// dropping the oldest beyond maxFiles) and reopens a fresh log. The
// mutex is held by the caller.
func (a *AuditLogger) rotateLocked() error {
	_ = a.f.Close()
	// Drop the oldest rotation beyond the kept files.
	oldest := a.path + "." + strconv.Itoa(a.maxFiles)
	_ = os.Remove(oldest)
	for i := a.maxFiles - 1; i >= 1; i-- {
		from := a.path + "." + strconv.Itoa(i)
		to := a.path + "." + strconv.Itoa(i+1)
		if _, err := os.Stat(from); err != nil {
			continue
		}
		_ = os.Remove(to)
		if err := os.Rename(from, to); err != nil {
			return fmt.Errorf("proxy: rotating audit log: %w", err)
		}
	}
	// The current log becomes rotation 1.
	if err := os.Rename(a.path, a.path+".1"); err != nil {
		return fmt.Errorf("proxy: rotating audit log: %w", err)
	}
	f, _, err := openAppend(a.path)
	if err != nil {
		return err
	}
	a.f = f
	a.size = 0
	return nil
}

// Close closes the audit log.
func (a *AuditLogger) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	return a.f.Close()
}

// openAppend opens path for appending (creating it, 0600) and returns
// the file and its current size.
func openAppend(path string) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("proxy: opening audit log: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("proxy: stat audit log: %w", err)
	}
	return f, st.Size(), nil
}

// ParseAuditEntry parses one NDJSON audit log line (the CLI audit
// viewer).
func ParseAuditEntry(line string) (AuditEntry, error) {
	var e AuditEntry
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		return AuditEntry{}, fmt.Errorf("proxy: parsing audit entry: %w", err)
	}
	return e, nil
}

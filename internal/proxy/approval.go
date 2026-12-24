package proxy

// Approval flow and standing grants (WP E11S2, functional analysis
// §7.2).
//
// Design (clean-room decisions, documented in docs/tasks/E11S2.log.md):
//
//   - A rule with `approval=true|{each=…, maxDuration=…}` requires an
//     approval before its secrets may be injected. The APPROVAL
//     REQUEST is bound to the exact request: method + verified host +
//     canonicalized path + body hash + a random nonce + an expiry.
//   - ApprovalLifetimes: `once` (a single matching request consumes
//     the grant), `session` (valid until the owning session ends) and
//     `duration` (valid until expiresAt, capped by the schema's
//     maxDuration).
//   - STANDING GRANTS are persistent approvals (approvals.json in the
//     per-directory state directory), keyed by the grant key
//     ruleId + granularity (`each`: host/endpoint/request) + scope.
//     They survive proxy restarts — that is their point.
//   - The approval PROVIDER is fail-closed: a missing or unavailable
//     provider DENIES. The proxy never guesses an approval. In E11S2
//     the human approval path is the `proxy grant` CLI (standing
//     grants); an interactive terminal prompt provider is a
//     documented follow-up.
//
// Granularity semantics (`each`):
//
//   - host:     the approval covers every request to that host under
//               the rule.
//   - endpoint: the approval covers the exact host + canonicalized
//               path (query excluded) under the rule.
//   - request:  the approval covers the exact request: host + path +
//               method + body hash.
//
// The RULE's declared granularity (`approval={each=…}`) is the FLOOR
// for standing grants (host < endpoint < request): a grant COARSER
// than the rule's `each` never satisfies the rule — the schema
// author's declared protection. A rule compiled without an explicit
// `each` gates at host granularity.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Approval granularity values (`each`).
const (
	// ApprovalEachHost covers every request to the host (the default
	// when the schema omits `each`).
	ApprovalEachHost = "host"
	// ApprovalEachEndpoint covers the exact host + path.
	ApprovalEachEndpoint = "endpoint"
	// ApprovalEachRequest covers the exact request (host + path +
	// method + body hash).
	ApprovalEachRequest = "request"
)

// DefaultApprovalWindow is the approval-request expiry when the rule
// sets no maxDuration: the request a provider is asked to decide
// expires after this window (clean-room default, documented).
const DefaultApprovalWindow = 5 * time.Minute

// ApprovalLifetime is the validity lifetime of a standing grant.
type ApprovalLifetime uint8

const (
	// ApprovalOnce: the grant is consumed by the first matching
	// request.
	ApprovalOnce ApprovalLifetime = iota
	// ApprovalSession: the grant is valid until the owning session
	// ends (grants are bound to their session ID; a mismatch denies).
	ApprovalSession
	// ApprovalDuration: the grant is valid until its expiresAt,
	// capped by the schema's maxDuration.
	ApprovalDuration
)

// String returns the canonical lifetime name.
func (l ApprovalLifetime) String() string {
	switch l {
	case ApprovalOnce:
		return "once"
	case ApprovalSession:
		return "session"
	case ApprovalDuration:
		return "duration"
	default:
		return "unknown"
	}
}

// ParseApprovalLifetime parses a lifetime name.
func ParseApprovalLifetime(s string) (ApprovalLifetime, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "once":
		return ApprovalOnce, nil
	case "session":
		return ApprovalSession, nil
	case "duration":
		return ApprovalDuration, nil
	default:
		return 0, fmt.Errorf("proxy: approval lifetime must be once, session or duration, found %q", s)
	}
}

// ApprovalRequest is the approval request bound to the exact outbound
// request (§7.2): method + verified host + canonicalized path + body
// hash + nonce + expiry. It carries NO secret values.
type ApprovalRequest struct {
	// RuleID is the approving rule's stable identifier.
	RuleID string `json:"ruleId"`
	// Each is the approval granularity the RULE declares
	// (host/endpoint/request, defaulted to host): a standing grant
	// coarser than the rule's `each` never satisfies it.
	Each string `json:"each"`
	// MaxDuration is the rule's schema maxDuration (> 0 when set): it
	// re-clamps duration-lifetime grants at match time — a grant
	// created under a looser cap does not survive a schema tightening
	// (rule IDs exclude the approval options, so grants outlive the
	// schema edit).
	MaxDuration time.Duration `json:"maxDuration,omitempty"`
	// Method is the upper-case HTTP method.
	Method string `json:"method"`
	// Host is the verified (lower-case) request host.
	Host string `json:"host"`
	// Path is the canonicalized request path.
	Path string `json:"path"`
	// BodyHash is the hex SHA-256 of the request body as received
	// ("" for empty bodies, "oversize" for bodies beyond the hashing
	// limit).
	BodyHash string `json:"bodyHash,omitempty"`
	// Nonce is the random per-request nonce (uuid).
	Nonce string `json:"nonce"`
	// ExpiresAt is the approval-request expiry: the window a provider
	// may decide within (rule maxDuration, else DefaultApprovalWindow).
	ExpiresAt time.Time `json:"expiresAt"`
}

// NewApprovalRequest builds an approval request for the exact request
// coordinates, with a fresh nonce, the rule's approval granularity
// (defaulted to host), the rule's maxDuration (which re-clamps
// duration grants at match time) and the rule's approval window
// (maxDuration, else DefaultApprovalWindow).
func NewApprovalRequest(ruleID string, approval RuleApproval, method, host, path, bodyHash string, now time.Time) *ApprovalRequest {
	window := DefaultApprovalWindow
	if approval.MaxDuration > 0 {
		window = approval.MaxDuration
	}
	each := approval.Each
	if each == "" {
		each = ApprovalEachHost
	}
	return &ApprovalRequest{
		RuleID:      ruleID,
		Each:        each,
		Method:      strings.ToUpper(method),
		Host:        host,
		Path:        path,
		BodyHash:    bodyHash,
		MaxDuration: approval.MaxDuration,
		Nonce:       uuid.NewString(),
		ExpiresAt:   now.Add(window),
	}
}

// ApprovalProvider decides an approval request. It is FAIL-CLOSED:
// the proxy denies whenever the provider is nil, returns an error or
// reports a non-approval — an unavailable provider never grants.
type ApprovalProvider interface {
	// Approve reports whether the exact request is approved. Errors
	// (including "provider unavailable") deny.
	Approve(ctx context.Context, req *ApprovalRequest) (bool, error)
}

// Grant is one standing grant (a persistent approval).
type Grant struct {
	// Key is the grant key: ruleId + granularity + scope (see
	// GrantKey).
	Key string `json:"key"`
	// RuleID is the approving rule's stable identifier.
	RuleID string `json:"ruleId"`
	// Each is the granularity: host, endpoint or request.
	Each string `json:"each"`
	// Host scopes the grant (all granularities).
	Host string `json:"host"`
	// Path scopes endpoint/request grants.
	Path string `json:"path,omitempty"`
	// Method scopes request grants.
	Method string `json:"method,omitempty"`
	// BodyHash scopes request grants.
	BodyHash string `json:"bodyHash,omitempty"`
	// Lifetime is the grant lifetime.
	Lifetime ApprovalLifetime `json:"lifetime"`
	// SessionID binds session-lifetime grants to their session.
	SessionID string `json:"sessionId,omitempty"`
	// ExpiresAt bounds duration-lifetime grants (zero = unbounded
	// within the lifetime rules).
	ExpiresAt time.Time `json:"expiresAt,omitzero"`
	// CreatedAt is the grant creation time (UTC).
	CreatedAt time.Time `json:"createdAt"`
	// Used marks a consumed once-grant.
	Used bool `json:"used,omitempty"`
}

// GrantKey renders the standing-grant key: ruleId + granularity +
// scope fields (§7.2: grantKey = ruleId + `each` granularity).
func GrantKey(ruleID, each, host, path, method, bodyHash string) string {
	return strings.Join([]string{ruleID, each, host, path, method, bodyHash}, "|")
}

// GrantSpec describes a standing grant to create.
type GrantSpec struct {
	// RuleID is the approving rule's identifier.
	RuleID string
	// Each is the granularity (default host).
	Each string
	// Host/Path/Method/BodyHash scope the grant per granularity.
	Host string
	Path string
	// Method is normalized to upper case for request grants.
	Method string
	// BodyHash scopes request grants.
	BodyHash string
	// Lifetime is the grant lifetime (required).
	Lifetime ApprovalLifetime
	// SessionID binds session-lifetime grants.
	SessionID string
	// Duration is the requested duration for duration grants.
	Duration time.Duration
	// MaxDuration is the rule's schema maxDuration: it CAPS a
	// duration grant (a request beyond it is clamped, never
	// extended).
	MaxDuration time.Duration
}

// GrantStore is the persistent store of standing grants (one JSON
// document per project directory). The store reloads itself when the
// file changes on disk, so grants created by another process (the
// `proxy grant` CLI while the daemon runs) take effect.
type GrantStore struct {
	path string
	mu   sync.Mutex
	// grants is the in-memory view; contentHash guards the reload
	// (a CONTENT hash, not size+mtime — see reload).
	contentHash [32]byte
	grants      []Grant
}

// NewGrantStore opens (or creates empty) the grant store at path.
func NewGrantStore(path string) (*GrantStore, error) {
	gs := &GrantStore{path: path}
	if err := gs.reload(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return gs, nil
}

// reload refreshes the in-memory view when the file changed. The
// change guard is the file CONTENT hash, not size+mtime: a rewrite
// with identical size and mtime (coarse-timestamp filesystems,
// rsync -t, same-length rewrites — grant keys are fixed-length) must
// not stay invisible to a running daemon. The grants file is small;
// the read+hash per check is cheap.
func (gs *GrantStore) reload() error {
	data, err := os.ReadFile(gs.path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if sum == gs.contentHash {
		return nil
	}
	var doc struct {
		Grants []Grant `json:"grants"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("proxy: parsing grant store %s: %w", gs.path, err)
	}
	gs.grants = doc.Grants
	gs.contentHash = sum
	return nil
}

// Grant creates a standing grant from the spec, validating scope per
// granularity and capping duration grants at the schema maxDuration.
// The grant is persisted immediately.
func (gs *GrantStore) Grant(spec GrantSpec, now time.Time) (Grant, error) {
	each := spec.Each
	if each == "" {
		each = ApprovalEachHost
	}
	switch each {
	case ApprovalEachHost, ApprovalEachEndpoint, ApprovalEachRequest:
	default:
		return Grant{}, fmt.Errorf("proxy: grant granularity must be host, endpoint or request, found %q", each)
	}
	if strings.TrimSpace(spec.Host) == "" || strings.TrimSpace(spec.RuleID) == "" {
		return Grant{}, fmt.Errorf("proxy: grant requires a rule ID and a host")
	}
	host := strings.ToLower(strings.TrimSpace(spec.Host))
	g := Grant{
		RuleID:    spec.RuleID,
		Each:      each,
		Host:      host,
		Lifetime:  spec.Lifetime,
		SessionID: strings.TrimSpace(spec.SessionID),
		CreatedAt: now.UTC(),
	}
	switch each {
	case ApprovalEachEndpoint, ApprovalEachRequest:
		if strings.TrimSpace(spec.Path) == "" {
			return Grant{}, fmt.Errorf("proxy: %s grants require a path", each)
		}
		g.Path = CanonicalizePath(strings.TrimSpace(spec.Path))
	}
	if each == ApprovalEachRequest {
		g.Method = strings.ToUpper(strings.TrimSpace(spec.Method))
		if g.Method == "" {
			return Grant{}, fmt.Errorf("proxy: request grants require a method")
		}
		g.BodyHash = strings.TrimSpace(spec.BodyHash)
	}
	switch spec.Lifetime {
	case ApprovalOnce:
	case ApprovalSession:
		if g.SessionID == "" {
			return Grant{}, fmt.Errorf("proxy: session grants require the session ID")
		}
	case ApprovalDuration:
		if spec.Duration <= 0 {
			return Grant{}, fmt.Errorf("proxy: duration grants require a positive --duration")
		}
		d := spec.Duration
		if spec.MaxDuration > 0 && d > spec.MaxDuration {
			// The schema maxDuration CAPS the duration grant.
			d = spec.MaxDuration
		}
		g.ExpiresAt = now.Add(d).UTC()
	default:
		return Grant{}, fmt.Errorf("proxy: unknown grant lifetime %d", spec.Lifetime)
	}
	g.Key = GrantKey(g.RuleID, g.Each, g.Host, g.Path, g.Method, g.BodyHash)
	gs.mu.Lock()
	defer gs.mu.Unlock()
	// Idempotent replace: re-granting an existing key resets it.
	out := gs.grants[:0]
	for _, old := range gs.grants {
		if old.Key != g.Key {
			out = append(out, old)
		}
	}
	gs.grants = append(out, g)
	if err := gs.persist(); err != nil {
		return Grant{}, err
	}
	return g, nil
}

// Match finds the standing grant approving the exact request. Lifetime
// rules are enforced here: expired duration grants, session grants of
// another (or an ended) session and consumed once-grants never match.
// A matching grant is NOT consumed here: the caller consumes a
// once-grant via Consume once the approval is final (a request that a
// further matched rule would deny must not burn the grant). match is
// false when no grant approves the request or the store cannot be
// refreshed (fail-closed: a stale in-memory view must never approve —
// it could carry externally revoked grants).
func (gs *GrantStore) Match(req *ApprovalRequest, sessionID string, now time.Time) (Grant, bool) {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	if err := gs.reload(); err != nil {
		return Grant{}, false
	}
	for i := range gs.grants {
		g := gs.grants[i]
		if g.RuleID != req.RuleID || !grantCovers(g, req) {
			continue
		}
		switch g.Lifetime {
		case ApprovalOnce:
			if g.Used {
				continue
			}
		case ApprovalSession:
			if sessionID == "" || g.SessionID != sessionID {
				continue
			}
		case ApprovalDuration:
			if !g.ExpiresAt.IsZero() && now.After(g.ExpiresAt) {
				continue // expired
			}
			// Re-clamp against the CURRENT rule maxDuration: rule IDs
			// exclude the approval options, so a duration grant
			// outlives a schema tightening — the cap in force at match
			// time bounds the grant (never the stored expiry alone).
			if req.MaxDuration > 0 && now.After(g.CreatedAt.Add(req.MaxDuration)) {
				continue
			}
		}
		return g, true
	}
	return Grant{}, false
}

// Consume marks the once-grant with the given key as used and persists
// the consumption. It reports true when THIS call consumed the grant.
// A persist failure rolls the in-memory change back and reports false:
// a grant is only ever consumed when its consumption is DURABLE, so a
// failed persist cannot be resurrected by a later file rewrite. The
// caller must treat false as a denial (fail-closed).
func (gs *GrantStore) Consume(key string) bool {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	if err := gs.reload(); err != nil {
		return false
	}
	for i := range gs.grants {
		if gs.grants[i].Key != key {
			continue
		}
		if gs.grants[i].Lifetime != ApprovalOnce || gs.grants[i].Used {
			return false
		}
		gs.grants[i].Used = true
		if err := gs.persist(); err != nil {
			// The consumption is not durable: roll back (the file
			// still carries used:false, memory agrees) and report
			// failure — the caller denies the request.
			gs.grants[i].Used = false
			return false
		}
		return true
	}
	return false
}

// approvalEachRank ranks the granularity values (host < endpoint <
// request); unknown values rank below every known one (they never
// satisfy a rule).
func approvalEachRank(each string) int {
	switch each {
	case ApprovalEachHost:
		return 0
	case ApprovalEachEndpoint:
		return 1
	case ApprovalEachRequest:
		return 2
	default:
		return -1
	}
}

// grantCovers reports whether the grant's granularity scope covers the
// request (host / endpoint / request semantics, see the package doc).
// The RULE's declared granularity (req.Each, defaulted to host) is the
// FLOOR: a grant COARSER than the rule's `each` never satisfies it — a
// rule with approval={each="request"} is not satisfied by a host
// grant. A finer grant than the rule's granularity does satisfy it (a
// request grant covers the exact request an endpoint rule gates).
func grantCovers(g Grant, req *ApprovalRequest) bool {
	if g.Host != req.Host {
		return false
	}
	ruleEach := req.Each
	if ruleEach == "" {
		ruleEach = ApprovalEachHost
	}
	if approvalEachRank(g.Each) < approvalEachRank(ruleEach) {
		return false
	}
	switch g.Each {
	case ApprovalEachHost:
		return true
	case ApprovalEachEndpoint:
		return g.Path == req.Path
	case ApprovalEachRequest:
		return g.Path == req.Path && g.Method == req.Method && g.BodyHash == req.BodyHash
	default:
		return false
	}
}

// List returns the standing grants (stable order).
func (gs *GrantStore) List() []Grant {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	_ = gs.reload()
	out := make([]Grant, len(gs.grants))
	copy(out, gs.grants)
	return out
}

// Revoke removes the grant with the given key; it reports whether a
// grant was removed.
func (gs *GrantStore) Revoke(key string) (bool, error) {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	if err := gs.reload(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	out := gs.grants[:0]
	found := false
	for _, g := range gs.grants {
		if g.Key == key {
			found = true
			continue
		}
		out = append(out, g)
	}
	if !found {
		return false, nil
	}
	gs.grants = out
	return true, gs.persist()
}

// persist writes the grant document atomically (the in-memory view is
// already updated; a persist failure is reported to the caller).
func (gs *GrantStore) persist() error {
	doc := struct {
		Grants []Grant `json:"grants"`
	}{Grants: gs.grants}
	if doc.Grants == nil {
		doc.Grants = []Grant{}
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("proxy: encoding grant store: %w", err)
	}
	data = append(data, '\n')
	if err := writeStateFileAtomic(gs.path, data); err != nil {
		return err
	}
	// The written bytes ARE the file content: record their hash so the
	// next reload sees no change (no re-read, no stat).
	gs.contentHash = sha256.Sum256(data)
	return nil
}

// HashRequestBody returns the hex SHA-256 of the request body as
// received (before any substitution): "" for an empty body, "oversize"
// for bodies beyond auditBodyLimit (the hash is an audit/approval
// binding, not a size guarantee). The body is left intact for the
// substitution path.
func HashRequestBody(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	if len(body) > auditBodyLimit {
		return "oversize"
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

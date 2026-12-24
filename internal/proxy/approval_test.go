package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/load"
)

// fakeProvider is a hand-written approval provider fake.
type fakeProvider struct {
	approve bool
	err     error
	calls   int
	lastReq *ApprovalRequest
}

func (f *fakeProvider) Approve(_ context.Context, req *ApprovalRequest) (bool, error) {
	f.calls++
	f.lastReq = req
	return f.approve, f.err
}

// newApprovalHarness builds a harness with the given item decorators,
// approval provider and grant store (audit on, loopback public).
func newApprovalHarness(t *testing.T, itemDecs []string, provider ApprovalProvider, grants *GrantStore) *testHarness {
	t.Helper()
	return newHarness(t, harnessOpts{
		publicHost: func(string) bool { return true },
		itemDecs:   itemDecs,
		auditPath:  filepath.Join(t.TempDir(), "audit.log"),
		sessionID:  "test-session",
		provider:   provider,
		grants:     grants,
	})
}

// firstRuleID returns the ID of the harness policy's first compiled
// rule (the fixture's single rule).
func firstRuleID(t *testing.T, h *testHarness) string {
	t.Helper()
	rules := h.policy.Rules()
	if len(rules) == 0 {
		t.Fatal("harness policy has no rules")
	}
	return rules[0].ID
}

// approvalRequest sends one request through the child client and
// returns the status code.
func approvalRequest(t *testing.T, h *testHarness, method, path, body string) int {
	t.Helper()
	var bodyReader *strings.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	} else {
		bodyReader = strings.NewReader("")
	}
	req, err := http.NewRequest(method, "https://"+h.originAddr()+path, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := h.childClient().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode
}

func TestApprovalFailClosedWithoutProvider(t *testing.T) {
	t.Parallel()
	// A rule requiring approval, NO provider and NO grants: the
	// request is denied (fail-closed), nothing is injected, and the
	// denial is audited.
	h := newApprovalHarness(t, []string{`@proxy={domain="127.0.0.1", approval={each="request"}}`}, nil, nil)
	if code := approvalRequest(t, h, "GET", "/v1/data", ""); code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (fail-closed)", code)
	}
	// The origin never saw the request (no injection, no forwarding).
	if captured := h.capturedRequest(); captured.Headers != nil {
		t.Errorf("origin saw a request despite the approval denial: %+v", captured)
	}
	entries := readAuditEntries(t, h.auditPath)
	var denied *AuditEntry
	for i := range entries {
		if entries[i].Decision == AuditApprovalDenied {
			denied = &entries[i]
		}
	}
	if denied == nil {
		t.Fatalf("no approval-denied audit entry: %+v", entries)
	}
	if !strings.Contains(denied.Reason, "fail-closed") {
		t.Errorf("denial reason = %q, want a fail-closed reason", denied.Reason)
	}
	if denied.Rule == "" {
		t.Error("denial entry has no rule ID")
	}
	if strings.Contains(mustReadFile(t, h.auditPath), testSecret) {
		t.Error("audit log leaks the secret on the denial path")
	}
}

func TestApprovalProviderFailClosed(t *testing.T) {
	t.Parallel()
	itemDecs := []string{`@proxy={domain="127.0.0.1", approval={each="request"}}`}
	tests := []struct {
		name     string
		provider ApprovalProvider
		wantCode int
	}{
		{"provider error denies", &fakeProvider{err: context.DeadlineExceeded}, http.StatusForbidden},
		{"provider denial denies", &fakeProvider{approve: false}, http.StatusForbidden},
		{"provider approval allows", &fakeProvider{approve: true}, http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newApprovalHarness(t, itemDecs, tc.provider, nil)
			if code := approvalRequest(t, h, "GET", "/v1/data", ""); code != tc.wantCode {
				t.Fatalf("status = %d, want %d", code, tc.wantCode)
			}
			if tc.provider.(*fakeProvider).calls == 0 {
				t.Error("provider was not consulted")
			}
			if tc.wantCode == http.StatusOK {
				// The approval bound the EXACT request: method, host,
				// path, body hash, nonce, expiry (§7.2).
				req := tc.provider.(*fakeProvider).lastReq
				if req == nil || req.Method != "GET" || req.Host != "127.0.0.1" || req.Path != "/v1/data" || req.Nonce == "" || req.ExpiresAt.IsZero() {
					t.Errorf("approval request not bound to the exact request: %+v", req)
				}
				if captured := h.capturedRequest(); !strings.Contains(captured.Headers.Get("Authorization"), testSecret) {
					t.Error("approved request was not injected")
				}
			}
		})
	}
}

func TestApprovalGrantGranularity(t *testing.T) {
	t.Parallel()
	bodyHash := func(b string) string {
		sum := sha256.Sum256([]byte(b))
		return hex.EncodeToString(sum[:])
	}
	tests := []struct {
		name    string
		each    string
		spec    GrantSpec
		method  string
		path    string
		body    string
		wantOK  bool
		comment string
	}{
		{
			name: "host grant covers any path", each: "host",
			spec:   GrantSpec{Each: "host", Host: "127.0.0.1", Lifetime: ApprovalSession, SessionID: "test-session"},
			method: "GET", path: "/v1/anything", wantOK: true,
		},
		{
			name: "endpoint grant covers its path", each: "endpoint",
			spec:   GrantSpec{Each: "endpoint", Host: "127.0.0.1", Path: "/v1/data", Lifetime: ApprovalSession, SessionID: "test-session"},
			method: "GET", path: "/v1/data", wantOK: true,
		},
		{
			name: "endpoint grant does not cover other paths", each: "endpoint",
			spec:   GrantSpec{Each: "endpoint", Host: "127.0.0.1", Path: "/v1/data", Lifetime: ApprovalSession, SessionID: "test-session"},
			method: "GET", path: "/v1/other", wantOK: false,
		},
		{
			name: "request grant covers the exact request", each: "request",
			spec: GrantSpec{Each: "request", Host: "127.0.0.1", Path: "/v1/data", Method: "POST", BodyHash: bodyHash("secret-body"), Lifetime: ApprovalOnce},
			// The request grant is created for the body the test sends.
			method: "POST", path: "/v1/data", body: "secret-body", wantOK: true,
		},
		{
			name: "request grant does not cover another body", each: "request",
			spec:   GrantSpec{Each: "request", Host: "127.0.0.1", Path: "/v1/data", Method: "POST", BodyHash: bodyHash("other-body"), Lifetime: ApprovalOnce},
			method: "POST", path: "/v1/data", body: "secret-body", wantOK: false,
		},
		{
			name: "request grant does not cover another method", each: "request",
			spec:   GrantSpec{Each: "request", Host: "127.0.0.1", Path: "/v1/data", Method: "GET", Lifetime: ApprovalOnce},
			method: "POST", path: "/v1/data", body: "secret-body", wantOK: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			eachDec := `@proxy={domain="127.0.0.1", approval={each="` + tc.each + `"}}`
			h := newApprovalHarness(t, []string{eachDec}, nil, nil)
			gs, err := NewGrantStore(filepath.Join(t.TempDir(), "approvals.json"))
			if err != nil {
				t.Fatalf("NewGrantStore: %v", err)
			}
			h.server.grants = gs
			spec := tc.spec
			spec.RuleID = firstRuleID(t, h)
			if _, err := gs.Grant(spec, time.Now()); err != nil {
				t.Fatalf("Grant: %v", err)
			}
			code := approvalRequest(t, h, tc.method, tc.path, tc.body)
			if tc.wantOK && code != http.StatusOK {
				t.Errorf("status = %d, want 200 (%s)", code, tc.comment)
			}
			if !tc.wantOK && code != http.StatusForbidden {
				t.Errorf("status = %d, want 403 (%s)", code, tc.comment)
			}
		})
	}
}

func TestApprovalOnceGrantConsumed(t *testing.T) {
	t.Parallel()
	h := newApprovalHarness(t, []string{`@proxy={domain="127.0.0.1", approval={each="host"}}`}, nil, nil)
	gs, err := NewGrantStore(filepath.Join(t.TempDir(), "approvals.json"))
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	h.server.grants = gs
	spec := GrantSpec{RuleID: firstRuleID(t, h), Each: "host", Host: "127.0.0.1", Lifetime: ApprovalOnce}
	if _, err := gs.Grant(spec, time.Now()); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if code := approvalRequest(t, h, "GET", "/v1/data", ""); code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", code)
	}
	if code := approvalRequest(t, h, "GET", "/v1/other", ""); code != http.StatusForbidden {
		t.Fatalf("second request status = %d, want 403 (once-grant consumed)", code)
	}
	// The consumption is persisted: a reopened store agrees.
	gs2, err := NewGrantStore(gs.path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	grants := gs2.List()
	if len(grants) != 1 || !grants[0].Used {
		t.Errorf("once-grant not persisted as used: %+v", grants)
	}
}

// TestApprovalDuplicateRuleIDsConsumeOnceGrantOnce pins the fix: two
// structurally identical approval rules compile to the SAME rule ID
// (the ID hashes the structural fields only) and both copies land in
// dec.Matched; Match then returns the SAME once-grant for both copies.
// Deferring consumption and consuming it once per matched rule denied
// the legitimate request (the second Consume saw the grant already
// used). The grant key must be consumed at most once per request.
func TestApprovalDuplicateRuleIDsConsumeOnceGrantOnce(t *testing.T) {
	t.Parallel()
	dec := `@proxy={domain="127.0.0.1", approval={each="host"}}`
	h := newApprovalHarness(t, []string{dec, dec}, nil, nil)
	// Precondition: the two identical decorators compile to two rules
	// carrying the SAME ID.
	rules := h.policy.Rules()
	if len(rules) != 2 || rules[0].ID != rules[1].ID {
		t.Skipf("policy no longer compiles duplicate rules with equal IDs: %d rules", len(rules))
	}
	gs, err := NewGrantStore(filepath.Join(t.TempDir(), "approvals.json"))
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	h.server.grants = gs
	spec := GrantSpec{RuleID: rules[0].ID, Each: "host", Host: "127.0.0.1", Lifetime: ApprovalOnce}
	if _, err := gs.Grant(spec, time.Now()); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if code := approvalRequest(t, h, "GET", "/v1/data", ""); code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (duplicate rule IDs must not double-consume the once-grant)", code)
	}
	// The once-grant was consumed exactly once (not twice, not zero).
	grants := gs.List()
	if len(grants) != 1 || !grants[0].Used {
		t.Errorf("once-grant not persisted as used exactly once: %+v", grants)
	}
	// The grant is spent: a further request is denied.
	if code := approvalRequest(t, h, "GET", "/v1/other", ""); code != http.StatusForbidden {
		t.Fatalf("second request status = %d, want 403 (once-grant consumed)", code)
	}
}

func TestApprovalSessionGrantBoundToSession(t *testing.T) {
	t.Parallel()
	h := newApprovalHarness(t, []string{`@proxy={domain="127.0.0.1", approval={each="host"}}`}, nil, nil)
	gs, err := NewGrantStore(filepath.Join(t.TempDir(), "approvals.json"))
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	h.server.grants = gs
	// A session grant of ANOTHER session never approves.
	spec := GrantSpec{RuleID: firstRuleID(t, h), Each: "host", Host: "127.0.0.1", Lifetime: ApprovalSession, SessionID: "other-session"}
	if _, err := gs.Grant(spec, time.Now()); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if code := approvalRequest(t, h, "GET", "/v1/data", ""); code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (session grant of another session)", code)
	}
	// The harness session's own grant approves.
	spec.SessionID = "test-session"
	if _, err := gs.Grant(spec, time.Now()); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if code := approvalRequest(t, h, "GET", "/v1/data", ""); code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (own session grant)", code)
	}
}

// TestApprovalAllMatchedRulesMustApprove pins the fix: dec.Keys is the
// union of the matched rules' keys, so an approval for ONE rule must
// never carry the secrets of a stricter rule — EVERY matched approval
// rule has to approve, and a denied request must not burn the once-
// grant of an approving rule (consumption is deferred).
func TestApprovalAllMatchedRulesMustApprove(t *testing.T) {
	t.Parallel()
	// Two matched approval rules for the same host: a weak
	// host-granularity detached rule (compiled first) and a strict
	// request-granularity attached rule (API_KEY + OTHER_KEY). The
	// harness has NO provider: only standing grants can approve.
	h := newHarness(t, harnessOpts{
		publicHost: func(string) bool { return true },
		rootDecs:   []string{`@proxy={domain="127.0.0.1", approval={each="host"}}`},
		itemDecs:   []string{`@proxy={domain="127.0.0.1", approval={each="request"}, keys=["OTHER_KEY"]}`},
		auditPath:  filepath.Join(t.TempDir(), "audit.log"),
		sessionID:  "test-session",
	})
	gs, err := NewGrantStore(filepath.Join(t.TempDir(), "approvals.json"))
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	h.server.grants = gs
	rules := h.policy.Rules()
	if len(rules) != 2 {
		t.Fatalf("want 2 compiled rules, got %d", len(rules))
	}
	weakID, strictID := rules[0].ID, rules[1].ID
	if weakID == strictID {
		t.Fatal("rule IDs collided")
	}
	// A once-grant for the WEAK rule only.
	if _, err := gs.Grant(GrantSpec{RuleID: weakID, Each: "host", Host: "127.0.0.1", Lifetime: ApprovalOnce}, time.Now()); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	// 1. The weak rule's grant does NOT satisfy the strict rule: the
	// request is denied (no injection) and the once-grant is NOT
	// burned (consumption is deferred until every rule approves).
	if code := approvalRequest(t, h, "GET", "/v1/data", ""); code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (the strict rule denies)", code)
	}
	if captured := h.capturedRequest(); captured.Headers != nil {
		t.Error("origin saw a request despite the strict rule's denial")
	}
	for _, g := range gs.List() {
		if g.Used {
			t.Errorf("the denied request burned the weak rule's once-grant %s", g.Key)
		}
	}
	entries := readAuditEntries(t, h.auditPath)
	var denied *AuditEntry
	for i := range entries {
		if entries[i].Decision == AuditApprovalDenied {
			denied = &entries[i]
		}
	}
	if denied == nil || denied.Rule != strictID {
		t.Errorf("denial not attributed to the strict rule: %+v", denied)
	}

	// 2. With a matching grant for the strict rule too, both rules
	// approve: the request goes through (no over-denial) and the
	// deferred once-grants are consumed now.
	if _, err := gs.Grant(GrantSpec{RuleID: strictID, Each: "request", Host: "127.0.0.1", Path: "/v1/data", Method: "GET", Lifetime: ApprovalOnce}, time.Now()); err != nil {
		t.Fatalf("Grant strict: %v", err)
	}
	if code := approvalRequest(t, h, "GET", "/v1/data", ""); code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (both rules approved)", code)
	}
	if captured := h.capturedRequest(); !strings.Contains(captured.Headers.Get("Authorization"), testSecret) {
		t.Error("approved request was not injected")
	}
	grants := gs.List()
	if len(grants) != 2 {
		t.Fatalf("want 2 grants, got %d", len(grants))
	}
	for _, g := range grants {
		if !g.Used {
			t.Errorf("once-grant %s not consumed after full approval", g.Key)
		}
	}
}

// TestGrantOnceConsumptionPersistFailureDenies pins the durability fix:
// a once-grant consumption whose persist fails is treated as FAILED
// (the grant stays unconsumed, the approval denies) — a grant is only
// ever consumed when its consumption is durable, so a failed persist
// cannot be resurrected by a later file rewrite.
func TestGrantOnceConsumptionPersistFailureDenies(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("directory-permission fault injection does not apply to root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "approvals.json")
	gs, err := NewGrantStore(path)
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	if _, err := gs.Grant(GrantSpec{RuleID: "rule-once", Each: "host", Host: "h", Lifetime: ApprovalOnce}, time.Now()); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	req := &ApprovalRequest{RuleID: "rule-once", Method: "GET", Host: "h", Path: "/x"}

	// Make the state directory read-only: the grants file stays
	// readable (Match reloads fine) but persist cannot write.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	g, ok := gs.Match(req, "", time.Now())
	if !ok {
		t.Fatal("grant did not match (the grants file is still readable)")
	}
	if gs.Consume(g.Key) {
		t.Error("consumption reported success although the persist could not write")
	}

	// Once the directory is writable again, the (still unconsumed)
	// grant consumes durably.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod back: %v", err)
	}
	if !gs.Consume(g.Key) {
		t.Error("consumption failed although the write path recovered")
	}
	gs2, err := NewGrantStore(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	grants := gs2.List()
	if len(grants) != 1 || !grants[0].Used {
		t.Errorf("consumption not persisted durably: %+v", grants)
	}
}

// TestApprovalRuleGranularityBoundsGrants pins the fix: the rule-
// declared approval granularity is the FLOOR for standing grants — a
// rule with approval={each="request"} is NOT satisfied by a host-
// granularity grant (the CLI default); a grant at the rule's own
// granularity approves.
func TestApprovalRuleGranularityBoundsGrants(t *testing.T) {
	t.Parallel()
	h := newApprovalHarness(t, []string{`@proxy={domain="127.0.0.1", approval={each="request"}}`}, nil, nil)
	gs, err := NewGrantStore(filepath.Join(t.TempDir(), "approvals.json"))
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	h.server.grants = gs
	// A host-granularity session grant: too coarse for the rule.
	if _, err := gs.Grant(GrantSpec{RuleID: firstRuleID(t, h), Each: "host", Host: "127.0.0.1", Lifetime: ApprovalSession, SessionID: "test-session"}, time.Now()); err != nil {
		t.Fatalf("Grant host: %v", err)
	}
	if code := approvalRequest(t, h, "GET", "/v1/data", ""); code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (a host grant cannot satisfy a request-granularity rule)", code)
	}
	if captured := h.capturedRequest(); captured.Headers != nil {
		t.Error("origin saw a request despite the granularity refusal")
	}
	// A grant at the rule's OWN granularity approves.
	if _, err := gs.Grant(GrantSpec{RuleID: firstRuleID(t, h), Each: "request", Host: "127.0.0.1", Path: "/v1/data", Method: "GET", Lifetime: ApprovalOnce}, time.Now()); err != nil {
		t.Fatalf("Grant request: %v", err)
	}
	if code := approvalRequest(t, h, "GET", "/v1/data", ""); code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (request grant at the rule's granularity)", code)
	}
}

func TestGrantStoreDurationExpiry(t *testing.T) {
	t.Parallel()
	gs, err := NewGrantStore(filepath.Join(t.TempDir(), "approvals.json"))
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	now := time.Now()
	ruleID := "rule-1"
	req := &ApprovalRequest{RuleID: ruleID, Method: "GET", Host: "api.example.com", Path: "/v1/x"}
	_, err = gs.Grant(GrantSpec{RuleID: ruleID, Each: "host", Host: "api.example.com", Lifetime: ApprovalDuration, Duration: time.Hour}, now)
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if _, ok := gs.Match(req, "", now.Add(30*time.Minute)); !ok {
		t.Error("duration grant did not match within its window")
	}
	if _, ok := gs.Match(req, "", now.Add(2*time.Hour)); ok {
		t.Error("expired duration grant still matched")
	}
}

// TestGrantStoreReloadPicksUpSameSizeSameMtimeRewrite pins the fix: a
// grants file rewritten with identical size and mtime (coarse-timestamp
// filesystems, rsync -t, same-length rewrites — grant keys are
// fixed-length) is picked up by the running store: the reload guard is
// the file CONTENT hash, not size+mtime.
func TestGrantStoreReloadPicksUpSameSizeSameMtimeRewrite(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "approvals.json")
	doc1 := `{
  "grants": [
    {
      "key": "rule-a|host|h|||",
      "ruleId": "rule-a",
      "each": "host",
      "host": "h",
      "lifetime": 1,
      "sessionId": "s",
      "createdAt": "2026-01-01T00:00:00Z"
    }
  ]
}
`
	if err := os.WriteFile(path, []byte(doc1), 0o600); err != nil {
		t.Fatalf("write doc1: %v", err)
	}
	gs, err := NewGrantStore(path)
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	// A same-size rewrite (swapping rule-a for rule-b keeps every byte
	// count) with the mtime pinned at the original value: a size+mtime
	// change check misses it.
	doc2 := strings.ReplaceAll(doc1, "rule-a", "rule-b")
	if len(doc2) != len(doc1) {
		t.Fatalf("test bug: rewrite lengths differ (%d vs %d)", len(doc2), len(doc1))
	}
	if err := os.WriteFile(path, []byte(doc2), 0o600); err != nil {
		t.Fatalf("write doc2: %v", err)
	}
	if err := os.Chtimes(path, st.ModTime(), st.ModTime()); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	grants := gs.List()
	if len(grants) != 1 || grants[0].RuleID != "rule-b" {
		t.Errorf("same-size/same-mtime rewrite not picked up: %+v", grants)
	}
}

func TestGrantMaxDurationCapsDurationGrant(t *testing.T) {
	t.Parallel()
	gs, err := NewGrantStore(filepath.Join(t.TempDir(), "approvals.json"))
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	now := time.Now()
	// A 1h grant request under a schema maxDuration of 10m is CAPPED.
	g, err := gs.Grant(GrantSpec{
		RuleID: "rule-1", Each: "host", Host: "api.example.com",
		Lifetime: ApprovalDuration, Duration: time.Hour, MaxDuration: 10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if limit := now.Add(10 * time.Minute); g.ExpiresAt.After(limit.Add(time.Second)) {
		t.Errorf("grant expiry %v exceeds the maxDuration cap %v", g.ExpiresAt, limit)
	}
	// A request within the cap stays untouched.
	g, err = gs.Grant(GrantSpec{
		RuleID: "rule-1", Each: "host", Host: "api.example.com",
		Lifetime: ApprovalDuration, Duration: 5 * time.Minute, MaxDuration: 10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if want := now.Add(5 * time.Minute); g.ExpiresAt.After(want.Add(time.Second)) {
		t.Errorf("grant expiry %v was altered although within the cap (%v)", g.ExpiresAt, want)
	}
}

// TestGrantMaxDurationReclampAtMatch pins the fix: the schema
// maxDuration is enforced at MATCH time against the CURRENT rule cap,
// not only at grant creation. Rule IDs exclude the approval options, so
// a duration grant created under a looser cap survives a schema
// tightening + daemon restart — it must never serve beyond the cap in
// force now.
func TestGrantMaxDurationReclampAtMatch(t *testing.T) {
	t.Parallel()
	gs, err := NewGrantStore(filepath.Join(t.TempDir(), "approvals.json"))
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	now := time.Now()
	// A 1h grant created under a schema maxDuration of 1h (the cap at
	// creation time allowed the full hour).
	if _, err := gs.Grant(GrantSpec{RuleID: "rule-1", Each: "host", Host: "api.example.com", Lifetime: ApprovalDuration, Duration: time.Hour, MaxDuration: time.Hour}, now); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	// The schema tightens to 5m: the request carries the CURRENT cap.
	req := &ApprovalRequest{RuleID: "rule-1", Each: "host", Method: "GET", Host: "api.example.com", Path: "/v1/x", MaxDuration: 5 * time.Minute}
	if _, ok := gs.Match(req, "", now.Add(4*time.Minute)); !ok {
		t.Error("grant within the tightened cap did not match")
	}
	if _, ok := gs.Match(req, "", now.Add(40*time.Minute)); ok {
		t.Error("grant beyond the tightened cap still matched (creation-time cap only)")
	}
	// Without a current cap (maxDuration=0) the stored expiry rules.
	reqUncapped := &ApprovalRequest{RuleID: "rule-1", Each: "host", Method: "GET", Host: "api.example.com", Path: "/v1/x"}
	if _, ok := gs.Match(reqUncapped, "", now.Add(40*time.Minute)); !ok {
		t.Error("uncapped request lost the grant within its stored expiry")
	}
}

func TestGrantStoreValidation(t *testing.T) {
	t.Parallel()
	gs, err := NewGrantStore(filepath.Join(t.TempDir(), "approvals.json"))
	if err != nil {
		t.Fatalf("NewGrantStore: %v", err)
	}
	base := GrantSpec{RuleID: "r", Host: "h", Lifetime: ApprovalSession, SessionID: "s"}
	tests := []struct {
		name string
		mut  func(*GrantSpec)
	}{
		{"unknown granularity", func(s *GrantSpec) { s.Each = "zone" }},
		{"endpoint without path", func(s *GrantSpec) { s.Each = "endpoint" }},
		{"request without method", func(s *GrantSpec) { s.Each = "request"; s.Path = "/x" }},
		{"session without session ID", func(s *GrantSpec) { s.SessionID = "" }},
		{"duration without duration", func(s *GrantSpec) { s.Lifetime = ApprovalDuration }},
		{"missing rule ID", func(s *GrantSpec) { s.RuleID = "" }},
		{"missing host", func(s *GrantSpec) { s.Host = "" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spec := base
			tc.mut(&spec)
			if _, err := gs.Grant(spec, time.Now()); err == nil {
				t.Error("invalid grant spec accepted")
			}
		})
	}
}

func TestNewApprovalRequestBinding(t *testing.T) {
	t.Parallel()
	now := time.Now()
	req := NewApprovalRequest("r1", RuleApproval{}, "get", "API.EXAMPLE.COM", "/x", "bh", now)
	if req.Method != "GET" {
		t.Errorf("method not normalized: %q", req.Method)
	}
	if req.Host != "API.EXAMPLE.COM" {
		t.Errorf("host not preserved: %q", req.Host)
	}
	if req.ExpiresAt != now.Add(DefaultApprovalWindow) {
		t.Errorf("expiry = %v, want now+%v", req.ExpiresAt, DefaultApprovalWindow)
	}
	if req.Each != ApprovalEachHost {
		t.Errorf("each = %q, want the host default", req.Each)
	}
	req2 := NewApprovalRequest("r1", RuleApproval{Each: ApprovalEachEndpoint, MaxDuration: 10 * time.Minute}, "GET", "h", "/x", "bh", now)
	if req2.ExpiresAt != now.Add(10*time.Minute) {
		t.Errorf("expiry = %v, want the rule maxDuration window", req2.ExpiresAt)
	}
	if req2.Each != ApprovalEachEndpoint {
		t.Errorf("each = %q, want the rule's granularity", req2.Each)
	}
	if req.Nonce == "" || req.Nonce == req2.Nonce {
		t.Error("nonces must be random per request")
	}
}

// mustReadFile reads a file or fails the test.
func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// TestPolicyApprovalCompile pins the compiled approval surface:
// `each` defaults to host, maxDuration carries through, and the rule
// ID is stable across recompiles of the same schema.
func TestPolicyApprovalCompile(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{}
	item := &load.Item{Key: "API_KEY", RawValue: "x"}
	item.Decorators = append(item.Decorators, mustDec(t, `@proxy={domain="api.example.com", approval={each="endpoint", maxDuration="30m"}}`))
	cfg.Set(item)
	p1, err := NewPolicy(cfg, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	rules := p1.Rules()
	if len(rules) != 1 || rules[0].Approval == nil {
		t.Fatalf("approval not compiled: %+v", rules)
	}
	if rules[0].Approval.Each != "endpoint" || rules[0].Approval.MaxDuration != 30*time.Minute {
		t.Errorf("approval spec = %+v", rules[0].Approval)
	}
	// Same schema, same run suffix → same rule ID (grant keys survive
	// hot reloads).
	p2, err := NewPolicyWithOptions(cfg, nil, NewPolicyOptions{RunSuffix: p1.RunSuffix()})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions: %v", err)
	}
	if p1.Rules()[0].ID != p2.Rules()[0].ID {
		t.Error("rule ID not stable across recompiles")
	}
	// Bare approval=true defaults to host granularity.
	cfg2 := &load.Config{}
	item2 := &load.Item{Key: "API_KEY", RawValue: "x"}
	item2.Decorators = append(item2.Decorators, mustDec(t, `@proxy={domain="api.example.com", approval=true}`))
	cfg2.Set(item2)
	p3, err := NewPolicy(cfg2, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if got := p3.Rules()[0].Approval.Each; got != ApprovalEachHost {
		t.Errorf("default each = %q, want host", got)
	}
}

// TestGrantKeyShape pins the grant key format (ruleId + granularity +
// scope, §7.2).
func TestGrantKeyShape(t *testing.T) {
	t.Parallel()
	key := GrantKey("r1", "host", "api.example.com", "", "", "")
	if !strings.HasPrefix(key, "r1|host|api.example.com") {
		t.Errorf("grant key = %q", key)
	}
}

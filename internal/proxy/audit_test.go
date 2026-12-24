package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// readAuditEntries reads an NDJSON audit log into entries.
func readAuditEntries(t *testing.T, path string) []AuditEntry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var out []AuditEntry
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

func TestAuditLogContent(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	client := h.childClient()
	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data?q=1", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	entries := readAuditEntries(t, h.auditPath)
	if len(entries) == 0 {
		t.Fatal("audit log is empty")
	}
	var allow *AuditEntry
	for i := range entries {
		if entries[i].Decision == AuditAllow {
			allow = &entries[i]
		}
	}
	if allow == nil {
		t.Fatalf("no allow entry: %+v", entries)
	}
	// The audit records host/method/path/decision/keynames ...
	if allow.Host != "127.0.0.1" {
		t.Errorf("host = %q", allow.Host)
	}
	if allow.Method != "GET" {
		t.Errorf("method = %q", allow.Method)
	}
	if allow.Path != "/v1/data" {
		t.Errorf("path = %q", allow.Path)
	}
	if len(allow.Keys) == 0 || allow.Keys[0] != "API_KEY" {
		t.Errorf("keys = %v", allow.Keys)
	}
	if allow.Rule == "" {
		t.Error("rule ID missing")
	}
	if allow.Session != "test-session" {
		t.Errorf("session tag = %q", allow.Session)
	}
}

// TestAuditNeverLogsValues is the MANDATORY leak test: a known secret
// (and the second secret injected via the rule's keys) must NEVER
// appear anywhere in the audit log — the log records coordinates,
// hashes, rule IDs and key NAMES only.
func TestAuditNeverLogsValues(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	client := h.childClient()
	// A request whose PATH and HEADER carry the secrets' placeholders;
	// the secret values cross the boundary only substituted into the
	// upstream request — never into the audit.
	req, err := http.NewRequest("POST", "https://"+h.originAddr()+"/v1/"+h.placeholder(), strings.NewReader("body "+h.otherPlaceholder()))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	// Sanity: the substitution really happened (the secret crossed to
	// the origin) — so the audit log had every chance to leak it.
	captured := h.capturedRequest()
	if !strings.Contains(captured.Headers.Get("Authorization"), testSecret) {
		t.Fatalf("precondition failed: secret not injected upstream: %q", captured.Headers.Get("Authorization"))
	}
	data, err := os.ReadFile(h.auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	log := string(data)
	for _, secret := range []string{testSecret, "REAL-VALUE-2"} {
		if strings.Contains(log, secret) {
			t.Errorf("audit log LEAKS the secret value %q:\n%s", secret, log)
		}
	}
	// The body hash is recorded (a hash, never the body).
	entries := readAuditEntries(t, h.auditPath)
	var found bool
	for _, e := range entries {
		if e.Decision == AuditAllow && e.BodyHash != "" {
			found = true
		}
	}
	if !found {
		t.Error("no allow entry with a body hash")
	}
}

func TestAuditRotation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	a, err := NewAuditLoggerWithOptions(path, "s", 300, 2)
	if err != nil {
		t.Fatalf("NewAuditLoggerWithOptions: %v", err)
	}
	defer func() { _ = a.Close() }()
	for i := range 20 {
		if err := a.Log(AuditEntry{Decision: AuditAllow, Reason: strings.Repeat("x", 40), Host: "h"}); err != nil {
			t.Fatalf("Log %d: %v", i, err)
		}
	}
	// The fresh log plus two rotations exist; the third is dropped.
	if _, err := os.Stat(path); err != nil {
		t.Errorf("audit.log: %v", err)
	}
	for i := range 2 {
		rot := filepath.Join(dir, "audit.log."+strconv.Itoa(i+1))
		if _, err := os.Stat(rot); err != nil {
			t.Errorf("rotation %d missing: %v", i+1, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.log.3")); !os.IsNotExist(err) {
		t.Errorf("audit.log.3 should not exist (maxFiles=2): %v", err)
	}
}

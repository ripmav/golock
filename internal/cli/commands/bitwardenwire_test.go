package commands

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/plugins/bitwarden"
)

// The E10S3 bitwarden pipeline tests (WP E10S3 decision 11): the plugin
// through the REAL load/resolve path — envspec → activate → resolve —
// with an httptest fake of the secrets-manager REST surface and a fake
// bw CLI fixture on PATH (the fake-CLI pattern of passwire_test.go:
// argv recording, exit-code knobs, no real Bitwarden, no real bw, no
// network). Every test here is serial: the fake bw fixture puts itself
// on PATH via t.Setenv.

const (
	bwWireClientID     = "wire-client-id"
	bwWireClientSecret = "wire-client-secret"
	bwWireAccessToken  = "wire-access-token"
	bwWireDBSecret     = "s3cr3t-wire-db"
	bwWireCacheSecret  = "s3cr3t-wire-cache"
	bwWireOtherSecret  = "s3cr3t-wire-other"
	// bwWireLeakMarker is NOT a config value: a product that quotes a
	// response body surfaces it raw (the §6.2 scrubbing cannot mask it).
	bwWireLeakMarker = "extra-credential-material-xyz"
)

func newBitwardenRegistry(t *testing.T) *plugin.Registry {
	t.Helper()
	r := plugin.NewRegistry()
	if err := bitwarden.Register(r); err != nil {
		t.Fatalf("bitwarden.Register: %v", err)
	}
	return r
}

// --- the REST fake -----------------------------------------------------------

// fakeBitwardenServer is an httptest fake of the Bitwarden secrets-
// manager surface (token exchange, organization listing, cipher
// fetch) with per-endpoint status/body knobs and request counters. A
// failing response echoes the request's Authorization header unless a
// body is configured — adversarial on purpose: the product must never
// quote a response body.
type fakeBitwardenServer struct {
	server string

	mu         sync.Mutex
	tokenReqs  int
	listReqs   int
	cipherReqs int

	tokenStatus  int
	tokenBody    string
	listStatus   int
	listBody     string
	cipherStatus int
	cipherBody   string

	ciphersByOrg map[string][]map[string]any
}

func newFakeBitwardenServer(t *testing.T, ciphersByOrg map[string][]map[string]any) *fakeBitwardenServer {
	t.Helper()
	f := &fakeBitwardenServer{ciphersByOrg: ciphersByOrg}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/connect/token", f.handleToken)
	mux.HandleFunc("GET /api/ciphers/organizationid/{org}", f.handleList)
	mux.HandleFunc("GET /api/ciphers/{id}", f.handleCipher)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.server = srv.URL
	return f
}

func (f *fakeBitwardenServer) handleToken(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.tokenReqs++
	status, body := f.tokenStatus, f.tokenBody
	f.mu.Unlock()
	if err := r.ParseForm(); err != nil ||
		r.Form.Get("grant_type") != "client_credentials" ||
		r.Form.Get("client_id") == "" || r.Form.Get("client_secret") == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(orEcho(body, r)))
		return
	}
	if body != "" {
		_, _ = w.Write([]byte(body))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": bwWireAccessToken,
		"expires_in":   3600,
		"token_type":   "Bearer",
	})
}

func (f *fakeBitwardenServer) handleList(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.listReqs++
	status, body := f.listStatus, f.listBody
	ciphers := f.ciphersByOrg[r.PathValue("org")]
	f.mu.Unlock()
	if !requireWireBearer(w, r) {
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(orEcho(body, r)))
		return
	}
	if body != "" {
		_, _ = w.Write([]byte(body))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": ciphers, "continuationToken": nil})
}

func (f *fakeBitwardenServer) handleCipher(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.cipherReqs++
	status, body := f.cipherStatus, f.cipherBody
	var found map[string]any
	for _, list := range f.ciphersByOrg {
		for _, c := range list {
			if c["id"] == r.PathValue("id") {
				found = c
			}
		}
	}
	f.mu.Unlock()
	if !requireWireBearer(w, r) {
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(orEcho(body, r)))
		return
	}
	if body != "" {
		_, _ = w.Write([]byte(body))
		return
	}
	if found == nil {
		http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(found)
}

// orEcho builds an error body: the configured one, else one echoing
// the request's Authorization header (plus the leak marker).
func orEcho(body string, r *http.Request) string {
	if body != "" {
		return body
	}
	return fmt.Sprintf(`{"error":"server_error","auth":%q,"leak":%q}`, r.Header.Get("Authorization"), bwWireLeakMarker)
}

func requireWireBearer(w http.ResponseWriter, r *http.Request) bool {
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if auth == "" || auth == r.Header.Get("Authorization") {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return false
	}
	return true
}

func (f *fakeBitwardenServer) counts() (token, list, cipher int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokenReqs, f.listReqs, f.cipherReqs
}

func wireCipher(id, name, user, pass string) map[string]any {
	c := map[string]any{"id": id, "name": name}
	login := map[string]any{}
	if user != "" {
		login["username"] = user
	}
	if pass != "" {
		login["password"] = pass
	}
	if len(login) > 0 {
		c["login"] = login
	}
	return c
}

func wireCiphers() map[string][]map[string]any {
	return map[string][]map[string]any{
		"org1": {
			wireCipher("cipher-1", "Database Prod", "dbuser", bwWireDBSecret),
			wireCipher("cipher-2", "Redis Cache", "cacheuser", bwWireCacheSecret),
			wireCipher("cipher-3", "Queue", "queueuser", "s3cr3t-wire-queue"),
		},
		"org2": {
			wireCipher("cipher-9", "Other Org DB", "otheruser", bwWireOtherSecret),
		},
	}
}

// wireCredEnv places the machine-token credentials in the process
// environment: the $CW_ID/$CW_SECRET references resolve through
// preResolveItemLookup's env layer — the CI pattern (the credentials
// live outside the schema AND outside the rendered output).
func wireCredEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CW_ID", bwWireClientID)
	t.Setenv("CW_SECRET", bwWireClientSecret)
}

// --- acceptance: REST resolution through the real load path ----------------------

func TestBitwardenWireRESTResolution(t *testing.T) {
	wireCredEnv(t)
	srv := newFakeBitwardenServer(t, wireCiphers())
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n" +
			"# @initBitwarden(client_id=$CW_ID, client_secret=$CW_SECRET, server=" + srv.server + ", organization=org1)\n" +
			"\nEMAIL=bitwarden(cipher-1/password)\n" +
			"REF_U=Database Prod/username\n" +
			"WIRE_USER=bitwarden($REF_U)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"EMAIL=" + bwWireDBSecret, "WIRE_USER=dbuser"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	// The default backend is rest (no backend= argument; bw is not on
	// PATH in this test at all).
	if token, _, _ := srv.counts(); token != 1 {
		t.Errorf("token requests = %d, want 1", token)
	}
	// Secret hygiene: the resolved values reach the value contract
	// (stdout); the credentials and the access token never appear in
	// any channel.
	for _, leak := range []string{bwWireClientSecret, bwWireAccessToken} {
		if strings.Contains(stdout, leak) || strings.Contains(stderr, leak) {
			t.Errorf("output = %q / %q, must not carry %q", stdout, stderr, leak)
		}
	}
	for _, secret := range []string{bwWireDBSecret, bwWireCacheSecret} {
		if strings.Contains(stderr, secret) {
			t.Errorf("stderr = %q, must not carry the resolved secret %q", stderr, secret)
		}
	}
}

func TestBitwardenWireRESTBulkTokenCached(t *testing.T) {
	wireCredEnv(t)
	srv := newFakeBitwardenServer(t, wireCiphers())
	// D repeats A's reference: the cached cipher serves it without a
	// second fetch — bounded even with duplicate references.
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n" +
			"# @initBitwarden(client_id=$CW_ID, client_secret=$CW_SECRET, server=" + srv.server + ", organization=org1)\n" +
			"\nEMAIL=bitwarden(cipher-1/password)\n" +
			"WIRE_USER=bitwarden(cipher-2/username)\n" +
			"WIRE_PASS=bitwarden(cipher-3/password)\n" +
			"DUP=bitwarden(cipher-1/password)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"EMAIL=" + bwWireDBSecret, "WIRE_USER=cacheuser", "WIRE_PASS=s3cr3t-wire-queue", "DUP=" + bwWireDBSecret} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	// Bounded bulk: one token fetch + one listing for all four values;
	// one cipher fetch per distinct cipher.
	token, list, cipher := srv.counts()
	if token != 1 {
		t.Errorf("token requests = %d, want 1 (never per value)", token)
	}
	if list != 1 {
		t.Errorf("listing requests = %d, want 1", list)
	}
	if cipher != 3 {
		t.Errorf("cipher requests = %d, want 3 (one per distinct cipher)", cipher)
	}
	for _, leak := range []string{bwWireClientSecret, bwWireAccessToken} {
		if strings.Contains(stdout, leak) || strings.Contains(stderr, leak) {
			t.Errorf("output = %q / %q, must not carry %q", stdout, stderr, leak)
		}
	}
}

// TestBitwardenWireRESTDuplicateTitle: titles are not unique — a
// reference matching several cipher titles fails the load with the
// loud ambiguity error listing the candidates, never a silent first
// match delivering the wrong secret (bug round 1, bug 1).
func TestBitwardenWireRESTDuplicateTitle(t *testing.T) {
	wireCredEnv(t)
	srv := newFakeBitwardenServer(t, map[string][]map[string]any{
		"org1": {
			wireCipher("g1", "Gmail", "g1user", "s3cr3t-wire-gmail-1"),
			wireCipher("g2", "Gmail", "g2user", "s3cr3t-wire-gmail-2"),
		},
	})
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n" +
			"# @initBitwarden(client_id=$CW_ID, client_secret=$CW_SECRET, server=" + srv.server + ", organization=org1)\n" +
			"\nEMAIL=bitwarden(Gmail/password)\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"multiple", "Gmail", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	// Neither duplicate's secret may surface: the ambiguity is loud,
	// never a silent first match.
	for _, secret := range []string{"s3cr3t-wire-gmail-1", "s3cr3t-wire-gmail-2"} {
		if strings.Contains(stderr, secret) || strings.Contains(stdout, secret) {
			t.Errorf("output = %q / %q, must not carry %q", stdout, stderr, secret)
		}
	}
}

// --- acceptance: backend selection + selected-but-unavailable ----------------------

func TestBitwardenWireCLIResolution(t *testing.T) {
	bw := newFakeBitwardenBW(t, map[string]string{
		"cipher-1": `{"id":"cipher-1","name":"Database Prod","login":{"username":"dbuser","password":"` + bwWireDBSecret + `"}}`,
		"cipher-2": `{"id":"cipher-2","name":"Redis Cache","login":{"username":"cacheuser","password":"` + bwWireCacheSecret + `"}}`,
	})
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n# @initBitwarden(backend=cli)\n\n" +
			"EMAIL=bitwarden(cipher-1/password)\n" +
			"REF_R=Redis Cache/password\n" +
			"WIRE_USER=bitwarden($REF_R)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"EMAIL=" + bwWireDBSecret, "WIRE_USER=" + bwWireCacheSecret} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	// Bounded bulk: one cached listing + one get per distinct item.
	want := []string{"list\titems", "get\titem\tcipher-1", "get\titem\tcipher-2"}
	if got := bw.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
	if strings.Contains(stderr, bwWireDBSecret) {
		t.Errorf("stderr = %q, must not carry the secret", stderr)
	}
}

func TestBitwardenWireCLIMissingCLI(t *testing.T) {
	// An empty PATH dir hides any system bw: LookPath fails at resolve
	// time (decision 4 — not at load).
	t.Setenv("PATH", t.TempDir())
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n# @initBitwarden(backend=cli)\n\nEMAIL=bitwarden(cipher-1/password)\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"bw", "not found on PATH", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
}

// TestBitwardenWireCLIUnconfiguredSession: the CLI backend selected but
// the bw session unusable — a loud located error (decision 4).
func TestBitwardenWireCLIUnconfiguredSession(t *testing.T) {
	bw := newFakeBitwardenBW(t, map[string]string{
		"cipher-1": `{"id":"cipher-1","name":"Database Prod","login":{"password":"` + bwWireDBSecret + `"}}`,
	})
	bw.setKnob(t, "list_exit", "1")
	bw.setKnob(t, "list_msg", "Could not unlock vault. Please try again.")
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n# @initBitwarden(backend=cli)\n\nEMAIL=bitwarden(cipher-1/password)\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"bw list items", "Could not unlock vault", "EMAIL", "cipher-1/password"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if strings.Contains(stderr, bwWireDBSecret) {
		t.Errorf("stderr = %q, must not carry the secret", stderr)
	}
}

// TestBitwardenWireRESTMissingCredentials: the rest backend selected
// but a machine-token credential missing — rejected at declaration
// (the validator), loudly, naming the argument.
func TestBitwardenWireRESTMissingCredentials(t *testing.T) {
	srv := newFakeBitwardenServer(t, wireCiphers())
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n" +
			"# @initBitwarden(backend=rest, client_id=$CW_ID, server=" + srv.server + ")\n" +
			"\nEMAIL=bitwarden(cipher-1/password)\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"initBitwarden", "client_secret"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if token, _, _ := srv.counts(); token != 0 {
		t.Errorf("token requests = %d, want 0 (the declaration fails before any request)", token)
	}
}

// TestBitwardenWireForEnvBackendRejected: backend=forEnv(...) is
// rejected at declaration — backend is not a boolean flag (the gated
// value is the "true" flag, never a backend; gated off, backend= would
// silently fall back to rest). Adopted question (a), bug round 1.
// Gating ON (--env=dev) makes the pre-fix failure concrete: the gated
// "true" value would reach backendOf as a confusing resolve-time error.
func TestBitwardenWireForEnvBackendRejected(t *testing.T) {
	wireCredEnv(t)
	srv := newFakeBitwardenServer(t, wireCiphers())
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n" +
			"# @initBitwarden(client_id=$CW_ID, client_secret=$CW_SECRET, server=" + srv.server + ", backend=forEnv(dev))\n" +
			"\nEMAIL=bitwarden(cipher-1/password)\n",
	}, "--env=dev")
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"initBitwarden", "forEnv(...)", "not supported"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if token, _, _ := srv.counts(); token != 0 {
		t.Errorf("token requests = %d, want 0 (the declaration fails before any request)", token)
	}
}

// --- acceptance: parse errors ------------------------------------------------------

func TestBitwardenWireParseErrors(t *testing.T) {
	wireCredEnv(t)
	srv := newFakeBitwardenServer(t, wireCiphers())
	tests := []struct {
		name    string
		ref     string
		wantErr []string
	}{
		{name: "missing field part", ref: "bitwarden(db)", wantErr: []string{"missing the field part", "db", "EMAIL"}},
		{name: "empty cipher", ref: "bitwarden(/password)", wantErr: []string{"empty component", "EMAIL"}},
		{name: "empty field", ref: "bitwarden(db/)", wantErr: []string{"empty component", "EMAIL"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
				".env.schema": "# @plugin(bitwarden)\n" +
					"# @initBitwarden(client_id=$CW_ID, client_secret=$CW_SECRET, server=" + srv.server + ")\n" +
					"\nEMAIL=" + tt.ref + "\n",
			})
			if code == 0 {
				t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr = %q, want it to contain %q", stderr, want)
				}
			}
			if strings.Contains(stderr, bwWireClientSecret) || strings.Contains(stderr, bwWireAccessToken) {
				t.Errorf("stderr = %q, must not carry credential material", stderr)
			}
		})
	}
}

// --- acceptance: $ITEM handoff for the machine-token credentials ---------------------

func TestBitwardenWireInitReferenceHandoff(t *testing.T) {
	wireCredEnv(t)
	srv := newFakeBitwardenServer(t, wireCiphers())
	dir := t.TempDir()
	// The schema holds the $ITEM references; the credential literals
	// live outside the schema (here: the process environment — the CI
	// pattern; the schema-item source is covered by the shared
	// preResolveItemLookup tests).
	schema := "# @plugin(bitwarden)\n" +
		"# @initBitwarden(client_id=$CW_ID, client_secret=$CW_SECRET, server=" + srv.server + ", organization=org1)\n" +
		"\nEMAIL=bitwarden(cipher-1/password)\n"
	if err := os.WriteFile(filepath.Join(dir, ".env.schema"), []byte(schema), 0o644); err != nil {
		t.Fatalf("write schema: %v", err)
	}
	code, stdout, stderr := runPassWireLoadDir(t, newBitwardenRegistry(t), dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+bwWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	// The instance received the RESOLVED credentials: the fake accepted
	// the token exchange (the form carried the resolved values).
	if token, _, _ := srv.counts(); token != 1 {
		t.Errorf("token requests = %d, want 1 (the handoff resolved)", token)
	}
	// The schema holds the references, not the literals; the
	// error/warning channels carry no secret and no credential.
	schemaData, err := os.ReadFile(filepath.Join(dir, ".env.schema"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	if !strings.Contains(string(schemaData), "$CW_ID") || !strings.Contains(string(schemaData), "$CW_SECRET") {
		t.Errorf("schema = %q, want it to carry the $CW_ID/$CW_SECRET references", schemaData)
	}
	if strings.Contains(string(schemaData), bwWireClientSecret) {
		t.Error("the schema leaks the client secret literal")
	}
	for _, secret := range []string{bwWireDBSecret, bwWireClientSecret, bwWireAccessToken} {
		if strings.Contains(stderr, secret) {
			t.Errorf("stderr = %q, must not carry %q", stderr, secret)
		}
	}
}

// --- secret hygiene: error bodies never quoted ---------------------------------------

// TestBitwardenWireErrorHygiene: the fake answers the token exchange
// with a 500 whose body echoes credential material (including a marker
// that is NOT a config value, so no scrubbing can mask it) — the error
// channel must stay clean.
func TestBitwardenWireErrorHygiene(t *testing.T) {
	wireCredEnv(t)
	srv := newFakeBitwardenServer(t, wireCiphers())
	srv.mu.Lock()
	srv.tokenStatus = 500
	srv.tokenBody = `{"error":"boom","client_secret":"` + bwWireClientSecret + `","leak":"` + bwWireLeakMarker + `"}`
	srv.mu.Unlock()
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n" +
			"# @initBitwarden(client_id=$CW_ID, client_secret=$CW_SECRET, server=" + srv.server + ", organization=org1)\n" +
			"\nEMAIL=bitwarden(cipher-1/password)\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, secret := range []string{bwWireClientSecret, bwWireAccessToken, bwWireLeakMarker} {
		if strings.Contains(stderr, secret) {
			t.Errorf("stderr = %q, must not carry %q", stderr, secret)
		}
	}
	if !strings.Contains(stderr, "500") {
		t.Errorf("stderr = %q, want the HTTP status in the located error", stderr)
	}
}

// --- instance selection ----------------------------------------------------------------

func TestBitwardenWireInstanceSelection(t *testing.T) {
	wireCredEnv(t)
	srv := newFakeBitwardenServer(t, wireCiphers())
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n" +
			"# @initBitwarden(id=dev, client_id=$CW_ID, client_secret=$CW_SECRET, server=" + srv.server + ", organization=org1)\n" +
			"# @initBitwarden(id=prod, client_id=$CW_ID, client_secret=$CW_SECRET, server=" + srv.server + ", organization=org2)\n" +
			"\nDEV=bitwarden(cipher-1/password, id=dev)\n" +
			"PROD=bitwarden(cipher-9/password, id=prod)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"DEV=" + bwWireDBSecret, "PROD=" + bwWireOtherSecret} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	// Each instance fetches its own token and listing (instance-scoped
	// cache keys, org-scoped listings).
	token, list, _ := srv.counts()
	if token != 2 || list != 2 {
		t.Errorf("counts = (token %d, list %d), want (2, 2) — one exchange + one listing per instance", token, list)
	}
}

// --- CLI single argv + stdin closed ------------------------------------------------------

// TestBitwardenWireCLISingleArgv: an item id containing whitespace
// arrives as ONE argv entry (a shell-interpolated call would split it
// into extra tab-separated record fields).
func TestBitwardenWireCLISingleArgv(t *testing.T) {
	bw := newFakeBitwardenBW(t, map[string]string{
		"id with space": `{"id":"id with space","name":"Spaced Item","login":{"password":"s3cr3t-wire-spaced"}}`,
	})
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n# @initBitwarden(backend=cli)\n\n" +
			"REF_S=Spaced Item/password\n" +
			"EMAIL=bitwarden($REF_S)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL=s3cr3t-wire-spaced") {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	want := []string{"list\titems", "get\titem\tid with space"}
	if got := bw.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (the id is one argv entry)", got, want)
	}
}

// TestBitwardenWireCLIStdinClosed: bw runs with stdin closed — a bw
// that would prompt fails loudly instead of hanging the load (the fake
// fails every invocation when the stdin probe reads EOF).
func TestBitwardenWireCLIStdinClosed(t *testing.T) {
	bw := newFakeBitwardenBW(t, map[string]string{
		"cipher-1": `{"id":"cipher-1","name":"Database Prod","login":{"password":"` + bwWireDBSecret + `"}}`,
	})
	bw.setKnob(t, "stdin_probe", "1")
	code, stdout, stderr := runPassWireLoad(t, newBitwardenRegistry(t), map[string]string{
		".env.schema": "# @plugin(bitwarden)\n# @initBitwarden(backend=cli)\n\nEMAIL=bitwarden(cipher-1/password)\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if !strings.Contains(stderr, "stdin closed") {
		t.Errorf("stderr = %q, want the probe's stdin-closed diagnostic (bw never prompts)", stderr)
	}
	if strings.Contains(stderr, bwWireDBSecret) {
		t.Errorf("stderr = %q, must not carry the secret", stderr)
	}
}

// --- the compiled-in registry ----------------------------------------------------------

// TestBitwardenWireBuiltinRegistry exercises the production path: the
// real builtinPlugins registry (NewLoadCommand, no injection) with the
// machine-token credentials in the process environment.
func TestBitwardenWireBuiltinRegistry(t *testing.T) {
	srv := newFakeBitwardenServer(t, wireCiphers())
	t.Setenv("CW_ID", bwWireClientID)
	t.Setenv("CW_SECRET", bwWireClientSecret)
	dir := t.TempDir()
	schema := "# @plugin(bitwarden)\n" +
		"# @initBitwarden(client_id=$CW_ID, client_secret=$CW_SECRET, server=" + srv.server + ", organization=org1)\n" +
		"\nEMAIL=bitwarden(cipher-1/password)\n"
	if err := os.WriteFile(filepath.Join(dir, ".env.schema"), []byte(schema), 0o644); err != nil {
		t.Fatalf("write schema: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&outBuf, &errBuf))
	code := cli.New(reg).Run([]string{"load", dir}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "EMAIL="+bwWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret via builtinPlugins", outBuf.String())
	}
	if strings.Contains(errBuf.String(), bwWireClientSecret) || strings.Contains(errBuf.String(), bwWireDBSecret) {
		t.Errorf("stderr = %q, must not carry credential material", errBuf.String())
	}
}

// --- the fake bw CLI fixture ------------------------------------------------------------

// fakeBitwardenBW is a fake bw CLI fixture: a shell script that records
// every invocation (argv — tab-separated) and serves list/get from
// fixture files under its root.
type fakeBitwardenBW struct{ root string }

// fakeBitwardenBWScript is the fixture script; @ROOT@ is replaced with
// the fixture root at generation time.
const fakeBitwardenBWScript = `#!/bin/sh
# Fake bw CLI (test fixture): records every invocation and serves
# list/get from fixture files under @ROOT@.
root="@ROOT@"
{
	first=1
	for a in "$@"; do
		[ "$first" -eq 1 ] || printf '\t'
		printf '%s' "$a"
		first=0
	done
	printf '\n'
} >> "$root/record"
if [ -f "$root/stdin_probe" ]; then
	if read -r probe; then
		printf 'stdin was open\n' >&2
		exit 8
	fi
	printf 'stdin closed\n' >&2
	exit 7
fi
case "$1" in
list)
	if [ -f "$root/list_exit" ]; then
		[ -f "$root/list_msg" ] && cat "$root/list_msg" >&2
		exit "$(cat "$root/list_exit")"
	fi
	if [ -f "$root/list_body" ]; then
		cat "$root/list_body"
		exit 0
	fi
	printf '['
	first=1
	while IFS="$(printf '\t')" read -r item_id item_json; do
		[ "$first" -eq 1 ] || printf ','
		printf '%s' "$item_json"
		first=0
	done < "$root/items"
	printf ']\n'
	;;
get)
	if [ -f "$root/get_exit" ]; then
		[ -f "$root/get_msg" ] && cat "$root/get_msg" >&2
		exit "$(cat "$root/get_exit")"
	fi
	while IFS="$(printf '\t')" read -r item_id item_json; do
		if [ "$item_id" = "$3" ]; then
			printf '%s\n' "$item_json"
			exit 0
		fi
	done < "$root/items"
	printf 'bw: item %s not found\n' "$3" >&2
	exit 1
	;;
*)
	printf 'fake bw: unsupported subcommand: %s\n' "$1" >&2
	exit 64
	;;
esac
`

func newFakeBitwardenBW(t *testing.T, items map[string]string) *fakeBitwardenBW {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake bw CLI is a POSIX shell script")
	}
	root := t.TempDir()
	var manifest strings.Builder
	for id, itemJSON := range items {
		fmt.Fprintf(&manifest, "%s\t%s\n", id, itemJSON)
	}
	if err := os.WriteFile(filepath.Join(root, "items"), []byte(manifest.String()), 0o644); err != nil {
		t.Fatalf("write items: %v", err)
	}
	script := strings.ReplaceAll(fakeBitwardenBWScript, "@ROOT@", root)
	if err := os.WriteFile(filepath.Join(root, "bw"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake bw: %v", err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Prime the exec: a freshly written script can hit a transient
	// ETXTBSY under load (the runPassWithRetry precedent); the priming
	// call lands in the record file, which we truncate afterwards.
	for attempt := 1; ; attempt++ {
		_, primeErr := runFakeBWPrime(root)
		if primeErr == nil || !errors.Is(primeErr, syscall.ETXTBSY) {
			break
		}
		if attempt >= 20 {
			t.Fatalf("fake bw priming after %d attempts: %v", attempt, primeErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := os.Truncate(filepath.Join(root, "record"), 0); err != nil {
		t.Fatalf("truncate record: %v", err)
	}
	return &fakeBitwardenBW{root: root}
}

func runFakeBWPrime(root string) (string, error) {
	out, err := exec.Command(filepath.Join(root, "bw"), "fake-prime").Output()
	return string(out), err
}

func (f *fakeBitwardenBW) setKnob(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// invocations returns the recorded invocations (one line per call:
// argv — tab-separated), in order.
func (f *fakeBitwardenBW) invocations(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, "record"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		t.Fatalf("read record: %v", err)
	}
	s := strings.TrimRight(string(data), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

func TestRegisterProxyTransformSchemeValidation(t *testing.T) {
	t.Parallel()
	noop := func(*OutboundRequest, string) error { return nil }

	t.Run("empty name", func(t *testing.T) {
		t.Parallel()
		if err := RegisterProxyTransformScheme("", "test", noop); err == nil {
			t.Error("empty scheme name: want an error")
		}
		if err := RegisterProxyTransformScheme("   ", "test", noop); err == nil {
			t.Error("whitespace scheme name: want an error")
		}
	})

	t.Run("nil apply", func(t *testing.T) {
		t.Parallel()
		if err := RegisterProxyTransformScheme("test-nil-apply", "test", nil); err == nil {
			t.Error("nil apply: want an error")
		}
	})

	t.Run("duplicate registration", func(t *testing.T) {
		t.Parallel()
		if err := RegisterProxyTransformScheme("test-duplicate", "first", noop); err != nil {
			t.Fatalf("first registration: %v", err)
		}
		err := RegisterProxyTransformScheme("test-duplicate", "second", noop)
		if err == nil {
			t.Fatal("duplicate registration: want an error")
		}
		if !strings.Contains(err.Error(), "test-duplicate") {
			t.Errorf("duplicate error %q does not name the scheme", err)
		}
	})
}

func TestLookupProxyTransformScheme(t *testing.T) {
	t.Parallel()
	var called bool
	apply := func(out *OutboundRequest, secret string) error {
		called = true
		out.Header.Set("X-Test", secret)
		return nil
	}
	if err := RegisterProxyTransformScheme("test-lookup", "lookup probe", apply); err != nil {
		t.Fatalf("RegisterProxyTransformScheme: %v", err)
	}

	got, ok := LookupProxyTransformScheme("test-lookup")
	if !ok {
		t.Fatal("LookupProxyTransformScheme: scheme not found after registration")
	}
	out := &OutboundRequest{Header: http.Header{}}
	if err := got(out, "sec"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !called || out.Header.Get("X-Test") != "sec" {
		t.Errorf("apply did not run as registered (called=%v, header=%q)", called, out.Header.Get("X-Test"))
	}

	if _, ok := LookupProxyTransformScheme("test-lookup-missing"); ok {
		t.Error("unknown scheme: want not-found")
	}
}

func TestProxyTransformSchemesListing(t *testing.T) {
	t.Parallel()
	if err := RegisterProxyTransformScheme("test-listing-b", "beta", func(*OutboundRequest, string) error { return nil }); err != nil {
		t.Fatalf("register test-listing-b: %v", err)
	}
	if err := RegisterProxyTransformScheme("test-listing-a", "alpha", func(*OutboundRequest, string) error { return nil }); err != nil {
		t.Fatalf("register test-listing-a: %v", err)
	}

	schemes := ProxyTransformSchemes()
	if len(schemes) == 0 {
		t.Fatal("registry listing is empty")
	}
	if !slices.IsSortedFunc(schemes, func(a, b TransformSchemeInfo) int {
		return strings.Compare(a.Name, b.Name)
	}) {
		t.Error("scheme listing is not sorted by name")
	}
	names := make([]string, len(schemes))
	for i, s := range schemes {
		names[i] = s.Name
	}
	for _, want := range []string{"test-listing-a", "test-listing-b"} {
		if !slices.Contains(names, want) {
			t.Errorf("listing does not contain %q: %v", want, names)
		}
	}

	if names := ProxyTransformSchemeNames(); !slices.IsSorted(names) {
		t.Errorf("scheme names not sorted: %v", names)
	}
}

func TestOutboundRequestURI(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		out  OutboundRequest
		want string
	}{
		{"path only", OutboundRequest{Path: "/v1/data"}, "/v1/data"},
		{"with query", OutboundRequest{Path: "/v1/data", RawQuery: "a=1&b=2"}, "/v1/data?a=1&b=2"},
		{"empty query kept out", OutboundRequest{Path: "/", RawQuery: ""}, "/"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.out.URI(); got != tc.want {
				t.Errorf("URI() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestHmacSchemesSignCanonicalRequest(t *testing.T) {
	t.Parallel()
	// The expected signature is computed INDEPENDENTLY of the scheme
	// implementation: the canonical string is assembled below from the
	// request fields and the HMAC is recomputed with crypto/hmac.
	const secret = "signing-secret"
	out := &OutboundRequest{
		Method:   "POST",
		Host:     "api.example.com:443",
		Path:     "/v1/data",
		RawQuery: "page=2",
		Header:   http.Header{},
		Body:     []byte(`{"k":"v"}`),
	}
	// The canonical string is assembled here from the request fields
	// (the body hash recomputed independently), not via CanonicalRequest.
	bodySum := sha256.Sum256([]byte(`{"k":"v"}`))
	canonical := "POST\n/v1/data?page=2\napi.example.com:443\n" + hex.EncodeToString(bodySum[:])

	tests := []struct {
		scheme  string
		prefix  string
		newHash func() hash.Hash
	}{
		{"hmac-sha256", "sha256", sha256.New},
		{"hmac-sha512", "sha512", sha512.New},
	}
	for _, tc := range tests {
		t.Run(tc.scheme, func(t *testing.T) {
			t.Parallel()
			apply, ok := LookupProxyTransformScheme(tc.scheme)
			if !ok {
				t.Fatalf("scheme %q not registered", tc.scheme)
			}
			got := &OutboundRequest{
				Method:   out.Method,
				Host:     out.Host,
				Path:     out.Path,
				RawQuery: out.RawQuery,
				Header:   http.Header{},
				Body:     out.Body,
			}
			if err := apply(got, secret); err != nil {
				t.Fatalf("apply: %v", err)
			}
			mac := hmac.New(tc.newHash, []byte(secret))
			_, _ = mac.Write([]byte(canonical))
			want := tc.prefix + "=" + hex.EncodeToString(mac.Sum(nil))
			if header := got.Header.Get(TransformSignatureHeader); header != want {
				t.Errorf("%s header = %q, want %q", TransformSignatureHeader, header, want)
			}
		})
	}
	// Sanity: the canonical string the schemes sign is the documented
	// four-line form (guards against a silent format change).
	if got := CanonicalRequest(&OutboundRequest{Method: "GET", Host: "h:443", Path: "/p"}); !strings.HasPrefix(got, "GET\n/p\nh:443\n") {
		t.Errorf("CanonicalRequest = %q, want the METHOD\\nURI\\nHOST\\nBODY_SHA256 form", got)
	}
	if parts := strings.Split(CanonicalRequest(&OutboundRequest{Method: "GET", Host: "h:443", Path: "/p"}), "\n"); len(parts) != 4 || parts[3] != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("CanonicalRequest body hash part = %v, want the SHA-256 of the empty string", parts)
	}
}

func TestHttpBasicSchemeAppliesCredential(t *testing.T) {
	t.Parallel()
	apply, ok := LookupProxyTransformScheme("http-basic")
	if !ok {
		t.Fatal("http-basic scheme not registered")
	}
	tests := []struct {
		name     string
		secret   string
		existing string // Authorization the child (or substitution) sent
		want     string
	}{
		{"user and password", "user:pass", "", "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))},
		{"colon inside password", "user:pa:ss", "", "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pa:ss"))},
		{"no colon: empty password", "user", "", "Basic " + base64.StdEncoding.EncodeToString([]byte("user:"))},
		{"empty password", "user:", "", "Basic " + base64.StdEncoding.EncodeToString([]byte("user:"))},
		{"overwrites an existing header", "user:pass", "Bearer whatever", "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := &OutboundRequest{Header: http.Header{}}
			if tc.existing != "" {
				out.Header.Set("Authorization", tc.existing)
			}
			if err := apply(out, tc.secret); err != nil {
				t.Fatalf("apply: %v", err)
			}
			if got := out.Header.Get("Authorization"); got != tc.want {
				t.Errorf("Authorization = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuiltinSchemesAreRegistered(t *testing.T) {
	t.Parallel()
	names := ProxyTransformSchemeNames()
	for _, want := range []string{"hmac-sha256", "hmac-sha512", "http-basic"} {
		if !slices.Contains(names, want) {
			t.Errorf("built-in scheme %q is not registered (names: %v)", want, names)
		}
	}
	for _, s := range ProxyTransformSchemes() {
		if s.Name == "hmac-sha256" || s.Name == "hmac-sha512" || s.Name == "http-basic" {
			if s.Description == "" {
				t.Errorf("scheme %q has no description", s.Name)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// End-to-end transform tests (E11S3): the harness wires the MITM proxy,
// the child client and a fake TLS origin — everything stays on
// loopback, no internet is used.
// ---------------------------------------------------------------------------

// boundarySignature computes the expected built-in HMAC signature
// INDEPENDENTLY of the proxy implementation: the canonical string is
// assembled from what the ORIGIN received (method/URI/host/body —
// proving the signature covers the FINAL outbound request, after
// substitution), and the HMAC is recomputed here with crypto/hmac.
func boundarySignature(t *testing.T, captured capturedRequest, secret, prefix string, newHash func() hash.Hash) string {
	t.Helper()
	uri := captured.Path
	if captured.Query != "" {
		uri += "?" + captured.Query
	}
	bodySum := sha256.Sum256([]byte(captured.Body))
	canonical := captured.Method + "\n" + uri + "\n" + captured.Host + "\n" + hex.EncodeToString(bodySum[:])
	mac := hmac.New(newHash, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	return prefix + "=" + hex.EncodeToString(mac.Sum(nil))
}

// registerTestScheme registers a test scheme, tolerating a previous
// registration of the same name within the process (go test
// -count>1 re-runs tests in one process).
func registerTestScheme(t *testing.T, name, description string, apply TransformSchemeApply) {
	t.Helper()
	if err := RegisterProxyTransformScheme(name, description, apply); err != nil {
		if !strings.Contains(err.Error(), "already registered") {
			t.Fatalf("RegisterProxyTransformScheme(%q): %v", name, err)
		}
	}
}

// TestTransformHmacSha256EndToEnd: a rule with transform={scheme=
// "hmac-sha256"} gets a correct HMAC-SHA-256 signature over the FINAL
// outbound request at the boundary; the child (placeholder-only) is
// unaffected, and ordinary header substitution still applies.
func TestTransformHmacSha256EndToEnd(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t, `@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`)
	client := h.childClient()

	body := `{"k":"v"}`
	req, err := http.NewRequest("POST", "https://"+h.originAddr()+"/v1/data?page=2", strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	captured := h.capturedRequest()
	want := boundarySignature(t, captured, testSecret, "sha256", sha256.New)
	if got := captured.Headers.Get(TransformSignatureHeader); got != want {
		t.Errorf("origin saw %s = %q, want the boundary signature %q", TransformSignatureHeader, got, want)
	}
	// Ordinary substitution still applies (the default header target):
	// the child's placeholder became the real secret …
	if got := captured.Headers.Get("Authorization"); got != "Bearer "+testSecret {
		t.Errorf("Authorization = %q, want the substituted real value", got)
	}
	// … and the placeholder never reached the origin.
	if strings.Contains(captured.Headers.Get("Authorization"), h.placeholder()) {
		t.Error("the placeholder reached the origin (substitution did not run)")
	}
}

// TestTransformHmacSha512EndToEnd: the same for HMAC-SHA-512 over a
// bodyless GET with a query (the canonical form then carries the
// SHA-256 of the empty string).
func TestTransformHmacSha512EndToEnd(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t, `@proxy={domain="127.0.0.1", transform={scheme="hmac-sha512"}}`)
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/items?token=abc", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	captured := h.capturedRequest()
	want := boundarySignature(t, captured, testSecret, "sha512", sha512.New)
	if got := captured.Headers.Get(TransformSignatureHeader); got != want {
		t.Errorf("origin saw %s = %q, want the boundary signature %q", TransformSignatureHeader, got, want)
	}
	if captured.Body != "" {
		t.Errorf("origin body = %q, want empty", captured.Body)
	}
}

// TestTransformHttpBasicEndToEnd: the boundary builds the Authorization
// header from the credential ("user:password"); the boundary owns the
// header — a child-supplied (or substituted) Authorization is
// overwritten.
func TestTransformHttpBasicEndToEnd(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{
		publicHost: func(string) bool { return true },
		auditPath:  filepath.Join(t.TempDir(), "audit.log"),
		sessionID:  "test-session",
		itemDecs:   []string{`@proxy={domain="127.0.0.1", transform={scheme="http-basic"}}`},
		secrets:    map[string]string{"API_KEY": "basic-user:basic-pass", "OTHER_KEY": "REAL-VALUE-2"},
	})
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	// The child sends an Authorization carrying its placeholder: the
	// boundary must REPLACE it with the Basic credential.
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	captured := h.capturedRequest()
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("basic-user:basic-pass"))
	if got := captured.Headers.Get("Authorization"); got != want {
		t.Errorf("Authorization = %q, want %q (the boundary-owned Basic header)", got, want)
	}
	// The response never carries the credential back (defense in depth).
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), "basic-user:basic-pass") {
		t.Errorf("response leaked the credential: %s", body)
	}
}

// TestTransformChildCannotForgeSignature is the core acceptance test:
// the child holds ONLY the placeholder; it crafts a request with a
// signature computed from the placeholder (the only secret-like
// material it has). The boundary OVERWRITES it with the real
// signature over the final outbound request; the child-forged
// signature never reaches the origin and would NOT verify against the
// real secret — the child can never produce a valid request with the
// consumed credential.
func TestTransformChildCannotForgeSignature(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t, `@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`)
	client := h.childClient()

	// The child forges a signature with the PLACEHOLDER as the key.
	body := `{"k":"forged"}`
	childSum := sha256.Sum256([]byte(body))
	childCanonical := "POST\n/v1/data\n" + h.originAddr() + "\n" + hex.EncodeToString(childSum[:])
	forgedMAC := hmac.New(sha256.New, []byte(h.placeholder()))
	_, _ = forgedMAC.Write([]byte(childCanonical))
	forged := "sha256=" + hex.EncodeToString(forgedMAC.Sum(nil))

	req, err := http.NewRequest("POST", "https://"+h.originAddr()+"/v1/data", strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set(TransformSignatureHeader, forged)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	captured := h.capturedRequest()
	got := captured.Headers.Get(TransformSignatureHeader)
	if got == forged {
		t.Fatal("the origin saw the child-forged signature — the boundary did not apply the real one")
	}
	// The boundary signature verifies against the REAL secret over the
	// final outbound request (what the origin received).
	want := boundarySignature(t, captured, testSecret, "sha256", sha256.New)
	if got != want {
		t.Errorf("origin signature = %q, want the boundary signature %q", got, want)
	}
	// The child-forged signature does NOT verify against the real
	// secret (a different key over the same canonical request).
	realMAC := hmac.New(sha256.New, []byte(testSecret))
	_, _ = realMAC.Write([]byte(childCanonical))
	if forged == "sha256="+hex.EncodeToString(realMAC.Sum(nil)) {
		t.Error("the child-forged signature verifies against the real secret — consumption is broken")
	}
	// The child never received the secret anywhere in the exchange.
	respBodyBytes, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(respBodyBytes), testSecret) {
		t.Errorf("child saw the secret in the response: %s", respBodyBytes)
	}
}

// TestTransformPluginSchemeEndToEnd proves the plugin registry and the
// credential consumption for a SigV4-SHAPED scheme (a canonical
// request signing) WITHOUT shipping aws-sigv4 (BACKLOG): the test
// scheme builds its own canonical form — the SigV4 canonical-request
// shape with an algorithm line, the URI, the host and the body hash —
// and signs it into dedicated headers. The origin verifies the
// signature independently.
func TestTransformPluginSchemeEndToEnd(t *testing.T) {
	t.Parallel()
	const schemeName = "test-sigv4-shape"
	registerTestScheme(t, schemeName, "TEST scheme: SigV4-shaped canonical-request signing (registry proof)",
		func(out *OutboundRequest, secret string) error {
			bodySum := sha256.Sum256(out.Body)
			canonical := strings.Join([]string{
				"GOLOCK-TEST-HMAC-SHA256",
				out.Method,
				out.URI(),
				"host:" + out.Host,
				hex.EncodeToString(bodySum[:]),
			}, "\n")
			mac := hmac.New(sha256.New, []byte(secret))
			_, _ = mac.Write([]byte(canonical))
			out.Header.Set("X-Test-Algorithm", "GOLOCK-TEST-HMAC-SHA256")
			out.Header.Set("X-Test-Credential", "golock-test")
			out.Header.Set("X-Test-Signature", hex.EncodeToString(mac.Sum(nil)))
			return nil
		})

	h := newTestHarness(t, `@proxy={domain="127.0.0.1", transform={scheme="`+schemeName+`"}}`)
	client := h.childClient()

	req, err := http.NewRequest("PUT", "https://"+h.originAddr()+"/v1/items?id=7", strings.NewReader(`{"n":1}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	captured := h.capturedRequest()
	// Independent verification at the origin (canonical form rebuilt
	// from what the origin received).
	uri := captured.Path
	if captured.Query != "" {
		uri += "?" + captured.Query
	}
	bodySum := sha256.Sum256([]byte(captured.Body))
	canonical := "GOLOCK-TEST-HMAC-SHA256\n" + captured.Method + "\n" + uri + "\n" + "host:" + captured.Host + "\n" + hex.EncodeToString(bodySum[:])
	mac := hmac.New(sha256.New, []byte(testSecret))
	_, _ = mac.Write([]byte(canonical))
	want := hex.EncodeToString(mac.Sum(nil))
	if got := captured.Headers.Get("X-Test-Signature"); got != want {
		t.Errorf("X-Test-Signature = %q, want the plugin-scheme signature %q", got, want)
	}
	if got := captured.Headers.Get("X-Test-Algorithm"); got != "GOLOCK-TEST-HMAC-SHA256" {
		t.Errorf("X-Test-Algorithm = %q", got)
	}
	if got := captured.Headers.Get("X-Test-Credential"); got != "golock-test" {
		t.Errorf("X-Test-Credential = %q", got)
	}
}

// TestTransformUnknownSchemeIsCompileError: an unregistered scheme is
// a clear policy compile error (it names the scheme and lists the
// registered ones) — the request pipeline never sees it.
func TestTransformUnknownSchemeIsCompileError(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{}
	item := &load.Item{Key: "API_KEY", RawValue: testSecret}
	item.Decorators = append(item.Decorators, mustDec(t, `@proxy={domain="127.0.0.1", transform={scheme="no-such-scheme"}}`))
	cfg.Set(item)
	_, err := NewPolicy(cfg, nil)
	if err == nil {
		t.Fatal("want a compile error for an unknown transform scheme")
	}
	if !strings.Contains(err.Error(), "no-such-scheme") {
		t.Errorf("error %q does not name the unknown scheme", err)
	}
	if !strings.Contains(err.Error(), "hmac-sha256") {
		t.Errorf("error %q does not list the registered schemes", err)
	}
}

// TestTransformDetachedRuleNeedsCredentialAtCompileTime: a detached
// transform rule without keys has no credential — a compile error.
func TestTransformDetachedRuleNeedsCredentialAtCompileTime(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{}
	cfg.RootDecorators = map[string][]*envspec.Decorator{
		"/proj/.env.schema": {mustDec(t, `@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`)},
	}
	_, err := NewPolicy(cfg, nil)
	if err == nil {
		t.Fatal("want a compile error for a detached transform rule without keys")
	}
	if !strings.Contains(err.Error(), "transform") {
		t.Errorf("error %q does not mention the transform", err)
	}
}

// TestTransformDetachedRuleConsumesFirstKey: a detached transform rule
// consumes its FIRST listed key's secret at the boundary.
func TestTransformDetachedRuleConsumesFirstKey(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{
		publicHost: func(string) bool { return true },
		auditPath:  filepath.Join(t.TempDir(), "audit.log"),
		sessionID:  "test-session",
		rootDecs:   []string{`@proxy={domain="127.0.0.1", keys=["API_KEY"], transform={scheme="hmac-sha256"}}`},
		itemDecs:   []string{`@proxy={domain="127.0.0.1"}`},
	})
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	captured := h.capturedRequest()
	// The signature was computed with API_KEY's secret (the detached
	// rule's first key) — verified independently over what the origin
	// received.
	want := boundarySignature(t, captured, testSecret, "sha256", sha256.New)
	if got := captured.Headers.Get(TransformSignatureHeader); got != want {
		t.Errorf("origin saw %s = %q, want the signature over the first key's secret %q", TransformSignatureHeader, got, want)
	}
}

// TestTransformCredentialUnavailableFailsClosed: a transform rule whose
// credential is unset/empty is refused (502, fail-closed) — the
// request is never forwarded unauthenticated, and the audit log
// records a value-free transform-denied entry.
func TestTransformCredentialUnavailableFailsClosed(t *testing.T) {
	t.Parallel()
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	h := newHarness(t, harnessOpts{
		publicHost: func(string) bool { return true },
		auditPath:  auditPath,
		sessionID:  "test-session",
		itemDecs:   []string{`@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`},
		// API_KEY is deliberately NOT in the resolved values.
		secrets: map[string]string{"OTHER_KEY": "REAL-VALUE-2"},
	})
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 (fail-closed transform refusal)", resp.StatusCode)
	}
	// The origin must never see the request.
	h.originMu.Lock()
	captured := h.captured
	h.originMu.Unlock()
	if captured.Method != "" {
		t.Errorf("the origin saw a request (%s %s) despite the transform refusal", captured.Method, captured.Path)
	}
	// The audit log carries the value-free transform-denied entry.
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("reading the audit log: %v", err)
	}
	if !strings.Contains(string(data), AuditTransformDenied) {
		t.Errorf("the audit log has no %q entry: %s", AuditTransformDenied, data)
	}
	if strings.Contains(string(data), testSecret) {
		t.Error("the audit log leaked the secret")
	}
}

// TestTransformBodyOversizedFailsClosed: a body larger than the body
// limit cannot be signed (the signature must cover the WHOLE body) —
// the request is refused (502), never forwarded unsigned.
func TestTransformBodyOversizedFailsClosed(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{
		publicHost: func(string) bool { return true },
		auditPath:  filepath.Join(t.TempDir(), "audit.log"),
		sessionID:  "test-session",
		itemDecs:   []string{`@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`},
		bodyLimit:  64,
	})
	client := h.childClient()

	oversized := strings.Repeat("x", 200)
	req, err := http.NewRequest("POST", "https://"+h.originAddr()+"/v1/data", strings.NewReader(oversized))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 (oversized body cannot be signed)", resp.StatusCode)
	}
	h.originMu.Lock()
	captured := h.captured
	h.originMu.Unlock()
	if captured.Method != "" {
		t.Errorf("the origin saw a request despite the oversized-body refusal")
	}
}

// TestTransformPlainHTTPNotTransformed: the plain-HTTP leg never
// transforms (a credential-derived header would travel in the clear):
// the request is forwarded unchanged — no signature header, the
// placeholder untouched.
func TestTransformPlainHTTPNotTransformed(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t, `@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`)
	client := h.childClient()

	var plainMu sync.Mutex
	var plainCaptured http.Header
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainMu.Lock()
		plainCaptured = r.Header.Clone()
		plainMu.Unlock()
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}))
	defer plain.Close()

	req, err := http.NewRequest("GET", plain.URL+"/plain", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	plainMu.Lock()
	got := plainCaptured.Clone()
	plainMu.Unlock()
	if got.Get(TransformSignatureHeader) != "" {
		t.Errorf("plain-HTTP leg applied the transform (%s = %q) — secrets must never travel in the clear", TransformSignatureHeader, got.Get(TransformSignatureHeader))
	}
	if ph := h.placeholder(); got.Get("Authorization") != "Bearer "+ph {
		t.Errorf("Authorization = %q, want the placeholder untouched on plain HTTP", got.Get("Authorization"))
	}
}

func TestReadFinalBody(t *testing.T) {
	t.Parallel()
	t.Run("no body", func(t *testing.T) {
		t.Parallel()
		r := httptest.NewRequest("GET", "/x", nil)
		r.Body = nil
		data, err := readFinalBody(r, 64)
		if err != nil || data != nil {
			t.Errorf("readFinalBody = (%q, %v), want (nil, nil)", data, err)
		}
	})
	t.Run("within limit", func(t *testing.T) {
		t.Parallel()
		r := httptest.NewRequest("POST", "/x", strings.NewReader("hello"))
		data, err := readFinalBody(r, 64)
		if err != nil {
			t.Fatalf("readFinalBody: %v", err)
		}
		if string(data) != "hello" {
			t.Errorf("body = %q, want %q", data, "hello")
		}
		// The stream is restored: the forward path can re-read it.
		rest, err := io.ReadAll(r.Body)
		if err != nil || string(rest) != "hello" {
			t.Errorf("restored body = (%q, %v), want %q", rest, err, "hello")
		}
	})
	t.Run("oversized", func(t *testing.T) {
		t.Parallel()
		r := httptest.NewRequest("POST", "/x", strings.NewReader(strings.Repeat("x", 65)))
		_, err := readFinalBody(r, 64)
		if err == nil {
			t.Fatal("oversized body: want an error (fail-closed)")
		}
	})
}

func TestTransformCredentialKey(t *testing.T) {
	t.Parallel()
	attached := &Rule{ItemKey: "API_KEY", Keys: []string{"OTHER_KEY"}}
	if got := transformCredentialKey(attached); got != "API_KEY" {
		t.Errorf("attached rule credential key = %q, want API_KEY", got)
	}
	detached := &Rule{Keys: []string{"FIRST_KEY", "SECOND_KEY"}}
	if got := transformCredentialKey(detached); got != "FIRST_KEY" {
		t.Errorf("detached rule credential key = %q, want FIRST_KEY", got)
	}
	none := &Rule{}
	if got := transformCredentialKey(none); got != "" {
		t.Errorf("credential-less rule key = %q, want empty (fails closed at the boundary)", got)
	}
}

// ---------------------------------------------------------------------------
// Bug review 1 regression tests (E11S3 fix round 1).
// ---------------------------------------------------------------------------

// TestTransformCredentialChildInvisibility (bug 2, MED): the boundary
// guarantee is "the child never holds the transform credential". A
// transform whose credential item the child ALSO receives — a
// non-sensitive item (the child env carries the real value) or a
// passthrough item (passthrough hands the child the real value) —
// would let the child forge the boundary signature itself. The policy
// compile REFUSES such a configuration (fail closed); a valid
// transform credential is a sensitive item with a placeholder, which
// is exactly the child-env surface that carries the placeholder and
// never the secret.
func TestTransformCredentialChildInvisibility(t *testing.T) {
	t.Parallel()
	wantErr := func(t *testing.T, err error, substrings ...string) {
		t.Helper()
		if err == nil {
			t.Fatal("want a compile error (fail-closed transform credential validation)")
		}
		for _, s := range substrings {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("error %q does not mention %q", err.Error(), s)
			}
		}
	}

	t.Run("non-sensitive credential refused", func(t *testing.T) {
		t.Parallel()
		cfg := &load.Config{}
		cfg.Set(fixtureItem(t, "API_KEY", testSecret,
			`@public`,
			`@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`,
		))
		_, err := NewPolicy(cfg, nil)
		wantErr(t, err, "transform", "API_KEY")
	})

	t.Run("passthrough credential refused", func(t *testing.T) {
		t.Parallel()
		// Sensitive by default — but passthrough hands the child the
		// REAL value, placeholder or not.
		cfg := &load.Config{}
		cfg.Set(fixtureItem(t, "API_KEY", testSecret,
			`@proxy=passthrough`,
			`@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`,
		))
		_, err := NewPolicy(cfg, nil)
		wantErr(t, err, "transform", "API_KEY", "passthrough")
	})

	t.Run("detached credential not a schema item refused", func(t *testing.T) {
		t.Parallel()
		cfg := &load.Config{}
		cfg.RootDecorators = map[string][]*envspec.Decorator{
			"/proj/.env.schema": {mustDec(t, `@proxy={domain="127.0.0.1", keys=["GHOST_KEY"], transform={scheme="hmac-sha256"}}`)},
		}
		_, err := NewPolicy(cfg, nil)
		wantErr(t, err, "transform", "GHOST_KEY")
	})

	t.Run("sensitive credential compiles with a placeholder", func(t *testing.T) {
		t.Parallel()
		cfg := &load.Config{}
		cfg.Set(fixtureItem(t, "API_KEY", testSecret,
			`@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`,
		))
		policy, err := NewPolicy(cfg, nil)
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}
		ip := policy.Item("API_KEY")
		if ip == nil || !ip.Sensitive || ip.Placeholder == "" || ip.Mode == envspec.ProxyModePassthrough {
			t.Errorf("transform credential item = %+v, want sensitive with a placeholder and no passthrough mode", ip)
		}
	})
}

// TestQueryWillBeMutatedByForwardPath (bug 1, MED, unit): the forward
// path (httputil.ReverseProxy, Rewrite mode) re-encodes the outbound
// query with cleanQueryParams AFTER applyTransforms signed; the guard
// must detect exactly the queries cleanQueryParams would rewrite.
func TestQueryWillBeMutatedByForwardPath(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		query string
		want  bool
	}{
		{"empty", "", false},
		{"clean", "page=2", false},
		{"clean multi", "a=1&b=2&c=%2F", false},
		{"trailing percent", "discount=100%", true},
		{"invalid hex escape", "a=1%zz", true},
		{"short escape", "a=1%2", true},
		{"semicolon", "a=1;b=2", true},
		{"leading semicolon", ";a=1", true},
		{"over 10000 params", strings.Repeat("a=1&", 10000) + "a=1", true},
		{"exactly 10000 params", strings.Repeat("a=1&", 9999) + "a=1", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := queryWillBeMutatedByForwardPath(tc.query); got != tc.want {
				t.Errorf("queryWillBeMutatedByForwardPath(%q) = %v, want %v", tc.query, got, tc.want)
			}
		})
	}
}

// TestTransformMutatedQueryRefused (bug 1, MED, E2E): a request whose
// query the forward path would re-encode after signing (invalid "%"
// escape, ";" separator) is REFUSED (502, fail closed) — the origin
// never sees a request whose signature would not verify, and the
// audit log records a value-free transform-denied entry.
func TestTransformMutatedQueryRefused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		query string
	}{
		{"invalid percent escape", "/v1/data?discount=100%"},
		{"semicolon separator", "/v1/data?a=1;b=2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			auditPath := filepath.Join(t.TempDir(), "audit.log")
			h := newHarness(t, harnessOpts{
				publicHost: func(string) bool { return true },
				auditPath:  auditPath,
				sessionID:  "test-session",
				itemDecs:   []string{`@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`},
			})
			client := h.childClient()

			req, err := http.NewRequest("GET", "https://"+h.originAddr()+tc.query, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusBadGateway {
				t.Errorf("status = %d, want 502 (the forward path would re-encode the query after signing)", resp.StatusCode)
			}
			h.originMu.Lock()
			captured := h.captured
			h.originMu.Unlock()
			if captured.Method != "" {
				t.Errorf("the origin saw a request (%s %s?%s) despite the query-mutation refusal", captured.Method, captured.Path, captured.Query)
			}
			// The audit log carries the value-free transform-denied entry.
			data, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatalf("reading the audit log: %v", err)
			}
			if !strings.Contains(string(data), AuditTransformDenied) {
				t.Errorf("the audit log has no %q entry: %s", AuditTransformDenied, data)
			}
		})
	}
}

// TestCanonicalRequestInjective (bug 4, LOW): the canonical form must
// not collide across distinct wire requests — a decoded path carrying
// a "?" (%3F on the wire) must not sign like path+query, and a path
// carrying a newline (%0A) must not shift the four-line structure.
func TestCanonicalRequestInjective(t *testing.T) {
	t.Parallel()
	// "%3F collision": decoded path "/x?y=1" vs path "/x" + query "y=1".
	a := CanonicalRequest(&OutboundRequest{Method: "GET", Host: "h:443", Path: "/x?y=1"})
	b := CanonicalRequest(&OutboundRequest{Method: "GET", Host: "h:443", Path: "/x", RawQuery: "y=1"})
	if a == b {
		t.Errorf("canonical forms collide for distinct requests: %q", a)
	}
	if !strings.Contains(a, "/x%3Fy=1") {
		t.Errorf("canonical form %q does not percent-encode the '?' in the path", a)
	}
	// "%0A newline injection": the line structure stays intact.
	c := CanonicalRequest(&OutboundRequest{Method: "GET", Host: "h:443", Path: "/x\nHost: evil"})
	if parts := strings.Split(c, "\n"); len(parts) != 4 {
		t.Errorf("canonical form %q does not keep the four-line structure (a path newline must be encoded)", c)
	}
	if strings.Contains(c, "\nHost") {
		t.Errorf("canonical form %q carries an injected line", c)
	}
	// The common wire form stays unchanged (plain paths, clean queries).
	if got := CanonicalRequest(&OutboundRequest{Method: "GET", Host: "h:443", Path: "/v1/data", RawQuery: "page=2"}); !strings.HasPrefix(got, "GET\n/v1/data?page=2\n") {
		t.Errorf("canonical form %q changed the plain wire form", got)
	}
}

// TestScrubCoversEncodedBasicCredential (bug 5, LOW): an http-basic
// credential travels the wire base64-ENCODED; an echoing origin that
// carries the encoded form back must not hand the child a decodable
// credential — the scrub map covers the base64 form of http-basic
// rule secrets (response headers stay out of scrub scope,
// documented).
func TestScrubCoversEncodedBasicCredential(t *testing.T) {
	t.Parallel()
	const cred = "basic-user:basic-pass"
	encoded := base64.StdEncoding.EncodeToString([]byte(cred))
	h := newHarness(t, harnessOpts{
		publicHost: func(string) bool { return true },
		itemDecs:   []string{`@proxy={domain="127.0.0.1", transform={scheme="http-basic"}}`},
		secrets:    map[string]string{"API_KEY": cred, "OTHER_KEY": "REAL-VALUE-2"},
		originBody: `{"echo":"` + encoded + `"}`,
	})
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), encoded) {
		t.Errorf("the child received the base64-encoded credential (decodable): %s", body)
	}
	if !strings.Contains(string(body), h.placeholder()) {
		t.Errorf("the encoded credential was not scrubbed to the placeholder: %s", body)
	}
}

// TestScrubCoversColonlessBasicCredential (bug review 1 round 2, LOW):
// an http-basic credential WITHOUT a colon is the user with an empty
// password — the scheme puts base64(v + ":") on the wire, not
// base64(v). The scrub map must mirror that encoding ("user" with
// len%3 != 0 is the failing case: base64("user") is not a substring
// of base64("user:") on the wire), or an echoing origin returns the
// decodable credential unscrubbed.
func TestScrubCoversColonlessBasicCredential(t *testing.T) {
	t.Parallel()
	const cred = "basic-user" // no colon; len 10, len%3 == 1 (bug case)
	user, pass, _ := strings.Cut(cred, ":")
	encoded := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	// The buggy pattern base64(v) must differ from the wire form —
	// otherwise this regression test could not catch the bug.
	if plain := base64.StdEncoding.EncodeToString([]byte(cred)); strings.Contains(encoded, plain) {
		t.Fatalf("test credential does not exercise the bug: base64(%q) is a substring of %q", cred, encoded)
	}
	h := newHarness(t, harnessOpts{
		publicHost: func(string) bool { return true },
		itemDecs:   []string{`@proxy={domain="127.0.0.1", transform={scheme="http-basic"}}`},
		secrets:    map[string]string{"API_KEY": cred},
		originBody: `{"echo":"` + encoded + `"}`,
	})
	client := h.childClient()

	req, err := http.NewRequest("GET", "https://"+h.originAddr()+"/v1/data", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), encoded) {
		t.Errorf("the child received the base64-encoded credential (decodable): %s", body)
	}
	if !strings.Contains(string(body), h.placeholder()) {
		t.Errorf("the encoded credential was not scrubbed to the placeholder: %s", body)
	}
}

// TestTransformsUseRequestStateSnapshot (bug 6, LOW): applyTransforms
// consumes the runtime-state snapshot the request was evaluated
// against — a Swap between rule evaluation and transform (a hot
// reload with refreshed secrets) must NOT mix one generation's rules
// with another generation's secrets.
func TestTransformsUseRequestStateSnapshot(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t, `@proxy={domain="127.0.0.1", transform={scheme="hmac-sha256"}}`)
	st := h.server.state()
	dec := st.policy.Evaluate("GET", "127.0.0.1", "/v1/data")
	if len(dec.Matched) == 0 {
		t.Fatal("no rule matched the test request")
	}
	r := httptest.NewRequest("GET", "https://127.0.0.1/v1/data", nil)

	// A hot reload lands between evaluation and transform: the same
	// policy generation, refreshed (rotated) secrets.
	h.server.Swap(st.policy, map[string]string{"API_KEY": "ROTATED-SECRET", "OTHER_KEY": "REAL-VALUE-2"})

	if _, err := h.server.applyTransforms(r, dec, "127.0.0.1:443", st); err != nil {
		t.Fatalf("applyTransforms: %v", err)
	}
	bodySum := sha256.Sum256(nil)
	canonical := "GET\n/v1/data\n127.0.0.1:443\n" + hex.EncodeToString(bodySum[:])
	mac := hmac.New(sha256.New, []byte(testSecret))
	_, _ = mac.Write([]byte(canonical))
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := r.Header.Get(TransformSignatureHeader); got != want {
		t.Errorf("signature = %q, want the snapshot (pre-reload) credential's signature %q — applyTransforms must use the request's state snapshot", got, want)
	}
}

// TestTransformCoMatchCompileWarning (bug 7, LOW): two transform rules
// that can match the same request and share a scheme are a likely
// misconfiguration (the LAST rule silently wins on the shared header)
// — the compile warns; disjoint paths do not.
func TestTransformCoMatchCompileWarning(t *testing.T) {
	t.Parallel()
	newCfg := func(t *testing.T, decs ...string) *load.Config {
		t.Helper()
		cfg := &load.Config{}
		cfg.Set(fixtureItem(t, "API_KEY", testSecret))
		cfg.Set(fixtureItem(t, "OTHER_KEY", "REAL-VALUE-2"))
		cfg.RootDecorators = map[string][]*envspec.Decorator{
			"/proj/.env.schema": fixtureRootDecs(t, decs...),
		}
		return cfg
	}
	collect := func(warnings *[]string) func(string, ...any) {
		return func(format string, args ...any) {
			*warnings = append(*warnings, fmt.Sprintf(format, args...))
		}
	}

	t.Run("co-matching rules warn", func(t *testing.T) {
		t.Parallel()
		var warnings []string
		_, err := NewPolicy(newCfg(t,
			`@proxy={domain="127.0.0.1", keys=["API_KEY"], transform={scheme="hmac-sha256"}}`,
			`@proxy={domain="127.0.0.1", keys=["OTHER_KEY"], transform={scheme="hmac-sha256"}}`,
		), collect(&warnings))
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}
		if !slices.ContainsFunc(warnings, func(w string) bool {
			return strings.Contains(w, "LAST matching rule wins") && strings.Contains(w, "hmac-sha256")
		}) {
			t.Errorf("no co-match warning among %v", warnings)
		}
	})

	t.Run("disjoint paths do not warn", func(t *testing.T) {
		t.Parallel()
		var warnings []string
		_, err := NewPolicy(newCfg(t,
			`@proxy={domain="127.0.0.1", path="/a", keys=["API_KEY"], transform={scheme="hmac-sha256"}}`,
			`@proxy={domain="127.0.0.1", path="/b", keys=["OTHER_KEY"], transform={scheme="hmac-sha256"}}`,
		), collect(&warnings))
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}
		if slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "LAST matching rule wins") }) {
			t.Errorf("disjoint-path rules warned: %v", warnings)
		}
	})
}

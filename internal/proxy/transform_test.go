package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"net/http"
	"slices"
	"strings"
	"testing"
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

package proxy

import (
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

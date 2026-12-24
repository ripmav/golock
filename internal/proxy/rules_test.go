package proxy

import (
	"strings"
	"testing"
)

func TestMatchDomain(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"*", "anything.example.com", true},
		{"*", "", true},
		{"api.example.com", "api.example.com", true},
		{"api.example.com", "API.EXAMPLE.COM", true}, // case-insensitive
		{"api.example.com", "other.example.com", false},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "a.b.example.com", true}, // * crosses dots
		{"*.example.com", "example.com", true},     // apex convention
		{"*.example.com", "notexample.com", false},
		{"*.example.com", "api.example.org", false},
		{"example.com", "sub.example.com", false}, // exact only
		{"api-*.example.com", "api-eu.example.com", true},
		{"api-*.example.com", "api.example.com", false},
		// Trailing root dot is normalized on both sides (regression:
		// a dotted host must not bypass a block rule, and a zone-dot
		// rule must not go inert).
		{"*.evil.com", "evil.com.", true},
		{"*.evil.com", "api.evil.com.", true},
		{"evil.com.", "evil.com", true}, // zone-dot rule matches the bare host
		{"evil.com.", "evil.com.", true},
		{"evil.com.", "EVIL.COM.", true},
		{"*.evil.com", "notevil.com.", false},
		{"evil.com.", "evil.org.", false},
		// Multi-dot and whitespace forms are fully normalized on both
		// sides (regression: bug review 1 round 2 — TrimSuffix removed
		// only ONE dot and never trimmed space, so "evil.com.." or
		// "evil.com " slipped past the block gate).
		{"*.evil.com", "evil.com..", true},
		{"evil.com..", "evil.com", true},
		{"*.evil.com", "api.evil.com...", true},
		{"*.evil.com", "evil.com ", true},  // trailing space
		{"*.evil.com", " evil.com.", true}, // leading space + zone dot
		{"evil.com\t", "evil.com", true},
		{"*.evil.com", "notevil.com..", false},
		{"*.evil.com", "evil.comX", false},
		// "*." normalizes to "*" (match-all): documented, fail-safe
		// for block rules, harmless for injection (public-gated).
		{"*.", "anything.example.com", true},
	}
	for _, tc := range tests {
		t.Run(tc.pattern+"|"+tc.host, func(t *testing.T) {
			t.Parallel()
			if got := MatchDomain(tc.pattern, tc.host); got != tc.want {
				t.Errorf("MatchDomain(%q, %q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
			}
		})
	}
}

func TestNormalizeHost(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want string
	}{
		{"Evil.COM.", "evil.com"},
		{"evil.com..", "evil.com"},
		{"  evil.com. ", "evil.com"},
		{"*.", "*"},
		{".", ""},
		{"..", ""},
		{"", ""},
		{"  ", ""},
		{"api.example.com", "api.example.com"},
	}
	for _, tc := range tests {
		if got := normalizeHost(tc.in); got != tc.want {
			t.Errorf("normalizeHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestHostGateAgreement pins the two policy gates (MatchDomain and
// IsPublicHost) to the SAME normalization: dotted, multi-dot and
// whitespace-padded variants of a name must classify exactly like the
// bare name in BOTH gates (regression: bug review 1 round 2 — the
// block gate trimmed a single dot with no space trim while the public
// gate trimmed one dot plus space, so "evil.com.." bypassed the block
// rule and "127.0.0.1.." failed ParseIP and was treated as a public
// name).
func TestHostGateAgreement(t *testing.T) {
	t.Parallel()
	const pattern = "*.evil.com"
	bases := []string{"evil.com", "api.evil.com", "evil.org", "127.0.0.1", "localhost"}
	for _, base := range bases {
		variants := []string{
			base,
			base + ".",
			base + "..",
			base + ". ",
			" " + base + " ",
			"\t" + strings.ToUpper(base) + "..",
		}
		for _, v := range variants {
			t.Run(base+"|"+v, func(t *testing.T) {
				t.Parallel()
				if got, want := MatchDomain(pattern, v), MatchDomain(pattern, base); got != want {
					t.Errorf("MatchDomain(%q, %q) = %v, want %v (agreement with the bare form)", pattern, v, got, want)
				}
				if got, want := IsPublicHost(v), IsPublicHost(base); got != want {
					t.Errorf("IsPublicHost(%q) = %v, want %v (agreement with the bare form)", v, got, want)
				}
			})
		}
	}
}

func TestMatchGlob(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pattern string
		s       string
		want    bool
	}{
		{"/v1/*", "/v1/users", true},
		{"/v1/*", "/v1/users/42", true}, // * crosses /
		{"/v1/*", "/v1/", true},
		{"/v1/*", "/v2/users", false},
		{"/v1/*", "/", false},
		{"*", "", true},
		{"*", "anything", true},
		{"/exact/path", "/exact/path", true},
		{"/exact/path", "/exact/paths", false},
		{"*middle", "middle", true},
		{"*/middle", "/middle", true},
		{"*/middle", "middle", false},
		{"a*b*c", "axxbyyc", true},
		{"a*b*c", "axxc", false},
		{"/v1?users", "/v1xusers", false}, // no ? wildcard (clean-room decision)
	}
	for _, tc := range tests {
		t.Run(tc.pattern+"|"+tc.s, func(t *testing.T) {
			t.Parallel()
			if got := MatchGlob(tc.pattern, tc.s); got != tc.want {
				t.Errorf("MatchGlob(%q, %q) = %v, want %v", tc.pattern, tc.s, got, tc.want)
			}
		})
	}
}

func TestCanonicalizePath(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"/v1/../v2/./users", "/v2/users"},
		{"v1//users", "/v1/users"},
		{"/", "/"},
		{"/a/../../b", "/b"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			if got := CanonicalizePath(tc.in); got != tc.want {
				t.Errorf("CanonicalizePath(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRuleMatches(t *testing.T) {
	t.Parallel()
	r := &Rule{
		Domains: []string{"*.example.com"},
		Path:    "/v1/*",
		Method:  "GET",
	}
	if !r.Matches("GET", "api.example.com", "/v1/users") {
		t.Error("expected match")
	}
	if r.Matches("POST", "api.example.com", "/v1/users") {
		t.Error("method mismatch accepted")
	}
	if r.Matches("GET", "api.example.com", "/v2/users") {
		t.Error("path mismatch accepted")
	}
	if r.Matches("GET", "api.example.org", "/v1/users") {
		t.Error("domain mismatch accepted")
	}
	if !r.MatchesHost("api.example.com") {
		t.Error("MatchesHost rejected a domain hit")
	}
}

func TestEvaluateBlockWinsAndStrictDeny(t *testing.T) {
	t.Parallel()
	policy := &Policy{
		egress: EgressPermissive,
		rules: []*Rule{
			{Domains: []string{"api.example.com"}, Keys: []string{"API_KEY"}, Targets: []Target{{Kind: TargetHeaderAll}}},
			{Domains: []string{"api.example.com"}, Path: "/admin/*", Block: true},
		},
	}
	// Plain request: injection allowed.
	dec := policy.Evaluate("GET", "api.example.com", "/v1/users")
	if dec.Block || dec.StrictDeny {
		t.Errorf("unexpected decision %+v", dec)
	}
	if len(dec.Keys) != 1 || dec.Keys[0] != "API_KEY" {
		t.Errorf("Keys = %v", dec.Keys)
	}
	if len(dec.Targets) != 1 || dec.Targets[0].Kind != TargetHeaderAll {
		t.Errorf("Targets = %v", dec.Targets)
	}
	// Block rule wins over the injecting rule.
	dec = policy.Evaluate("GET", "api.example.com", "/admin/secrets")
	if !dec.Block {
		t.Errorf("block rule lost: %+v", dec)
	}
	// Unmatched host in permissive mode: allowed without injection.
	dec = policy.Evaluate("GET", "other.example.net", "/v1/users")
	if dec.Block || dec.StrictDeny || len(dec.Keys) != 0 {
		t.Errorf("permissive unmatched = %+v", dec)
	}
	// Strict mode: unmatched request is denied.
	strict := &Policy{egress: EgressStrict, rules: policy.rules}
	dec = strict.Evaluate("GET", "other.example.net", "/v1/users")
	if !dec.StrictDeny {
		t.Errorf("strict unmatched = %+v, want StrictDeny", dec)
	}
	dec = strict.Evaluate("GET", "api.example.com", "/v1/users")
	if dec.StrictDeny || dec.Block || len(dec.Keys) != 1 {
		t.Errorf("strict matched = %+v", dec)
	}
	// MatchHost gate.
	if !policy.MatchHost("api.example.com") {
		t.Error("MatchHost rejected a rule host")
	}
	if policy.MatchHost("other.example.net") {
		t.Error("MatchHost accepted a rule-less host")
	}
}

func TestEvaluateKeyUnionAndTargets(t *testing.T) {
	t.Parallel()
	policy := &Policy{
		rules: []*Rule{
			{
				ItemKey: "API_KEY",
				Domains: []string{"a.example.com"},
				Keys:    []string{"EXTRA"},
				Targets: []Target{{Kind: TargetHeaderAll}},
			},
			{
				Domains: []string{"a.example.com"},
				Keys:    []string{"EXTRA", "OTHER"},
				Targets: []Target{{Kind: TargetPath}},
			},
		},
	}
	dec := policy.Evaluate("GET", "a.example.com", "/x")
	wantKeys := []string{"API_KEY", "EXTRA", "OTHER"}
	if len(dec.Keys) != len(wantKeys) {
		t.Fatalf("Keys = %v, want %v", dec.Keys, wantKeys)
	}
	for i, k := range wantKeys {
		if dec.Keys[i] != k {
			t.Errorf("Keys[%d] = %q, want %q", i, dec.Keys[i], k)
		}
	}
	if len(dec.Targets) != 2 {
		t.Errorf("Targets = %v, want 2 union entries", dec.Targets)
	}
}

func TestTypePlaceholder(t *testing.T) {
	t.Parallel()
	tests := []struct {
		typeName string
		want     string
		ok       bool
	}{
		{"bool", "true", true},
		{"int", "0", true},
		{"float", "0.0", true},
		{"url", "https://example.invalid", true},
		{"timestamp", "1970-01-01T00:00:00Z", true},
		{"path", "/placeholder", true},
		{"integer", "0", true}, // alias
		{"string", "", false},
		{"", "", false},
		{"bogus", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.typeName, func(t *testing.T) {
			t.Parallel()
			got, ok := TypePlaceholder(tc.typeName)
			if ok != tc.ok || (tc.ok && got != tc.want) {
				t.Errorf("TypePlaceholder(%q) = %q, %v; want %q, %v", tc.typeName, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestGenericPlaceholderAndRunSuffix(t *testing.T) {
	t.Parallel()
	got := GenericPlaceholder("API_KEY", "abcd1234")
	if got != PlaceholderPrefix+"API_KEY_abcd1234" {
		t.Errorf("GenericPlaceholder = %q", got)
	}
	s1, err := NewRunSuffix()
	if err != nil {
		t.Fatalf("NewRunSuffix: %v", err)
	}
	s2, err := NewRunSuffix()
	if err != nil {
		t.Fatalf("NewRunSuffix: %v", err)
	}
	if len(s1) != 8 || s1 == s2 {
		t.Errorf("run suffixes not random/8-hex: %q %q", s1, s2)
	}
}

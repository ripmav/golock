package proxy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

// fixtureItem builds a load.Item from a key, a raw value and decorator
// source lines.
func fixtureItem(t *testing.T, key, raw string, decs ...string) *load.Item {
	t.Helper()
	item := &load.Item{Key: key, RawValue: raw}
	for _, src := range decs {
		dec, err := envspec.ParseDecorator(src)
		if err != nil {
			t.Fatalf("parsing decorator %q: %v", src, err)
		}
		item.Decorators = append(item.Decorators, dec)
	}
	return item
}

func fixtureRootDecs(t *testing.T, decs ...string) []*envspec.Decorator {
	t.Helper()
	var out []*envspec.Decorator
	for _, src := range decs {
		dec, err := envspec.ParseDecorator(src)
		if err != nil {
			t.Fatalf("parsing root decorator %q: %v", src, err)
		}
		out = append(out, dec)
	}
	return out
}

func TestNewPolicyAttachedRuleAndPlaceholders(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{}
	cfg.Set(fixtureItem(t, "API_KEY", "REAL-VALUE-1",
		`@proxy={domain="api.example.com", path="/v1/*"}`,
	))
	cfg.Set(fixtureItem(t, "API_SECRET", "REAL-VALUE-2",
		`@placeholder="explicit-ph-1"`,
		`@proxy={domain="api.example.com", keys=["API_KEY"]}`,
	))
	cfg.Set(fixtureItem(t, "BUILD_MODE", "release",
		`@public`,
	))
	cfg.Set(fixtureItem(t, "TYPED_INT", "42",
		`@type=int`,
	))
	cfg.Set(fixtureItem(t, "OMITTED", "x",
		`@proxy=omit`,
	))
	cfg.Set(fixtureItem(t, "PASSTHROUGH", "y",
		`@proxy=passthrough`,
	))

	var warnings []string
	policy, err := NewPolicy(cfg, func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	// Egress default.
	if policy.Egress() != EgressPermissive {
		t.Errorf("egress = %v", policy.Egress())
	}
	if policy.Reload() != envspec.ReloadOff {
		t.Errorf("reload = %q", policy.Reload())
	}

	// Attached rule for API_KEY.
	rules := policy.Rules()
	if len(rules) != 2 {
		t.Fatalf("rules = %d, want 2: %+v", len(rules), rules)
	}
	keyRule := rules[0]
	if keyRule.ItemKey != "API_KEY" || keyRule.Path != "/v1/*" || len(keyRule.Domains) != 1 {
		t.Errorf("rule[0] = %+v", keyRule)
	}
	if len(rules[1].Keys) != 1 || rules[1].Keys[0] != "API_KEY" {
		t.Errorf("rule[1] keys = %v", rules[1].Keys)
	}

	// Placeholder chain.
	if got := policy.Item("API_KEY").Placeholder; !strings.HasPrefix(got, PlaceholderPrefix+"API_KEY_") {
		t.Errorf("API_KEY placeholder = %q, want generic form", got)
	}
	if got := policy.Item("API_SECRET").Placeholder; got != "explicit-ph-1" {
		t.Errorf("API_SECRET placeholder = %q", got)
	}
	if !policy.Item("API_SECRET").ExplicitPlaceholder {
		t.Error("API_SECRET not marked explicit")
	}
	if got := policy.Item("TYPED_INT").Placeholder; got != "0" {
		t.Errorf("TYPED_INT placeholder = %q, want type-based 0", got)
	}
	if policy.Item("BUILD_MODE").Placeholder != "" {
		t.Errorf("public item has placeholder %q", policy.Item("BUILD_MODE").Placeholder)
	}
	if policy.Item("BUILD_MODE").Sensitive {
		t.Error("public item marked sensitive")
	}
	if !policy.Item("API_KEY").Sensitive {
		t.Error("API_KEY not sensitive by default")
	}

	// Modes.
	if policy.Item("OMITTED").Mode != envspec.ProxyModeOmit {
		t.Errorf("OMITTED mode = %v", policy.Item("OMITTED").Mode)
	}
	if policy.Item("PASSTHROUGH").Mode != envspec.ProxyModePassthrough {
		t.Errorf("PASSTHROUGH mode = %v", policy.Item("PASSTHROUGH").Mode)
	}

	// Generic placeholder warning.
	if !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "generic placeholder") }) {
		t.Errorf("expected a generic-placeholder warning, got %v", warnings)
	}
}

func TestNewPolicyDetachedRulesAndEgress(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{}
	cfg.RootDecorators = map[string][]*envspec.Decorator{
		"/proj/.env.schema": fixtureRootDecs(t,
			`@proxyConfig={egress="strict", reload="manual"}`,
			`@proxy={domain="*.example.com", keys=["API_KEY"]}`),
	}
	cfg.Set(fixtureItem(t, "API_KEY", "REAL-VALUE-1"))

	policy, err := NewPolicy(cfg, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if policy.Egress() != EgressStrict {
		t.Errorf("egress = %v, want strict", policy.Egress())
	}
	if policy.Reload() != envspec.ReloadManual {
		t.Errorf("reload = %q", policy.Reload())
	}
	rules := policy.Rules()
	if len(rules) != 1 || rules[0].ItemKey != "" {
		t.Fatalf("rules = %+v, want one detached rule", rules)
	}
	dec := policy.Evaluate("GET", "sub.example.com", "/x")
	if !slices.Equal(dec.Keys, []string{"API_KEY"}) {
		t.Errorf("Keys = %v", dec.Keys)
	}
	dec = policy.Evaluate("GET", "unmatched.net", "/x")
	if !dec.StrictDeny {
		t.Errorf("strict unmatched = %+v", dec)
	}
}

func TestNewPolicyNestedRules(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{}
	cfg.Set(fixtureItem(t, "API_KEY", "REAL-VALUE-1",
		`@proxy={domain="a.example.com", rules=[{domain="b.example.com", keys=["EXTRA"]}]}`,
	))
	policy, err := NewPolicy(cfg, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if len(policy.Rules()) != 2 {
		t.Fatalf("rules = %+v, want 2 (main + nested)", policy.Rules())
	}
	if !policy.MatchHost("a.example.com") || !policy.MatchHost("b.example.com") {
		t.Error("nested rule domains not registered")
	}
	dec := policy.Evaluate("GET", "b.example.com", "/x")
	if !slices.Contains(dec.Keys, "API_KEY") || !slices.Contains(dec.Keys, "EXTRA") {
		t.Errorf("nested Keys = %v", dec.Keys)
	}
}

func TestNewPolicyBlockRule(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{}
	cfg.Set(fixtureItem(t, "API_KEY", "REAL-VALUE-1",
		`@proxy={domain="api.example.com", block=true}`,
	))
	policy, err := NewPolicy(cfg, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	dec := policy.Evaluate("GET", "api.example.com", "/anything")
	if !dec.Block {
		t.Errorf("decision = %+v, want Block", dec)
	}
}

func TestNewPolicyNeverSubstituteTargetWarns(t *testing.T) {
	t.Parallel()
	// Regression (bug review 1, LOW): substituteIn=["header:cookie"]
	// compiles but no-ops at substitution time (IsNeverSubstitute
	// wins) — the config author must get a warning, not a silent no-op.
	cfg := &load.Config{}
	cfg.Set(fixtureItem(t, "API_KEY", "REAL-VALUE-1",
		`@proxy={domain="api.example.com", substituteIn=["header:cookie", "header:X-API-Key"]}`,
	))
	var warnings []string
	policy, err := NewPolicy(cfg, func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if len(policy.Rules()) != 1 {
		t.Fatalf("rules = %+v, want 1", policy.Rules())
	}
	if !slices.ContainsFunc(warnings, func(w string) bool {
		return strings.Contains(w, "API_KEY") && strings.Contains(w, "cookie") && strings.Contains(w, "never-substitute")
	}) {
		t.Errorf("expected a never-substitute-target warning for header:cookie, got %v", warnings)
	}
	// A substitutable named header must NOT warn.
	if slices.ContainsFunc(warnings, func(w string) bool {
		return strings.Contains(w, "X-API-Key") || strings.Contains(strings.ToLower(w), "x-api-key")
	}) {
		t.Errorf("unexpected warning for a substitutable header: %v", warnings)
	}
}

func TestNewPolicyErrors(t *testing.T) {
	t.Parallel()
	t.Run("invalid decorator", func(t *testing.T) {
		t.Parallel()
		cfg := &load.Config{}
		cfg.Set(fixtureItem(t, "API_KEY", "v", `@proxy={bogus=1}`))
		if _, err := NewPolicy(cfg, nil); err == nil {
			t.Error("expected an error for an invalid @proxy decorator")
		}
	})
	t.Run("duplicate explicit placeholder", func(t *testing.T) {
		t.Parallel()
		cfg := &load.Config{}
		cfg.Set(fixtureItem(t, "A", "1", `@placeholder="same-ph"`))
		cfg.Set(fixtureItem(t, "B", "2", `@placeholder="same-ph"`))
		if _, err := NewPolicy(cfg, nil); err == nil {
			t.Error("expected an error for duplicate explicit placeholders")
		}
	})
	t.Run("placeholder on public item warns and is ignored", func(t *testing.T) {
		t.Parallel()
		cfg := &load.Config{}
		cfg.Set(fixtureItem(t, "PUB", "v", `@public`, `@placeholder="ph"`))
		var warnings []string
		policy, err := NewPolicy(cfg, func(format string, args ...any) {
			warnings = append(warnings, fmt.Sprintf(format, args...))
		})
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}
		if policy.Item("PUB").Placeholder != "" {
			t.Error("placeholder assigned to a public item")
		}
		if !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "not sensitive") }) {
			t.Errorf("expected an ignored-placeholder warning, got %v", warnings)
		}
	})
}

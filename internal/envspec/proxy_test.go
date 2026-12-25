package envspec

import (
	"strings"
	"testing"
	"time"
)

func TestParseProxyDecoratorModes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		raw  string
		want ProxyMode
	}{
		{"passthrough", "@proxy=passthrough", ProxyModePassthrough},
		{"omit", "@proxy=omit", ProxyModeOmit},
		{"passthrough spaced", "@proxy= passthrough ", ProxyModePassthrough},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dec, err := ParseDecorator(tc.raw)
			if err != nil {
				t.Fatalf("ParseDecorator: %v", err)
			}
			spec, err := ParseProxyDecorator(dec)
			if err != nil {
				t.Fatalf("ParseProxyDecorator: %v", err)
			}
			if spec.Mode != tc.want || spec.Rule != nil {
				t.Errorf("got mode=%v rule=%v, want mode=%v rule=nil", spec.Mode, spec.Rule, tc.want)
			}
		})
	}
}

func TestParseProxyDecoratorErrors(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"@proxy",                                               // bare
		"@proxy=",                                              // empty value
		"@proxy=true",                                          // unknown mode
		"@proxy={}",                                            // object without domain
		"@proxy={domain=}",                                     // empty domain
		"@proxy={domain=\"a\", domain=\"b\"}",                  // duplicate option
		"@proxy={domain=\"a\", bogus=1}",                       // unknown option
		"@proxy={domain=1+2, bogus}",                           // malformed entry
		"@proxy={domain=\"a\", method=\"GE T\"}",               // invalid method token
		"@proxy={domain=\"a\", block=\"yes\"}",                 // invalid bool
		"@proxy={domain=\"a\", substituteIn=\"form\"}",         // unknown target
		"@proxy={domain=\"a\", substituteIn=\"header:a b\"}",   // invalid header name
		"@proxy={domain=\"a\", substituteIn=\"path:x\"}",       // path takes no param
		"@proxy={domain=\"a\", approval={each=\"day\"}}",       // invalid each
		"@proxy={domain=\"a\", approval={maxDuration=\"x\"}}",  // invalid duration
		"@proxy={domain=\"a\", approval={maxDuration=\"0s\"}}", // non-positive duration
		"@proxy={domain=\"a\", transform={}}",                  // missing scheme
		"@proxy={domain=\"a\", transform=\"hmac\"}",            // transform not object
		"@proxy={domain=\"a\", rules=\"x\"}",                   // rules not array
	} {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			dec, err := ParseDecorator(raw)
			if err != nil {
				t.Fatalf("ParseDecorator: %v", err)
			}
			if _, err := ParseProxyDecorator(dec); err == nil {
				t.Errorf("ParseProxyDecorator(%q): expected error", raw)
			}
		})
	}
}

func TestParseProxyDecoratorRule(t *testing.T) {
	t.Parallel()
	raw := `@proxy={domain=["*.api.example.com", "api.example.org"], path="/v1/*", method=get, block=true, keys=["API_KEY", "API_SECRET"], substituteIn=["header", "header:authorization", "path", "query:token", "body:auth.token", "body:*"], approval={each="endpoint", maxDuration="30m"}, transform={scheme="hmac-sha256"}, rules=[{domain="other.example.com", path="/v2/*"}]}`
	dec, err := ParseDecorator(raw)
	if err != nil {
		t.Fatalf("ParseDecorator: %v", err)
	}
	spec, err := ParseProxyDecorator(dec)
	if err != nil {
		t.Fatalf("ParseProxyDecorator: %v", err)
	}
	rule := spec.Rule
	if rule == nil {
		t.Fatal("expected a rule")
	}
	if len(rule.Domain) != 2 || rule.Domain[0] != "*.api.example.com" || rule.Domain[1] != "api.example.org" {
		t.Errorf("Domain = %v", rule.Domain)
	}
	if rule.Path != "/v1/*" {
		t.Errorf("Path = %q", rule.Path)
	}
	if rule.Method != "GET" {
		t.Errorf("Method = %q, want GET (upper-cased)", rule.Method)
	}
	if !rule.Block {
		t.Error("Block = false, want true")
	}
	if len(rule.Keys) != 2 || rule.Keys[0] != "API_KEY" || rule.Keys[1] != "API_SECRET" {
		t.Errorf("Keys = %v", rule.Keys)
	}
	wantTargets := []ProxySubstituteTarget{
		{Kind: ProxySubstituteHeaderAll},
		{Kind: ProxySubstituteHeaderNamed, Name: "authorization"},
		{Kind: ProxySubstitutePath},
		{Kind: ProxySubstituteQueryNamed, Name: "token"},
		{Kind: ProxySubstituteBodyPath, Name: "auth.token"},
		{Kind: ProxySubstituteBodyAll},
	}
	if len(rule.SubstituteIn) != len(wantTargets) {
		t.Fatalf("SubstituteIn = %+v, want %+v", rule.SubstituteIn, wantTargets)
	}
	for i, want := range wantTargets {
		if rule.SubstituteIn[i] != want {
			t.Errorf("SubstituteIn[%d] = %+v, want %+v", i, rule.SubstituteIn[i], want)
		}
	}
	if rule.Approval == nil || !rule.Approval.Enabled || rule.Approval.Each != "endpoint" || rule.Approval.MaxDuration != 30*time.Minute {
		t.Errorf("Approval = %+v", rule.Approval)
	}
	if rule.Transform == nil || rule.Transform.Scheme != "hmac-sha256" {
		t.Errorf("Transform = %+v", rule.Transform)
	}
	if len(rule.Rules) != 1 || rule.Rules[0].Domain[0] != "other.example.com" || rule.Rules[0].Path != "/v2/*" {
		t.Errorf("Rules = %+v", rule.Rules)
	}
}

func TestParseProxyDecoratorCallForm(t *testing.T) {
	t.Parallel()
	dec, err := ParseDecorator(`@proxy(domain="a.example.com")`)
	if err != nil {
		t.Fatalf("ParseDecorator: %v", err)
	}
	spec, err := ParseProxyDecorator(dec)
	if err != nil {
		t.Fatalf("ParseProxyDecorator: %v", err)
	}
	if spec.Rule == nil || len(spec.Rule.Domain) != 1 || spec.Rule.Domain[0] != "a.example.com" {
		t.Errorf("got %+v", spec.Rule)
	}
}

func TestParseProxyConfigDecorator(t *testing.T) {
	t.Parallel()
	tests := []struct {
		raw        string
		wantEgress string
		wantReload string
	}{
		{"@proxyConfig={}", EgressPermissive, ReloadOff},
		{`@proxyConfig={egress="strict"}`, EgressStrict, ReloadOff},
		{`@proxyConfig={egress="permissive", reload="auto"}`, EgressPermissive, ReloadAuto},
		{`@proxyConfig={reload="manual"}`, EgressPermissive, ReloadManual},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			t.Parallel()
			dec, err := ParseDecorator(tc.raw)
			if err != nil {
				t.Fatalf("ParseDecorator: %v", err)
			}
			spec, err := ParseProxyConfigDecorator(dec)
			if err != nil {
				t.Fatalf("ParseProxyConfigDecorator: %v", err)
			}
			if spec.Egress != tc.wantEgress || spec.Reload != tc.wantReload {
				t.Errorf("got egress=%q reload=%q, want %q/%q", spec.Egress, spec.Reload, tc.wantEgress, tc.wantReload)
			}
		})
	}
	for _, raw := range []string{
		"@proxyConfig",
		"@proxyConfig={egress=\"loose\"}",
		"@proxyConfig={reload=\"watch\"}",
		"@proxyConfig={bogus=1}",
		"@proxyConfig={egress=\"strict\", egress=\"permissive\"}",
	} {
		t.Run("err "+raw, func(t *testing.T) {
			t.Parallel()
			dec, err := ParseDecorator(raw)
			if err != nil {
				t.Fatalf("ParseDecorator: %v", err)
			}
			if _, err := ParseProxyConfigDecorator(dec); err == nil {
				t.Errorf("expected error for %q", raw)
			}
		})
	}
}

func TestParsePlaceholderDecorator(t *testing.T) {
	t.Parallel()
	dec, err := ParseDecorator(`@placeholder="explicit-ph-1"`)
	if err != nil {
		t.Fatalf("ParseDecorator: %v", err)
	}
	got, err := ParsePlaceholderDecorator(dec)
	if err != nil {
		t.Fatalf("ParsePlaceholderDecorator: %v", err)
	}
	if got != "explicit-ph-1" {
		t.Errorf("got %q", got)
	}
	// Unquoted works too.
	dec, err = ParseDecorator(`@placeholder=PLAIN_TOKEN`)
	if err != nil {
		t.Fatalf("ParseDecorator: %v", err)
	}
	got, err = ParsePlaceholderDecorator(dec)
	if err != nil {
		t.Fatalf("ParsePlaceholderDecorator: %v", err)
	}
	if got != "PLAIN_TOKEN" {
		t.Errorf("got %q", got)
	}
	// Empty placeholder is an error.
	dec, err = ParseDecorator(`@placeholder=`)
	if err != nil {
		t.Fatalf("ParseDecorator: %v", err)
	}
	if _, err := ParsePlaceholderDecorator(dec); err == nil {
		t.Error("expected error for empty placeholder")
	}
}

func TestProxyRuleFromDocument(t *testing.T) {
	t.Parallel()
	// A detached rule in the header becomes a root decorator; an
	// attached rule stays an item decorator.
	src := strings.Join([]string{
		`# @proxyConfig={egress="strict"}`,
		`# @proxy={domain="api.example.com", keys=["API_KEY"]}`,
		``,
		`# @proxy={domain="other.example.com"}`,
		`API_KEY=secret`,
		``,
	}, "\n")
	file, err := Parse(src)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(file.RootDecorators) != 2 {
		t.Fatalf("root decorators = %d, want 2", len(file.RootDecorators))
	}
	cfg, err := ParseProxyConfigDecorator(file.RootDecorators[0])
	if err != nil {
		t.Fatalf("root[0] not a proxyConfig: %v", err)
	}
	if cfg.Egress != EgressStrict {
		t.Errorf("egress = %q", cfg.Egress)
	}
	if file.RootDecorators[1].Name != ProxyDecoratorName {
		t.Errorf("root[1].Name = %q", file.RootDecorators[1].Name)
	}
	var found *ConfigItem
	for _, n := range file.Nodes {
		if ci, ok := n.(*ConfigItem); ok {
			found = ci
		}
	}
	if found == nil || len(found.Decorators) != 1 {
		t.Fatalf("item decorators = %+v", found)
	}
	spec, err := ParseProxyDecorator(found.Decorators[0])
	if err != nil {
		t.Fatalf("ParseProxyDecorator: %v", err)
	}
	if spec.Rule == nil || spec.Rule.Domain[0] != "other.example.com" {
		t.Errorf("attached rule = %+v", spec.Rule)
	}
}

package typeconv

import (
	"strings"
	"testing"
)

func TestConvertByType(t *testing.T) {
	r := NewRegistry()
	tests := []struct {
		name  string // type spec
		valid []string
		want  map[string]string // valid input -> canonical output (missing: input itself)
		// invalid lists inputs that must fail.
		invalid     []string
		errContains map[string]string // invalid input -> substring of error
	}{
		{
			name:  "string",
			valid: []string{"hello", "  spaced  ", "a=b&c", "0", "true"},
			// §4.4: string does not trim — "  spaced  " stays verbatim.
			invalid: []string{},
		},
		{
			name:  "number",
			valid: []string{"0", "42", "-7", "3.14", "1e3", "0.5"},
			want:  map[string]string{"1e3": "1000", "42.0": "42", "-0.0": "-0"},
			// NaN/±Inf spellings must fail: canonical forms break JSON export.
			invalid: []string{"abc", "12abc", "1.2.3", "--1", "0x10", "NaN", "Inf", "-Inf", "+Inf", "Infinity"},
			errContains: map[string]string{
				"abc":  `typeconv: invalid number value "abc"`,
				"NaN":  "not a finite number",
				"-Inf": "not a finite number",
			},
		},
		{
			name:    "boolean",
			valid:   []string{"true", "TRUE", "t", "yes", "on", "1", "false", "F", "no", "off", "0"},
			want:    map[string]string{"TRUE": "true", "t": "true", "yes": "true", "on": "true", "1": "true", "F": "false", "no": "false", "off": "false", "0": "false"},
			invalid: []string{"maybe", "2", "tru"},
			errContains: map[string]string{
				"maybe": `invalid boolean value "maybe"`,
			},
		},
		{
			name:    "port",
			valid:   []string{"0", "80", "8080", "65535"},
			invalid: []string{"-1", "65536", "99999", "http", "80.5", "080x"},
			errContains: map[string]string{
				"-1":    "out of range",
				"65536": "out of range",
				"http":  "invalid port value",
			},
		},
		{
			name:  "port(8000,8999)",
			valid: []string{"8000", "8500", "8999"},
			want:  map[string]string{"8500": "8500"},
			invalid: []string{
				"7999", "9000", // outside custom bounds
				"80", "65535", // inside default bounds, outside custom
			},
			errContains: map[string]string{"80": "out of range [8000,8999]"},
		},
		{
			name:  "port(5)",
			valid: []string{"5"},
			invalid: []string{
				"4", "6",
			},
		},
		{
			name:  "enum(debug,info,warn,error)",
			valid: []string{"debug", "info", "warn", "error"},
			invalid: []string{
				"DEBUG", "trace", "debug info",
			},
			errContains: map[string]string{
				"DEBUG": `is not one of [debug, info, warn, error]`,
			},
		},
		{
			name:    "url",
			valid:   []string{"https://example.com", "http://localhost:8080/x?y=1#f", "ftp://files.example.org", "https://10.0.0.1"},
			invalid: []string{"example.com", "/just/a/path", "https://", "http://exa mple.com", "https://exam\tple.com"},
			errContains: map[string]string{
				"example.com":         "missing scheme",
				"https://":            "missing host",
				"http://exa mple.com": "whitespace or control characters",
			},
		},
		{
			name:    "domain",
			valid:   []string{"example.com", "a.b.c.example.org", "xn--n3h.example", "EXAMPLE.COM"},
			invalid: []string{"localhost", "-bad.com", "bad-.com", "exa mple.com", "ex..mple.com", "https://example.com", "example.com:443", "example.com/path"},
			errContains: map[string]string{
				"localhost":           "single-label",
				"-bad.com":            "starts or ends with hyphen",
				"https://example.com": "invalid character",
			},
		},
		{
			name:    "email",
			valid:   []string{"user@example.com", "a.b+c@sub.example.org", "x@localhost", "user@xn--n3h.com"},
			invalid: []string{"user", "@example.com", "user@", "a@b@c.com", "us er@example.com", "user@exam ple.com", "user@-bad.com", "user@bad-.com"},
			errContains: map[string]string{
				"user":              "exactly one @",
				"a@b@c.com":         "exactly one @",
				"user@exam ple.com": "whitespace or control characters",
			},
		},
		{
			name:    "ip",
			valid:   []string{"127.0.0.1", "10.0.0.255", "::1", "2001:db8::1", "::ffff:192.168.0.1"},
			want:    map[string]string{"::ffff:192.168.0.1": "::ffff:192.168.0.1", "2001:0db8:0000:0000:0000:0000:0000:0001": "2001:db8::1"},
			invalid: []string{"10.0.0", "256.0.0.1", "1.2.3.4.5", "hello", ":::1", "192.168.1.1/24"},
			errContains: map[string]string{
				"256.0.0.1": "invalid ip value",
			},
		},
		{
			name:    "uuid",
			valid:   []string{"6ba7b810-9dad-11d1-80b4-00c04fd430c8", "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff"},
			want:    map[string]string{"6BA7B810-9DAD-11D1-80B4-00C04FD430C8": "6ba7b810-9dad-11d1-80b4-00c04fd430c8"},
			invalid: []string{"6ba7b810-9dad-11d1-80b4", "6ba7b810x9dad-11d1-80b4-00c04fd430c8", "6ba7b8109dad11d180b400c04fd430c8", "6ba7b810-9dad-11d1-80b4-00c04fd430c88", "gga7b810-9dad-11d1-80b4-00c04fd430c8", "6ba7b810_9dad_11d1_80b4_00c04fd430c8"},
			errContains: map[string]string{
				"6ba7b810-9dad-11d1-80b4": "not 8-4-4-4-12 hex",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := ParseSpec(tt.name)
			if err != nil {
				t.Fatalf("ParseSpec(%q): %v", tt.name, err)
			}
			c, err := r.Build(spec)
			if err != nil {
				t.Fatalf("Build(%q): %v", tt.name, err)
			}
			if got := c.TypeName(); got != spec.Name {
				t.Errorf("TypeName() = %q, want %q", got, spec.Name)
			}
			for _, in := range tt.valid {
				got, err := c.Convert(in)
				if err != nil {
					t.Errorf("Convert(%q) unexpected error: %v", in, err)
					continue
				}
				want, ok := tt.want[in]
				if !ok {
					want = in
				}
				if got != want {
					t.Errorf("Convert(%q) = %q, want %q", in, got, want)
				}
			}
			for _, in := range tt.invalid {
				got, err := c.Convert(in)
				if err == nil {
					t.Errorf("Convert(%q) = %q, want error", in, got)
					continue
				}
				if substr, ok := tt.errContains[in]; ok && !strings.Contains(err.Error(), substr) {
					t.Errorf("Convert(%q) error %q does not contain %q", in, err, substr)
				}
			}
		})
	}
}

func TestDomainIDNAOptIn(t *testing.T) {
	r := NewRegistry()
	tests := []struct {
		name  string // type spec
		valid []string
		want  map[string]string // valid input -> canonical output (missing: input itself)
		// invalid lists inputs that must fail.
		invalid     []string
		errContains map[string]string // invalid input -> substring of error
	}{
		{
			name: "domain(idna)",
			// IDNA2008 (ADR 0007): Unicode labels become Punycode; ASCII values
			// pass through case-folded to lowercase — the converted form is the
			// canonical value.
			valid: []string{
				"münchen.de", "café.example.com", "MÜNCHEN.DE", "straße.de", "例.jp",
				"example.com", "EXAMPLE.COM", "xn--n3h.example",
				"  münchen.de  ", // trimmed before conversion (§4.4)
			},
			want: map[string]string{
				"münchen.de":       "xn--mnchen-3ya.de",
				"MÜNCHEN.DE":       "xn--mnchen-3ya.de",
				"  münchen.de  ":   "xn--mnchen-3ya.de",
				"café.example.com": "xn--caf-dma.example.com",
				"straße.de":        "xn--strae-oqa.de",
				"例.jp":             "xn--fsq.jp",
				"EXAMPLE.COM":      "example.com",
			},
			invalid: []string{
				"localhost", "-bad.com", "bad-.com", "ex..mple.com",
				"exa mple.com", "https://example.com", "example.com:443",
				strings.Repeat("a", 64) + ".com", "example.com.",
			},
			errContains: map[string]string{
				"localhost":           "single-label",
				"-bad.com":            `idna: invalid label "-bad"`,
				"ex..mple.com":        `invalid label ""`,
				"exa mple.com":        "disallowed rune U+0020",
				"https://example.com": "disallowed rune U+003A",
			},
		},
		{
			// Default path: no conversion ever happens — a Unicode domain must
			// fail ASCII validation instead of being silently rewritten.
			name:    "domain",
			valid:   []string{"example.com"},
			invalid: []string{"münchen.de"},
			errContains: map[string]string{
				"münchen.de": "invalid character",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := ParseSpec(tt.name)
			if err != nil {
				t.Fatalf("ParseSpec(%q): %v", tt.name, err)
			}
			c, err := r.Build(spec)
			if err != nil {
				t.Fatalf("Build(%q): %v", tt.name, err)
			}
			for _, in := range tt.valid {
				got, err := c.Convert(in)
				if err != nil {
					t.Errorf("Convert(%q) unexpected error: %v", in, err)
					continue
				}
				want, ok := tt.want[in]
				if !ok {
					want = in
				}
				if got != want {
					t.Errorf("Convert(%q) = %q, want %q", in, got, want)
				}
			}
			for _, in := range tt.invalid {
				got, err := c.Convert(in)
				if err == nil {
					t.Errorf("Convert(%q) = %q, want error", in, got)
					continue
				}
				if substr, ok := tt.errContains[in]; ok && !strings.Contains(err.Error(), substr) {
					t.Errorf("Convert(%q) error %q does not contain %q", in, err, substr)
				}
			}
		})
	}
}

func TestDomainIDNAFactoryErrors(t *testing.T) {
	r := NewRegistry()
	bad := []struct {
		spec   string
		errHas string
	}{
		{"domain(bogus)", `domain takes no options or "idna"`},
		{"domain(IDNA)", `domain takes no options or "idna"`}, // option token is exact, case-sensitive
		{"domain(idna,idna)", "at most 1 option"},
	}
	for _, tt := range bad {
		spec, err := ParseSpec(tt.spec)
		if err != nil {
			t.Fatalf("ParseSpec(%q): %v", tt.spec, err)
		}
		_, err = r.Build(spec)
		if err == nil {
			t.Errorf("Build(%q) succeeded, want error containing %q", tt.spec, tt.errHas)
		} else if !strings.Contains(err.Error(), tt.errHas) {
			t.Errorf("Build(%q) error %q lacks %q", tt.spec, err, tt.errHas)
		}
	}
}

func TestConvertTrimsBeforeValidation(t *testing.T) {
	// §4.4: types except string trim before validation; a quoted
	// " 8080 " must still pass as port.
	r := NewRegistry()
	c, err := r.Build(Spec{Name: "port"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Convert("  8080  ")
	if err != nil || got != "8080" {
		t.Errorf("Convert(\"  8080  \") = %q, %v; want \"8080\", nil", got, err)
	}
}

func TestEmptySkipsValidation(t *testing.T) {
	// §4.4: empty/whitespace-only values skip type validation entirely,
	// for every builtin type — even enums (no matching member) and
	// types with required shape.
	r := NewRegistry()
	for _, name := range r.Names() {
		t.Run(name, func(t *testing.T) {
			specName := name
			if specName == "enum" {
				specName = "enum(member)" // enum requires members
			}
			spec, err := ParseSpec(specName)
			if err != nil {
				t.Fatalf("ParseSpec(%q): %v", specName, err)
			}
			c, err := r.Build(spec)
			if err != nil {
				t.Fatalf("Build(%q): %v", name, err)
			}
			for _, in := range []string{"", "   ", "\t", "\n "} {
				got, err := c.Convert(in)
				if err != nil {
					t.Errorf("Convert(%q) = error %v; want empty skip", in, err)
				}
				if got != "" {
					t.Errorf("Convert(%q) = %q, want \"\"", in, got)
				}
			}
		})
	}
}

func TestParseSpec(t *testing.T) {
	tests := []struct {
		in     string
		want   Spec
		errHas string
	}{
		{in: "string", want: Spec{Name: "string"}},
		{in: " string ", want: Spec{Name: "string"}},
		{in: "port(1024,65535)", want: Spec{Name: "port", Args: []string{"1024", "65535"}}},
		{in: "enum( a , b ,c )", want: Spec{Name: "enum", Args: []string{"a", "b", "c"}}},
		{in: "port()", want: Spec{Name: "port", Args: []string{}}},
		{in: "  ", errHas: "empty type spec"},
		{in: "port(1024", errHas: "unbalanced"},
		{in: "port)", errHas: "unbalanced"},
		{in: "(1024)", errHas: "missing type name"},
		{in: "po rt", errHas: "invalid type spec"},
		{in: "port((1)", errHas: "nested parentheses"},
	}
	for _, tt := range tests {
		spec, err := ParseSpec(tt.in)
		if tt.errHas != "" {
			if err == nil {
				t.Errorf("ParseSpec(%q) = %+v, want error containing %q", tt.in, spec, tt.errHas)
			} else if !strings.Contains(err.Error(), tt.errHas) {
				t.Errorf("ParseSpec(%q) error %q lacks %q", tt.in, err, tt.errHas)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseSpec(%q): unexpected error %v", tt.in, err)
			continue
		}
		if spec.Name != tt.want.Name || strings.Join(spec.Args, "|") != strings.Join(tt.want.Args, "|") {
			t.Errorf("ParseSpec(%q) = %+v, want %+v", tt.in, spec, tt.want)
		}
	}
}

func TestRegistryErrors(t *testing.T) {
	r := NewRegistry()

	if _, err := r.Build(Spec{Name: "nope"}); err == nil || !strings.Contains(err.Error(), `unknown type "nope"`) {
		t.Errorf("Build(unknown) = %v, want unknown type error", err)
	}
	if err := r.Register("port", nil); err == nil {
		t.Error("Register over builtin succeeded, want error")
	}
	if err := r.Register("custom", nil); err == nil || !strings.Contains(err.Error(), "nil factory") {
		t.Errorf("Register(nil factory) = %v, want nil factory error", err)
	}
	if err := r.Register("", func([]string) (Converter, error) { return nil, nil }); err == nil {
		t.Error("Register(empty name) succeeded, want error")
	}

	// Additive plug-in: a custom type registers and works.
	err := r.Register("shout", func(args []string) (Converter, error) {
		return &simple{name: "shout", fn: func(raw string) (string, error) {
			return strings.ToUpper(raw) + "!", nil
		}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.Build(Spec{Name: "shout"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Convert("hi"); err != nil || got != "HI!" {
		t.Errorf("custom Convert = %q, %v; want \"HI!\", nil", got, err)
	}
	if !r.Has("shout") {
		t.Error("Has(shout) = false after Register")
	}
}

func TestFactoryOptionErrors(t *testing.T) {
	r := NewRegistry()
	bad := []struct {
		spec   string
		errHas string
	}{
		{"enum()", "at least one member"},
		{"enum(a,,b)", "must not be empty"},
		{"port(a)", `invalid port option "a"`},
		{"port(1,2,3)", "at most 2 options"},
		{"port(9,1)", "min 9 > max 1"},
		{"string(x)", "takes no options"},
		{"number(x)", "takes no options"},
		{"boolean(x)", "takes no options"},
		{"url(x)", "takes no options"},
		{"domain(x)", "takes no options"},
		{"email(x)", "takes no options"},
		{"ip(x)", "takes no options"},
		{"uuid(x)", "takes no options"},
	}
	for _, tt := range bad {
		spec, err := ParseSpec(tt.spec)
		if err != nil {
			t.Fatalf("ParseSpec(%q): %v", tt.spec, err)
		}
		_, err = r.Build(spec)
		if err == nil {
			t.Errorf("Build(%q) succeeded, want error containing %q", tt.spec, tt.errHas)
		} else if !strings.Contains(err.Error(), tt.errHas) {
			t.Errorf("Build(%q) error %q lacks %q", tt.spec, err, tt.errHas)
		}
	}
}

func TestBuiltinNames(t *testing.T) {
	r := NewRegistry()
	want := []string{"boolean", "domain", "email", "enum", "ip", "number", "port", "string", "url", "uuid"}
	got := r.Names()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("Names() = %v, want %v", got, want)
	}
}

package envspec_test

import (
	"testing"
	"time"

	"github.com/ripmav/golock/internal/envspec"
)

func TestParseType(t *testing.T) {
	tests := []struct {
		name string
		want envspec.Type
		ok   bool
	}{
		// Canonical names.
		{name: "string", want: envspec.TypeString, ok: true},
		{name: "int", want: envspec.TypeInt, ok: true},
		{name: "float", want: envspec.TypeFloat, ok: true},
		{name: "bool", want: envspec.TypeBool, ok: true},
		{name: "url", want: envspec.TypeURL, ok: true},
		{name: "timestamp", want: envspec.TypeTimestamp, ok: true},
		{name: "path", want: envspec.TypePath, ok: true},
		// Aliases.
		{name: "integer", want: envspec.TypeInt, ok: true},
		{name: "number", want: envspec.TypeFloat, ok: true},
		{name: "boolean", want: envspec.TypeBool, ok: true},
		{name: "datetime", want: envspec.TypeTimestamp, ok: true},
		{name: "text", want: envspec.TypeString, ok: true},
		// Unknown / wrong case.
		{name: "", want: envspec.TypeString, ok: false},
		{name: "str", want: envspec.TypeString, ok: false},
		{name: "Integer", want: envspec.TypeString, ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := envspec.ParseType(tt.name)
			if got != tt.want || ok != tt.ok {
				t.Errorf("ParseType(%q) = (%v, %t), want (%v, %t)", tt.name, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestTypeNames(t *testing.T) {
	types := []envspec.Type{
		envspec.TypeString, envspec.TypeInt, envspec.TypeFloat, envspec.TypeBool,
		envspec.TypeURL, envspec.TypeTimestamp, envspec.TypePath,
	}
	want := []string{"string", "int", "float", "bool", "url", "timestamp", "path"}
	for i, typ := range types {
		if got := typ.String(); got != want[i] {
			t.Errorf("Type(%d).String() = %q, want %q", uint8(typ), got, want[i])
		}
	}
	if got := envspec.Type(99).String(); got != "unknown" {
		t.Errorf("invalid type name = %q, want %q", got, "unknown")
	}
}

func TestParseValuePerType(t *testing.T) {
	tsUTC := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	tsOffset := time.Date(2024, 1, 2, 3, 4, 5, 0, time.FixedZone("CET", 2*60*60))
	tests := []struct {
		name     string
		raw      string
		typ      envspec.Type
		wantType envspec.Type
		wantText string
		// wantPayload is the typed payload expectation, checked via
		// type-assertion on the exported concrete types (nil = no check).
		wantPayload any
		wantErr     bool
	}{
		// string
		{name: "string trims", raw: "  hello  ", typ: envspec.TypeString,
			wantType: envspec.TypeString, wantText: "hello"},
		{name: "string keeps inner spaces", raw: "hello world", typ: envspec.TypeString,
			wantType: envspec.TypeString, wantText: "hello world"},
		// int
		{name: "int", raw: "42", typ: envspec.TypeInt,
			wantType: envspec.TypeInt, wantText: "42", wantPayload: int64(42)},
		{name: "int negative", raw: "-7", typ: envspec.TypeInt,
			wantType: envspec.TypeInt, wantText: "-7", wantPayload: int64(-7)},
		{name: "int leading zeros (ParseInt semantics)", raw: "007", typ: envspec.TypeInt,
			wantType: envspec.TypeInt, wantText: "7", wantPayload: int64(7)},
		{name: "int plus sign (ParseInt semantics)", raw: "+7", typ: envspec.TypeInt,
			wantType: envspec.TypeInt, wantText: "7", wantPayload: int64(7)},
		{name: "int hex rejected", raw: "0x10", typ: envspec.TypeInt, wantErr: true},
		{name: "int decimal rejected", raw: "1.5", typ: envspec.TypeInt, wantErr: true},
		{name: "int overflow rejected", raw: "9223372036854775808", typ: envspec.TypeInt, wantErr: true},
		// float
		{name: "float", raw: "1.5", typ: envspec.TypeFloat,
			wantType: envspec.TypeFloat, wantText: "1.5", wantPayload: 1.5},
		{name: "float exponent canonicalized", raw: "1e5", typ: envspec.TypeFloat,
			wantType: envspec.TypeFloat, wantText: "100000", wantPayload: 100000.0},
		{name: "float dot-leading accepted", raw: ".5", typ: envspec.TypeFloat,
			wantType: envspec.TypeFloat, wantText: "0.5", wantPayload: 0.5},
		{name: "float garbage rejected", raw: "1.5.5", typ: envspec.TypeFloat, wantErr: true},
		// bool
		{name: "bool yes", raw: "yes", typ: envspec.TypeBool,
			wantType: envspec.TypeBool, wantText: "true", wantPayload: true},
		{name: "bool case-insensitive", raw: "TRUE", typ: envspec.TypeBool,
			wantType: envspec.TypeBool, wantText: "true", wantPayload: true},
		{name: "bool on", raw: "on", typ: envspec.TypeBool,
			wantType: envspec.TypeBool, wantText: "true", wantPayload: true},
		{name: "bool one", raw: "1", typ: envspec.TypeBool,
			wantType: envspec.TypeBool, wantText: "true", wantPayload: true},
		{name: "bool off", raw: "off", typ: envspec.TypeBool,
			wantType: envspec.TypeBool, wantText: "false"},
		{name: "bool zero", raw: "0", typ: envspec.TypeBool,
			wantType: envspec.TypeBool, wantText: "false"},
		{name: "bool garbage rejected", raw: "maybe", typ: envspec.TypeBool, wantErr: true},
		{name: "bool two rejected", raw: "2", typ: envspec.TypeBool, wantErr: true},
		// url
		{name: "url", raw: "https://example.com/x?y=1#z", typ: envspec.TypeURL,
			wantType: envspec.TypeURL, wantText: "https://example.com/x?y=1#z"},
		{name: "url no scheme rejected", raw: "example.com", typ: envspec.TypeURL, wantErr: true},
		{name: "url no host rejected", raw: "https://", typ: envspec.TypeURL, wantErr: true},
		{name: "url any scheme ok in M1", raw: "ftp://files.example.org", typ: envspec.TypeURL,
			wantType: envspec.TypeURL, wantText: "ftp://files.example.org"},
		// timestamp
		{name: "timestamp utc", raw: "2024-01-02T03:04:05Z", typ: envspec.TypeTimestamp,
			wantType: envspec.TypeTimestamp, wantText: "2024-01-02T03:04:05Z", wantPayload: tsUTC},
		{name: "timestamp offset", raw: "2024-01-02T03:04:05+02:00", typ: envspec.TypeTimestamp,
			wantType: envspec.TypeTimestamp, wantText: "2024-01-02T03:04:05+02:00", wantPayload: tsOffset},
		{name: "timestamp sub-second canonicalized", raw: "2024-01-02T03:04:05.000Z", typ: envspec.TypeTimestamp,
			wantType: envspec.TypeTimestamp, wantText: "2024-01-02T03:04:05Z", wantPayload: tsUTC},
		{name: "timestamp date-only rejected", raw: "2024-01-02", typ: envspec.TypeTimestamp, wantErr: true},
		{name: "timestamp garbage rejected", raw: "not a time", typ: envspec.TypeTimestamp, wantErr: true},
		// path
		{name: "path absolute", raw: "/var/tmp/x", typ: envspec.TypePath,
			wantType: envspec.TypePath, wantText: "/var/tmp/x"},
		{name: "path relative", raw: "rel/path", typ: envspec.TypePath,
			wantType: envspec.TypePath, wantText: "rel/path"},
		{name: "path NUL rejected", raw: "/tmp/x\x00y", typ: envspec.TypePath, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := envspec.ParseValue(tt.raw, tt.typ)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseValue(%q, %v) = %#v, want error", tt.raw, tt.typ, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseValue(%q, %v): %v", tt.raw, tt.typ, err)
			}
			if got.Type() != tt.wantType || got.Text() != tt.wantText {
				t.Errorf("ParseValue(%q, %v) = type %v text %q, want type %v text %q",
					tt.raw, tt.typ, got.Type(), got.Text(), tt.wantType, tt.wantText)
			}
			checkPayload(t, got, tt.wantPayload)
		})
	}
}

// checkPayload asserts the typed payload of v against want via
// type-assertion on the exported concrete Value types (nil want = no
// payload check).
func checkPayload(t *testing.T, v envspec.Value, want any) {
	t.Helper()
	if want == nil {
		return
	}
	switch p := want.(type) {
	case int64:
		got, ok := v.(envspec.IntValue)
		if !ok || got.Int() != p {
			t.Errorf("typed payload = %T, want IntValue %d", v, p)
		}
	case float64:
		got, ok := v.(envspec.FloatValue)
		if !ok || got.Float() != p {
			t.Errorf("typed payload = %T, want FloatValue %v", v, p)
		}
	case bool:
		got, ok := v.(envspec.BoolValue)
		if !ok || got.Bool() != p {
			t.Errorf("typed payload = %T, want BoolValue %t", v, p)
		}
	case time.Time:
		got, ok := v.(envspec.TimeValue)
		if !ok || !got.Time().Equal(p) {
			t.Errorf("typed payload = %T, want TimeValue %v", v, p)
		}
	default:
		t.Fatalf("checkPayload: unexpected expectation type %T", want)
	}
}

func TestParseValueQuotes(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		// §4.3: `\<quote>` → quote in all styles.
		{name: "single quoted", raw: `'hello'`, want: "hello"},
		{name: "single quoted escaped quote", raw: `'it\'s'`, want: "it's"},
		{name: "double quoted", raw: `"hello"`, want: "hello"},
		{name: "double quoted escaped quote", raw: `"say \"hi\""`, want: `say "hi"`},
		{name: "backtick quoted", raw: "`hello`", want: "hello"},
		// `\$` → `$` and `\n` → newline only for " and backtick.
		{name: "dollar escape in double quotes", raw: `"\$HOME"`, want: "$HOME"},
		{name: "newline escape in double quotes", raw: `"a\nb"`, want: "a\nb"},
		{name: "dollar escape in backtick", raw: "`\\$X`", want: `$X`},
		{name: "newline escape in backtick", raw: "`a\nb`", want: "a\nb"},
		// Single-quoted: no expansion, no `\$`-unescape.
		{name: "single quoted dollar not unescaped", raw: `'\$X'`, want: `\$X`},
		{name: "single quoted newline not unescaped", raw: `'a\nb'`, want: `a\nb`},
		// Unquoted: plain trim, no escape processing.
		{name: "unquoted keeps quote chars", raw: `a'b"c`, want: `a'b"c`},
		{name: "unquoted keeps backslash", raw: `a\nb`, want: `a\nb`},
		// Unterminated single-line quotes are errors.
		{name: "unterminated double quote", raw: `"abc`, wantErr: true},
		{name: "unterminated single quote", raw: `'abc`, wantErr: true},
		{name: "unterminated backtick", raw: "`abc", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := envspec.ParseValue(tt.raw, envspec.TypeString)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseValue(%q) = %#v, want error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseValue(%q): %v", tt.raw, err)
			}
			if got.Text() != tt.want || got.Type() != envspec.TypeString {
				t.Errorf("ParseValue(%q) = type %v text %q, want text %q", tt.raw, got.Type(), got.Text(), tt.want)
			}
		})
	}
}

func TestParseValueTriple(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "double triple preserves newlines", raw: "\"\"\"a\nb\"\"\"", want: "a\nb"},
		{name: "backtick triple", raw: "```\nx\n```", want: "\nx\n"},
		{name: "no escape processing in triple", raw: "\"\"\"a\\nb\"\"\"", want: `a\nb`},
		{name: "no dollar unescape in triple", raw: "\"\"\"\\$X\"\"\"", want: `\$X`},
		{name: "empty triple", raw: "\"\"\"\"\"\"", want: ""},
		{name: "unterminated double triple", raw: "\"\"\"abc", wantErr: true},
		{name: "unterminated backtick triple", raw: "```abc", wantErr: true},
		{name: "short triple rejected", raw: "\"\"\"", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := envspec.ParseValue(tt.raw, envspec.TypeString)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseValue(%q) = %#v, want error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseValue(%q): %v", tt.raw, err)
			}
			if got.Text() != tt.want || got.Type() != envspec.TypeString {
				t.Errorf("ParseValue(%q) = type %v text %q, want text %q", tt.raw, got.Type(), got.Text(), tt.want)
			}
		})
	}
}

func TestParseValueEmpty(t *testing.T) {
	// An empty (or whitespace-only) raw value is valid for every type and
	// yields an EmptyValue carrying the declared type (required/optional
	// policy is E1S3/E2).
	types := []envspec.Type{
		envspec.TypeString, envspec.TypeInt, envspec.TypeFloat, envspec.TypeBool,
		envspec.TypeURL, envspec.TypeTimestamp, envspec.TypePath,
	}
	for _, typ := range types {
		for _, raw := range []string{"", "   "} {
			got, err := envspec.ParseValue(raw, typ)
			if err != nil {
				t.Fatalf("ParseValue(%q, %v): %v", raw, typ, err)
			}
			if got.Type() != typ || got.Text() != "" {
				t.Errorf("ParseValue(%q, %v) = type %v text %q, want type %v text %q",
					raw, typ, got.Type(), got.Text(), typ, "")
			}
			if _, ok := got.(envspec.EmptyValue); !ok {
				t.Errorf("ParseValue(%q, %v) = %T, want envspec.EmptyValue", raw, typ, got)
			}
		}
	}
}

func TestInferType(t *testing.T) {
	tests := []struct {
		raw  string
		want envspec.Type
	}{
		// §4.3/§4.12 coercion-table fixtures.
		{".5", envspec.TypeString},
		{"-0", envspec.TypeString},
		{"1.50", envspec.TypeString},
		{"1e5", envspec.TypeString},
		{"01", envspec.TypeString},
		{"true", envspec.TypeBool},
		{"false", envspec.TypeBool},
		{"123", envspec.TypeInt},
		{"1.5", envspec.TypeFloat},
		{"null", envspec.TypeString}, // deliberately not coerced
		// Round-trip / boundary behavior.
		{"0", envspec.TypeInt},
		{"-5", envspec.TypeInt},
		{"+1", envspec.TypeString},
		{"0x10", envspec.TypeString},
		{"TRUE", envspec.TypeString}, // bool inference is case-sensitive
		{"True", envspec.TypeString},
		{"9007199254740991", envspec.TypeInt},
		{"-9007199254740991", envspec.TypeInt},
		{"9007199254740992", envspec.TypeString},
		{"99999999999999999999", envspec.TypeString},
		{"1e-7", envspec.TypeString}, // documented JS deviation: stays string
		{"0.1", envspec.TypeFloat},
		{"NaN", envspec.TypeFloat}, // ParseFloat/FormatFloat round-trip holds
		{"", envspec.TypeString},
		{" 123 ", envspec.TypeInt}, // unquoted values trim first (§4.3)
		// Quoted values are always strings (§4.3).
		{`"123"`, envspec.TypeString},
		{`'true'`, envspec.TypeString},
		{"`1.5`", envspec.TypeString},
		{"\"\"\"123\"\"\"", envspec.TypeString},
		// Function-call-like values stay strings here (resolution is E1S4).
		{"foo(bar)", envspec.TypeString},
		{"concat(1, 2)", envspec.TypeString},
		{"hello world", envspec.TypeString},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			if got := envspec.InferType(tt.raw); got != tt.want {
				t.Errorf("InferType(%q) = %v, want %v", tt.raw, got, tt.want)
			}
		})
	}
}

func TestRoundTripPerType(t *testing.T) {
	// parse(format(x)) == x for the canonical export form of every type;
	// Value.Text() IS the canonical export form, so the round-trip runs
	// through it directly.
	cases := []struct {
		raw string
		typ envspec.Type
	}{
		{"hello", envspec.TypeString},
		{`"a\"b"`, envspec.TypeString},
		{"\"\"\"multi\nline\"\"\"", envspec.TypeString},
		{"42", envspec.TypeInt},
		{"-7", envspec.TypeInt},
		{"007", envspec.TypeInt}, // canonicalizes to "7"
		{"1.5", envspec.TypeFloat},
		{"-0.25", envspec.TypeFloat},
		{"true", envspec.TypeBool},
		{"yes", envspec.TypeBool},
		{"off", envspec.TypeBool},
		{"https://example.com/x?y=1#z", envspec.TypeURL},
		{"2024-01-02T03:04:05Z", envspec.TypeTimestamp},
		{"2024-01-02T03:04:05+02:00", envspec.TypeTimestamp},
		{"/var/tmp/x", envspec.TypePath},
	}
	for _, c := range cases {
		t.Run(c.raw, func(t *testing.T) {
			v1, err := envspec.ParseValue(c.raw, c.typ)
			if err != nil {
				t.Fatalf("ParseValue(%q, %v): %v", c.raw, c.typ, err)
			}
			round := v1.Text()
			v2, err := envspec.ParseValue(round, c.typ)
			if err != nil {
				t.Fatalf("round-trip ParseValue(%q, %v): %v", round, c.typ, err)
			}
			if !sameValue(v1, v2) {
				t.Errorf("round-trip mismatch: first %#v, format %q, second %#v", v1, round, v2)
			}
		})
	}
}

// TestParseValueNilContract pins the zero-value story of the sum type:
// the zero Value is a nil interface; ParseValue returns a non-nil Value
// on success for every type (including empty content) and nil together
// with a non-nil error.
func TestParseValueNilContract(t *testing.T) {
	types := []envspec.Type{
		envspec.TypeString, envspec.TypeInt, envspec.TypeFloat, envspec.TypeBool,
		envspec.TypeURL, envspec.TypeTimestamp, envspec.TypePath,
	}
	for _, typ := range types {
		v, err := envspec.ParseValue("", typ)
		if err != nil || v == nil {
			t.Errorf("ParseValue(%q, %v) = (%v, %v), want non-nil value", "", typ, v, err)
		}
	}
	if v, err := envspec.ParseValue("0x10", envspec.TypeInt); err == nil || v != nil {
		t.Errorf("ParseValue(%q, %v) = (%v, %v), want (nil, error)", "0x10", envspec.TypeInt, v, err)
	}
}

// sameValue compares two values by type, canonical text and typed
// payload (time.Time compared by instant — location pointers are not
// stable across parses).
func sameValue(a, b envspec.Value) bool {
	if a.Type() != b.Type() || a.Text() != b.Text() {
		return false
	}
	switch av := a.(type) {
	case envspec.IntValue:
		bv, ok := b.(envspec.IntValue)
		return ok && av.Int() == bv.Int()
	case envspec.FloatValue:
		bv, ok := b.(envspec.FloatValue)
		return ok && av.Float() == bv.Float()
	case envspec.BoolValue:
		bv, ok := b.(envspec.BoolValue)
		return ok && av.Bool() == bv.Bool()
	case envspec.TimeValue:
		bv, ok := b.(envspec.TimeValue)
		return ok && av.Time().Equal(bv.Time())
	default:
		// TextValue/EmptyValue: type + text comparison suffices.
		return true
	}
}

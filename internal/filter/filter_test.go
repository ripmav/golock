package filter

import (
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

// item builds a load.Item with decorators parsed from raw `@…` texts.
func item(t *testing.T, key string, decos ...string) *load.Item {
	t.Helper()
	it := &load.Item{Key: key, RawValue: "v"}
	for _, d := range decos {
		parsed, err := envspec.ParseDecorator(d)
		if err != nil {
			t.Fatalf("parse decorator %q: %v", d, err)
		}
		it.Decorators = append(it.Decorators, parsed)
	}
	return it
}

func TestParseList(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []string
		want []Selector
		err  bool
	}{
		{
			name: "single key",
			in:   []string{"FOO"},
			want: []Selector{{Kind: SelectorKey, Text: "FOO"}},
		},
		{
			name: "comma-separated keys and glob",
			in:   []string{"FOO,STRIPE_*"},
			want: []Selector{{Kind: SelectorKey, Text: "FOO"}, {Kind: SelectorGlob, Text: "STRIPE_*"}},
		},
		{
			name: "trailing comma tolerated",
			in:   []string{"FOO,"},
			want: []Selector{{Kind: SelectorKey, Text: "FOO"}},
		},
		{
			name: "negated key",
			in:   []string{"!SECRET"},
			want: []Selector{{Kind: SelectorKey, Text: "SECRET", Negate: true}},
		},
		{
			name: "negated with space after bang",
			in:   []string{"! FOO"},
			want: []Selector{{Kind: SelectorKey, Text: "FOO", Negate: true}},
		},
		{
			name: "decorator selectors",
			in:   []string{"@sensitive,@required,@dynamic"},
			want: []Selector{
				{Kind: SelectorDecorator, Text: "sensitive"},
				{Kind: SelectorDecorator, Text: "required"},
				{Kind: SelectorDecorator, Text: "dynamic"},
			},
		},
		{
			name: "tag selector",
			in:   []string{"#admin"},
			want: []Selector{{Kind: SelectorTag, Text: "admin"}},
		},
		{
			name: "negated decorator and tag",
			in:   []string{"!@sensitive,!#draft"},
			want: []Selector{
				{Kind: SelectorDecorator, Text: "sensitive", Negate: true},
				{Kind: SelectorTag, Text: "draft", Negate: true},
			},
		},
		{
			name: "question mark is a glob",
			in:   []string{"A?C"},
			want: []Selector{{Kind: SelectorGlob, Text: "A?C"}},
		},
		{
			name: "multiple expressions merge",
			in:   []string{"FOO", "BAR"},
			want: []Selector{{Kind: SelectorKey, Text: "FOO"}, {Kind: SelectorKey, Text: "BAR"}},
		},
		{name: "empty string errors", in: []string{""}, err: true},
		{name: "only commas errors", in: []string{",, "}, err: true},
		{name: "empty decorator errors", in: []string{"@"}, err: true},
		{name: "empty tag errors", in: []string{"#"}, err: true},
		{name: "bare bang errors", in: []string{"!"}, err: true},
		{name: "decorator with space errors", in: []string{"@sens itive"}, err: true},
		{name: "tag with space errors", in: []string{"#ad min"}, err: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, err := ParseList(tt.in)
			if tt.err {
				if err == nil {
					t.Fatalf("ParseList(%q) = %v, want error", tt.in, f)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseList(%q): %v", tt.in, err)
			}
			got := f.Selectors()
			if len(got) != len(tt.want) {
				t.Fatalf("ParseList(%q) = %v, want %v", tt.in, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("selector %d = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestSelectorStringRoundTrip(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"FOO", "STRIPE_*", "!SECRET", "@sensitive", "!@sensitive", "#admin", "!#draft", "A?C"} {
		f, err := ParseList([]string{s})
		if err != nil {
			t.Fatalf("ParseList(%q): %v", s, err)
		}
		if got := f.Selectors()[0].String(); got != s {
			t.Errorf("round trip %q = %q", s, got)
		}
	}
}

func TestGlobMatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pattern, s string
		want       bool
	}{
		{"*", "", true},
		{"*", "anything", true},
		{"A*", "ABC", true},
		{"A*", "BC", false},
		{"*KEY", "STRIPE_KEY", true},
		{"STRIPE_*", "STRIPE_KEY", true},
		{"STRIPE_*", "KEY", false},
		{"A?C", "ABC", true},
		{"A?C", "AC", false},
		{"A?C", "ABBC", false},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"?", "", false},
		{"??", "ab", true},
		{"literal", "literal", true},
		{"literal", "literaL", false},
		{"*.*", "a.b", true},
		{"prefix?fix*", "prefixXfixYZ", true},
		{"no-match-*", "nothing", false},
	}
	for _, tt := range tests {
		if got := globMatch(tt.pattern, tt.s); got != tt.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", tt.pattern, tt.s, got, tt.want)
		}
	}
}

func TestMatchesUnionMinusNegation(t *testing.T) {
	t.Parallel()
	items := map[string]*load.Item{
		"STRIPE_KEY":  item(t, "STRIPE_KEY", "@sensitive"),
		"STRIPE_MODE": item(t, "STRIPE_MODE"),
		"DB_URL":      item(t, "DB_URL", "@sensitive"),
		"APP_NAME":    item(t, "APP_NAME", "@tag(admin)"),
	}
	tests := []struct {
		name string
		expr []string
		want []string // matched keys (sorted)
	}{
		{name: "exact key", expr: []string{"APP_NAME"}, want: []string{"APP_NAME"}},
		{name: "glob union", expr: []string{"STRIPE_*", "DB_*"}, want: []string{"DB_URL", "STRIPE_KEY", "STRIPE_MODE"}},
		{name: "negation subtracts", expr: []string{"STRIPE_*", "!STRIPE_MODE"}, want: []string{"STRIPE_KEY"}},
		{name: "pure negation matches nothing", expr: []string{"!STRIPE_KEY"}, want: nil},
		{name: "decorator selector", expr: []string{"@sensitive"}, want: []string{"DB_URL", "STRIPE_KEY"}},
		{name: "decorator minus negated key", expr: []string{"@sensitive", "!DB_URL"}, want: []string{"STRIPE_KEY"}},
		{name: "tag selector", expr: []string{"#admin"}, want: []string{"APP_NAME"}},
		{name: "negated tag drops match", expr: []string{"*", "!#admin"}, want: []string{"DB_URL", "STRIPE_KEY", "STRIPE_MODE"}},
		{name: "no positive selectors matches nothing", expr: []string{"!@sensitive"}, want: nil},
		{name: "everything minus nothing", expr: []string{"*", "!nothing"}, want: []string{"APP_NAME", "DB_URL", "STRIPE_KEY", "STRIPE_MODE"}},
		{name: "glob plus decorator union", expr: []string{"APP_*", "@sensitive"}, want: []string{"APP_NAME", "DB_URL", "STRIPE_KEY"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, err := ParseList(tt.expr)
			if err != nil {
				t.Fatalf("ParseList(%q): %v", tt.expr, err)
			}
			var got []string
			for _, k := range []string{"APP_NAME", "DB_URL", "STRIPE_KEY", "STRIPE_MODE"} {
				if f.Matches(items[k]) {
					got = append(got, k)
				}
			}
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("filter %v matched %v, want %v", tt.expr, got, tt.want)
			}
		})
	}
}

func TestDecoratorMatchesComputedState(t *testing.T) {
	t.Parallel()
	// Decorator selectors must match the decorator forms as written:
	// bare, value and call syntax all carry the name; the value is
	// not inspected for @sensitive/@required/@dynamic.
	it := item(t, "K", "@sensitive", "@required=auto", "@tag(admin, prod)", "@type=string")
	f, err := ParseList([]string{"@sensitive,@required,@tag,#admin,#prod"})
	if err != nil {
		t.Fatalf("ParseList: %v", err)
	}
	if !f.Matches(it) {
		t.Errorf("expected item with @sensitive/@required/@tag(admin, prod) to match")
	}
	// A tag not listed does not match.
	f2, _ := ParseList([]string{"#draft"})
	if f2.Matches(it) {
		t.Errorf("expected item without #draft tag not to match")
	}
	// @type is a decorator too and can be selected by name.
	f3, _ := ParseList([]string{"@type"})
	if !f3.Matches(it) {
		t.Errorf("expected @type decorator selector to match")
	}
}

func TestHasTagQuotedSegments(t *testing.T) {
	t.Parallel()
	// envspec keeps the surrounding quotes verbatim in Decorator.Raw
	// (spec §4.2/§4.3 allow quoted tag arguments). hasTag must strip
	// a matching surrounding quote pair per segment before comparing.
	tests := []struct {
		name string
		deco string
		tag  string
		want bool
	}{
		// double-quoted single segment (call form)
		{name: "double-quoted call", deco: `@tag("admin")`, tag: "admin", want: true},
		// single-quoted multi-segment
		{name: "single-quoted multi a", deco: `@tag('a', 'b')`, tag: "a", want: true},
		{name: "single-quoted multi b", deco: `@tag('a', 'b')`, tag: "b", want: true},
		{name: "single-quoted multi miss", deco: `@tag('a', 'b')`, tag: "c", want: false},
		// value form, quoted
		{name: "value-form quoted", deco: `@tag="admin"`, tag: "admin", want: true},
		// backtick-quoted
		{name: "backtick-quoted call", deco: "@tag(`admin`)", tag: "admin", want: true},
		// unquoted still works
		{name: "unquoted call", deco: `@tag(admin, prod)`, tag: "admin", want: true},
		{name: "unquoted value", deco: `@tag=admin`, tag: "admin", want: true},
		// asymmetrical quotes are NOT stripped
		{name: "asymmetric quote", deco: `@tag("admin)`, tag: "admin", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			it := item(t, "K", tt.deco)
			f, err := ParseList([]string{"#" + tt.tag})
			if err != nil {
				t.Fatalf("ParseList: %v", err)
			}
			if got := f.Matches(it); got != tt.want {
				t.Errorf("selector #%s on %s matched=%v, want %v", tt.tag, tt.deco, got, tt.want)
			}
		})
	}
}

func TestApplyFiltersItems(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{
		Items: map[string]*load.Item{
			"STRIPE_KEY":  item(t, "STRIPE_KEY", "@sensitive"),
			"STRIPE_MODE": item(t, "STRIPE_MODE"),
			"DB_URL":      item(t, "DB_URL"),
		},
		Files:          []string{".env"},
		CurrentEnv:     "prod",
		CurrentEnvFlag: "$FLAG",
		Warnings:       []string{"kept for caller"},
	}
	f, err := ParseList([]string{"STRIPE_*", "!STRIPE_MODE"})
	if err != nil {
		t.Fatalf("ParseList: %v", err)
	}
	out := f.Apply(cfg)
	if len(out.Items) != 1 {
		t.Fatalf("Apply kept %d items, want 1 (%v)", len(out.Items), out.Items)
	}
	if out.Items["STRIPE_KEY"] == nil {
		t.Errorf("expected STRIPE_KEY to survive")
	}
	// Input config is untouched.
	if len(cfg.Items) != 3 {
		t.Errorf("Apply mutated the input config")
	}
	// Metadata is carried over.
	if out.CurrentEnv != "prod" || out.CurrentEnvFlag != "$FLAG" || len(out.Files) != 1 {
		t.Errorf("Apply lost config metadata: %+v", out)
	}
}

func TestApplyNil(t *testing.T) {
	t.Parallel()
	f, _ := ParseList([]string{"FOO"})
	if f.Apply(nil) != nil {
		t.Errorf("Apply(nil) should return nil")
	}
}

func TestMatchesNilItem(t *testing.T) {
	t.Parallel()
	f, _ := ParseList([]string{"*"})
	if f.Matches(nil) {
		t.Errorf("Matches(nil) must be false")
	}
}

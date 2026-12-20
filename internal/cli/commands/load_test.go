package commands

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
)

func TestQuoteEnvValue(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty stays empty (KEY=)", in: "", want: ""},
		{name: "plain value is raw", in: "golock", want: "golock"},
		{name: "spaces inside are fine", in: "x hunter2 y", want: "x hunter2 y"},
		{name: "single quote triggers quoting, stays literal", in: "a'b", want: `"a'b"`},
		{name: "double quote is escaped", in: `a"b`, want: `"a\"b"`},
		{name: "backslash is escaped", in: `a\b`, want: `"a\\b"`},
		{name: "newline becomes \\n", in: "a\nb", want: `"a\nb"`},
		{name: "dollar is escaped", in: "cost$5", want: `"cost\$5"`},
		{name: "hash triggers quoting, stays literal", in: "a#b", want: `"a#b"`},
		{name: "backtick triggers quoting, stays literal", in: "a`b", want: `"a` + "`" + `b"`},
		{name: "leading space triggers quoting", in: " x", want: `" x"`},
		{name: "trailing tab triggers quoting", in: "x\t", want: "\"x\t\""},
		{name: "all triggers combined", in: `a'b"c\d$e#f`, want: `"a'b\"c\\d\$e#f"`},
		{name: "newline plus quotes", in: "l1\nl\"2", want: `"l1\nl\"2"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := quoteEnvValue(tt.in)
			if got != tt.want {
				t.Errorf("quoteEnvValue(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestQuoteEnvValueRoundTrip pins the round-trip guarantee for the
// escaping of the common trigger characters: the rendered form parses
// back to the original value under the canonical envspec value
// semantics (envspec.ParseValue, §4.3). Backslash-containing values
// are deliberately EXCLUDED: envspec's unescape does not collapse
// double backslash (only \<quote>, \$ and \n are recognized escapes),
// so the documented double-backslash output for backslash cannot
// round-trip 1:1 through the current parser — full-fidelity backslash
// round-trip is a documented follow-up together with the
// ParseValue/typeconv wiring (E3S2 task log).
func TestQuoteEnvValueRoundTrip(t *testing.T) {
	t.Parallel()
	inputs := []string{
		`a"b`, "a\nb", "cost$5", "a'b", "a#b", "a`b", " x", "x\t",
		`say "hi" now`, "l1\nl\"2", "${NOT_A_REF}",
	}
	for _, in := range inputs {
		t.Run(in, func(t *testing.T) {
			t.Parallel()
			got := quoteEnvValue(in)
			v, err := envspec.ParseValue(got, envspec.TypeString)
			if err != nil {
				t.Fatalf("ParseValue(%q): %v", got, err)
			}
			if v.Text() != in {
				t.Errorf("round-trip: ParseValue(%q).Text = %q, want %q", got, v.Text(), in)
			}
		})
	}
}

func TestRenderEnv(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		res  resolve.Result
		want string
	}{
		{
			name: "keys are sorted and values rendered",
			res:  resolve.Result{"B": "2", "A": "1", "C": "3"},
			want: "A=1\nB=2\nC=3\n",
		},
		{
			name: "undefined (empty) value renders as KEY=",
			res:  resolve.Result{"EMPTY": "", "FULL": "x"},
			want: "EMPTY=\nFULL=x\n",
		},
		{
			name: "special values are quoted",
			res:  resolve.Result{`Q`: `a"b`, "D": "cost$5", "P": "plain"},
			want: "D=\"cost\\$5\"\nP=plain\nQ=\"a\\\"b\"\n",
		},
		{
			name: "empty result renders nothing",
			res:  resolve.Result{},
			want: "",
		},
		{name: "nil result renders nothing", res: nil, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			if err := renderEnv(tt.res, &buf); err != nil {
				t.Fatalf("renderEnv: %v", err)
			}
			if buf.String() != tt.want {
				t.Errorf("renderEnv = %q, want %q", buf.String(), tt.want)
			}
		})
	}
}

func TestRenderJSON(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	if err := renderJSON(resolve.Result{"B": "2", "A": "a\"b"}, &buf); err != nil {
		t.Fatalf("renderJSON: %v", err)
	}
	want := "{\n  \"A\": \"a\\\"b\",\n  \"B\": \"2\"\n}\n"
	if buf.String() != want {
		t.Errorf("renderJSON = %q, want %q", buf.String(), want)
	}

	buf.Reset()
	if err := renderJSON(nil, &buf); err != nil {
		t.Fatalf("renderJSON(nil): %v", err)
	}
	if got := buf.String(); got != "{}\n" {
		t.Errorf("renderJSON(nil) = %q, want %q", got, "{}\n")
	}
}

func TestLoadFormat(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		args    LoadArgs
		want    string
		wantErr string
	}{
		{name: "default is env", args: LoadArgs{}, want: formatEnv},
		{name: "explicit env", args: LoadArgs{Format: "env"}, want: formatEnv},
		{name: "explicit json", args: LoadArgs{Format: "json"}, want: formatJSON},
		{name: "agent implies json", args: LoadArgs{Agent: true}, want: formatJSON},
		{name: "agent with json format ok", args: LoadArgs{Agent: true, Format: "json"}, want: formatJSON},
		{
			name:    "agent conflicts with explicit env",
			args:    LoadArgs{Agent: true, Format: "env"},
			wantErr: `--agent implies JSON output; --format "env" conflicts`,
		},
		{
			name:    "unknown format is rejected",
			args:    LoadArgs{Format: "yaml"},
			wantErr: `unknown format "yaml" (want env or json)`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := loadFormat(&tt.args)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("loadFormat error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("loadFormat: %v", err)
			}
			if got != tt.want {
				t.Errorf("loadFormat = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRedactSecrets(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{Items: map[string]*load.Item{
		"TOKEN": {Key: "TOKEN", RawValue: "hunter2", Decorators: []*envspec.Decorator{
			{Name: "sensitive", Kind: envspec.DecoratorBare},
		}},
		"PUBLIC": {Key: "PUBLIC", RawValue: "open"},
	}}
	res := resolve.Result{
		"TOKEN":  "hunter2",
		"PUBLIC": "open",
		"LEAKED": "prefix hunter2 suffix",
	}
	got := redactSecrets(cfg, res)
	want := resolve.Result{
		"TOKEN":  "***",
		"PUBLIC": "open",
		"LEAKED": "prefix *** suffix",
	}
	for _, key := range []string{"TOKEN", "PUBLIC", "LEAKED"} {
		if got[key] != want[key] {
			t.Errorf("redactSecrets[%q] = %q, want %q", key, got[key], want[key])
		}
	}
	// The input result must not be mutated.
	if res["TOKEN"] != "hunter2" {
		t.Errorf("redactSecrets mutated the input result: %q", res["TOKEN"])
	}
}

func TestHasSensitiveDecorator(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		item *load.Item
		want bool
	}{
		{name: "nil item", item: nil, want: false},
		{name: "no decorators", item: &load.Item{}, want: false},
		{
			name: "bare @sensitive",
			item: &load.Item{Decorators: []*envspec.Decorator{{Name: "sensitive", Kind: envspec.DecoratorBare}}},
			want: true,
		},
		{
			name: "@sensitive=true",
			item: &load.Item{Decorators: []*envspec.Decorator{{Name: "sensitive", Kind: envspec.DecoratorValue, Raw: "true"}}},
			want: true,
		},
		{
			name: "unrelated decorator",
			item: &load.Item{Decorators: []*envspec.Decorator{{Name: "type", Kind: envspec.DecoratorValue, Raw: "string"}}},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := hasSensitiveDecorator(tt.item); got != tt.want {
				t.Errorf("hasSensitiveDecorator = %v, want %v", got, tt.want)
			}
		})
	}
}

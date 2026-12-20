package envspec

import (
	"reflect"
	"strings"
	"testing"
)

func TestExpand(t *testing.T) {
	lit := func(text string) Expr { return Expr{Kind: ExprLiteral, Text: text} }
	ref := func(name string) Expr { return Expr{Kind: ExprRef, Text: name} }

	tests := []struct {
		name      string
		raw       string
		want      Expr
		wantErrIn string // substring of the expected error message ("" = success)
	}{
		// Zero value / pure literals.
		{name: "empty", raw: "", want: Expr{}},
		{name: "plain literal", raw: "hello world", want: lit("hello world")},
		{name: "empty single-quoted section", raw: "''", want: Expr{}},

		// §4.8: $NAME → ref (no dots).
		{name: "simple ref", raw: "$VAR", want: ref("VAR")},
		{name: "ref with underscore and digits", raw: "$MY_VAR1", want: ref("MY_VAR1")},
		{name: "digits not a name start", raw: "$1", want: lit("$1")},
		{name: "dollar alone", raw: "$", want: lit("$")},
		{name: "dollar before non-name", raw: "$-x", want: lit("$-x")},
		{name: "dollar at name end", raw: "cost$5", want: lit("cost$5")},

		// §4.8: ${NAME} → ref (dots allowed); minimal nesting.
		{name: "braced ref", raw: "${VAR}", want: ref("VAR")},
		{name: "braced ref with dots", raw: "${a.b.c}", want: ref("a.b.c")},
		{name: "braced invalid name", raw: "${1X}", wantErrIn: "invalid variable name"},
		{name: "braced unbalanced", raw: "${FOO", wantErrIn: "unbalanced"},

		// §4.8: mixes → concat; single expression stays direct.
		{
			name: "mix pre/post",
			raw:  "pre${X}post",
			want: Expr{Kind: ExprConcat, Parts: []Expr{lit("pre"), ref("X"), lit("post")}},
		},
		{
			name: "two adjacent refs",
			raw:  "$A$B",
			want: Expr{Kind: ExprConcat, Parts: []Expr{ref("A"), ref("B")}},
		},

		// §4.8: default operators (not distinguished); default parsed.
		{
			name: "fallback with colon operator",
			raw:  "${FOO:-bar}",
			want: Expr{Kind: ExprFallback, Ref: &Expr{Kind: ExprRef, Text: "FOO"}, Default: ptrLit("bar")},
		},
		{
			name: "fallback without colon operator",
			raw:  "${FOO-bar}",
			want: Expr{Kind: ExprFallback, Ref: &Expr{Kind: ExprRef, Text: "FOO"}, Default: ptrLit("bar")},
		},
		{
			name: "fallback with spaces in default",
			raw:  "${FOO:-a b c}",
			want: Expr{Kind: ExprFallback, Ref: &Expr{Kind: ExprRef, Text: "FOO"}, Default: ptrLit("a b c")},
		},
		{
			name: "fallback with empty default",
			raw:  "${FOO:-}",
			want: Expr{Kind: ExprFallback, Ref: &Expr{Kind: ExprRef, Text: "FOO"}, Default: &Expr{}},
		},
		// Abweichung 1: the varlock defect fix — a variable inside the
		// default is parsed as a Ref, not cut apart by a simple-ref pass.
		{
			name: "variable default (defect fix)",
			raw:  "${FOO:-$BAR}",
			want: Expr{Kind: ExprFallback, Ref: &Expr{Kind: ExprRef, Text: "FOO"}, Default: ptrRef("BAR")},
		},
		{
			name: "variable default with braced ref",
			raw:  "${FOO:-${BAR}}",
			want: Expr{Kind: ExprFallback, Ref: &Expr{Kind: ExprRef, Text: "FOO"}, Default: ptrRef("BAR")},
		},
		{
			name: "nested fallback default",
			raw:  "${FOO:-${BAR:-x}}",
			want: Expr{
				Kind:    ExprFallback,
				Ref:     &Expr{Kind: ExprRef, Text: "FOO"},
				Default: &Expr{Kind: ExprFallback, Ref: &Expr{Kind: ExprRef, Text: "BAR"}, Default: ptrLit("x")},
			},
		},
		{
			name: "exec default",
			raw:  "${FOO:-$(cmd)}",
			want: Expr{Kind: ExprFallback, Ref: &Expr{Kind: ExprRef, Text: "FOO"}, Default: ptrExec("cmd")},
		},

		// §4.8: $(cmd) → exec (balanced + quote-aware).
		{name: "exec", raw: "$(git rev-parse HEAD)", want: Expr{Kind: ExprExec, Text: "git rev-parse HEAD"}},
		{
			name: "exec with paren inside quotes",
			raw:  `$(echo ")")`,
			want: Expr{Kind: ExprExec, Text: `echo ")"`},
		},
		{
			name: "exec with escaped parens",
			raw:  `$(echo \(a\))`,
			want: Expr{Kind: ExprExec, Text: `echo \(a\)`},
		},
		{name: "exec unbalanced", raw: "$(cmd", wantErrIn: "unbalanced"},
		{name: "exec unterminated quote", raw: "$(echo 'x)", wantErrIn: "unterminated quote"},
		{
			// Bug round 1 regression: inside single quotes `\` is verbatim
			// (shell semantics) — a backslash must not escape the closing '.
			// Verified repro: `$(echo '\')` is valid bash (section content
			// `\`); the buggy scanner reported "unterminated quote". (The
			// review's `$(grep '\'' foo)` is itself shell-invalid: a
			// standalone `'\''` leaves a dangling quote — bash errors too.)
			name: "exec backslash inside single quotes", raw: `$(echo '\')`,
			want: Expr{Kind: ExprExec, Text: `echo '\'`},
		},
		{name: "exec mixed with literal", raw: "x=$(cmd)y", want: Expr{Kind: ExprConcat, Parts: []Expr{lit("x="), Expr{Kind: ExprExec, Text: "cmd"}, lit("y")}}},

		// §4.8 / Abweichung 2: `\$` → literal `$` in all contexts.
		{name: "escaped dollar", raw: `\$`, want: lit("$")},
		{name: "escaped dollar before name", raw: `\$VAR`, want: lit("$VAR")},
		{name: "escaped dollar in mix", raw: `pre\$post`, want: lit("pre$post")},
		{name: "escaped dollar paren is literal", raw: `\$(`, want: lit("$(")},
		{name: "unknown escape kept", raw: `\n`, want: lit(`\n`)},

		// Single-quoted: no expansion, no escape processing (verbatim).
		{
			name: "single quoted no expansion",
			raw:  `'no $expand ${X} $(cmd)'`,
			want: lit("no $expand ${X} $(cmd)"),
		},
		{name: "single quoted no escape processing", raw: `'\$'`, want: lit(`\$`)},
		{
			name: "single quoted next to refs",
			raw:  "a'x$y'z$W",
			want: Expr{Kind: ExprConcat, Parts: []Expr{lit("ax$yz"), ref("W")}},
		},
		{name: "single quoted unterminated", raw: "'abc", wantErrIn: "unterminated single-quoted"},

		// Double quotes are plain text to Expand (quoting is E1S2's job).
		{
			name: "double quotes are plain text",
			raw:  `"${X}"`,
			want: Expr{Kind: ExprConcat, Parts: []Expr{lit(`"`), ref("X"), lit(`"`)}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Expand(tt.raw)
			if tt.wantErrIn != "" {
				if err == nil {
					t.Fatalf("Expand(%q) = %#v, want error containing %q", tt.raw, got, tt.wantErrIn)
				}
				if !strings.Contains(err.Error(), tt.wantErrIn) {
					t.Fatalf("Expand(%q) error = %q, want containing %q", tt.raw, err, tt.wantErrIn)
				}
				return
			}
			if err != nil {
				t.Fatalf("Expand(%q) unexpected error: %v", tt.raw, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Expand(%q):\n got %#v\nwant %#v", tt.raw, got, tt.want)
			}
		})
	}
}

func ptrLit(text string) *Expr { return &Expr{Kind: ExprLiteral, Text: text} }
func ptrRef(name string) *Expr { return &Expr{Kind: ExprRef, Text: name} }
func ptrExec(cmd string) *Expr { return &Expr{Kind: ExprExec, Text: cmd} }

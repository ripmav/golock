package envspec

import (
	"errors"
	"reflect"
	"testing"
)

// Test helpers for E1S6 expectations (distinct names from expand_test.go).

func eLit(text string) Expr          { return Expr{Kind: ExprLiteral, Text: text} }
func eRef(name string) Expr          { return Expr{Kind: ExprRef, Text: name} }
func eExec(cmd string) Expr          { return Expr{Kind: ExprExec, Text: cmd} }
func eObj(entries ...ExprEntry) Expr { return Expr{Kind: ExprObject, Entries: entries} }
func eArr(elems ...Expr) Expr        { return Expr{Kind: ExprArray, Elements: elems} }
func eCall(name string, args ...Expr) Expr {
	return Expr{Kind: ExprCall, Name: name, Args: args}
}

// eNamed is the representation of a named call argument `key=value`:
// a single-entry ExprObject inside ExprCall.Args (see ParseValueExpr).
func eNamed(key string, val Expr) Expr {
	return Expr{Kind: ExprObject, Entries: []ExprEntry{{Key: key, Value: val}}}
}

func eEntry(key string, val Expr) ExprEntry { return ExprEntry{Key: key, Value: val} }

// TestParseValueExprObjects covers the object-literal rules of §4.3:
// `key=value` (`=` not `:`), identifier keys, trailing comma, nesting.
func TestParseValueExprObjects(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want Expr
	}{
		{
			name: "empty object",
			raw:  "{}",
			want: Expr{Kind: ExprObject},
		},
		{
			name: "single entry",
			raw:  "{a=1}",
			want: eObj(eEntry("a", eLit("1"))),
		},
		{
			name: "multiple entries",
			raw:  "{a=1, b=2}",
			want: eObj(eEntry("a", eLit("1")), eEntry("b", eLit("2"))),
		},
		{
			name: "trailing comma allowed",
			raw:  "{a=1,}",
			want: eObj(eEntry("a", eLit("1"))),
		},
		{
			name: "whitespace around = tolerated",
			raw:  "{ a = 1 , b = 2 }",
			want: eObj(eEntry("a", eLit("1")), eEntry("b", eLit("2"))),
		},
		{
			name: "value delegates leaf to Expand (ref)",
			raw:  "{a=$X}",
			want: eObj(eEntry("a", eRef("X"))),
		},
		{
			name: "value delegates leaf to Expand (exec)",
			raw:  "{a=$(git rev-parse HEAD)}",
			want: eObj(eEntry("a", eExec("git rev-parse HEAD"))),
		},
		{
			name: "single-quoted value stays verbatim",
			raw:  "{a='lit $X, y'}",
			want: eObj(eEntry("a", eLit("lit $X, y"))),
		},
		{
			name: "nested object",
			raw:  "{a={b=1}}",
			want: eObj(eEntry("a", eObj(eEntry("b", eLit("1"))))),
		},
		{
			name: "nested array value",
			raw:  "{a=[1,2]}",
			want: eObj(eEntry("a", eArr(eLit("1"), eLit("2")))),
		},
		{
			name: "nested call value",
			raw:  "{a=fn(1)}",
			want: eObj(eEntry("a", eCall("fn", eLit("1")))),
		},
		{
			name: "braced fallback default value",
			raw:  "{a=${X:-1}}",
			want: eObj(eEntry("a", Expr{Kind: ExprFallback, Ref: &Expr{Kind: ExprRef, Text: "X"}, Default: &Expr{Kind: ExprLiteral, Text: "1"}})),
		},
		{
			name: "empty value",
			raw:  "{a=}",
			want: eObj(eEntry("a", Expr{})),
		},
		{
			name: "deep nesting object-in-array-in-object with call",
			raw:  `{a=[{b=fn(c=$X,d='lit, x')}]}`,
			want: eObj(eEntry("a", eArr(eObj(eEntry("b", eCall("fn", eNamed("c", eRef("X")), eNamed("d", eLit("lit, x")))))))),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseValueExpr(tt.raw)
			if err != nil {
				t.Fatalf("ParseValueExpr(%q) unexpected error: %v", tt.raw, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseValueExpr(%q):\n got %+v\nwant %+v", tt.raw, got, tt.want)
			}
		})
	}
}

// TestParseValueExprArrays covers the array-literal rules of §4.3:
// elements, trailing comma, nesting, quote-aware splitting.
func TestParseValueExprArrays(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want Expr
	}{
		{
			name: "empty array",
			raw:  "[]",
			want: Expr{Kind: ExprArray},
		},
		{
			name: "elements",
			raw:  "[1,2,3]",
			want: eArr(eLit("1"), eLit("2"), eLit("3")),
		},
		{
			name: "trailing comma allowed",
			raw:  "[1,2,]",
			want: eArr(eLit("1"), eLit("2")),
		},
		{
			name: "elements delegate leaves to Expand",
			raw:  "[$X, $(cmd)]",
			want: eArr(eRef("X"), eExec("cmd")),
		},
		{
			name: "element with unquoted space stays one literal (no arg rules in arrays)",
			raw:  "[foo bar]",
			want: eArr(eLit("foo bar")),
		},
		{
			name: "quoted comma does not split",
			raw:  "['quoted, x']",
			want: eArr(eLit("quoted, x")),
		},
		{
			name: "nested array",
			raw:  "[[1],[2]]",
			want: eArr(eArr(eLit("1")), eArr(eLit("2"))),
		},
		{
			name: "nested object element",
			raw:  "[{a=1}]",
			want: eArr(eObj(eEntry("a", eLit("1")))),
		},
		{
			name: "nested call element",
			raw:  "[fn(1,2)]",
			want: eArr(eCall("fn", eLit("1"), eLit("2"))),
		},
		{
			name: "mixed element forms",
			raw:  `[$X, 'lit', {a=1}, fn(b=2)]`,
			want: eArr(eRef("X"), eLit("lit"), eObj(eEntry("a", eLit("1"))), eCall("fn", eNamed("b", eLit("2")))),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseValueExpr(tt.raw)
			if err != nil {
				t.Fatalf("ParseValueExpr(%q) unexpected error: %v", tt.raw, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseValueExpr(%q):\n got %+v\nwant %+v", tt.raw, got, tt.want)
			}
		})
	}
}

// TestParseValueExprCalls covers the call rules of §4.5/§4.3:
// positional + named (key=value) + mixed args, nesting, trailing comma,
// and the unquoted-argument restrictions (§4.3).
func TestParseValueExprCalls(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want Expr
	}{
		{
			name: "no args",
			raw:  "fn()",
			want: eCall("fn"),
		},
		{
			name: "single positional arg",
			raw:  "fn(1)",
			want: eCall("fn", eLit("1")),
		},
		{
			name: "multiple positional args",
			raw:  "fn(1, 2)",
			want: eCall("fn", eLit("1"), eLit("2")),
		},
		{
			name: "named arg is a single-entry object marker",
			raw:  "fn(a=1)",
			want: eCall("fn", eNamed("a", eLit("1"))),
		},
		{
			name: "mixed positional and named",
			raw:  "fn(1, a=2, b=3)",
			want: eCall("fn", eLit("1"), eNamed("a", eLit("2")), eNamed("b", eLit("3"))),
		},
		{
			name: "trailing comma allowed",
			raw:  "fn(a=1,)",
			want: eCall("fn", eNamed("a", eLit("1"))),
		},
		{
			name: "arg delegates leaf to Expand (ref)",
			raw:  "ref($X)",
			want: eCall("ref", eRef("X")),
		},
		{
			name: "arg delegates leaf to Expand (exec)",
			raw:  "exec(git)",
			want: eCall("exec", eLit("git")),
		},
		{
			name: "quoted arg may contain spaces (§4.3)",
			raw:  `exec('git status')`,
			want: eCall("exec", eLit("git status")),
		},
		{
			name: "double-quoted arg stays verbatim at parse level (unquoting is E1S2's job)",
			raw:  `fn("a b")`,
			want: eCall("fn", eLit(`"a b"`)),
		},
		{
			name: "nested call arg",
			raw:  "fn(fn(1))",
			want: eCall("fn", eCall("fn", eLit("1"))),
		},
		{
			name: "array arg",
			raw:  "fn([1,2])",
			want: eCall("fn", eArr(eLit("1"), eLit("2"))),
		},
		{
			name: "object arg",
			raw:  "fn({a=1})",
			want: eCall("fn", eObj(eEntry("a", eLit("1")))),
		},
		{
			name: "named arg with call value",
			raw:  "fn(a=fn(x, y))",
			want: eCall("fn", eNamed("a", eCall("fn", eLit("x"), eLit("y")))),
		},
		{
			name: "deep nesting",
			raw:  "outer(inner(a=$X, b=[1,{c=fn(d=2)}]))",
			want: eCall("outer", eCall("inner",
				eNamed("a", eRef("X")),
				eNamed("b", eArr(eLit("1"), eObj(eEntry("c", eCall("fn", eNamed("d", eLit("2"))))))))),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseValueExpr(tt.raw)
			if err != nil {
				t.Fatalf("ParseValueExpr(%q) unexpected error: %v", tt.raw, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseValueExpr(%q):\n got %+v\nwant %+v", tt.raw, got, tt.want)
			}
		})
	}
}

// TestParseValueExprExpansionFunctions covers the acceptance criterion
// that the four expansion functions (§4.5) parse as ExprCall.
func TestParseValueExprExpansionFunctions(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want Expr
	}{
		{
			name: "ref(X)",
			raw:  "ref(X)",
			want: eCall("ref", eLit("X")),
		},
		{
			name: "concat(a,b)",
			raw:  "concat(a,b)",
			want: eCall("concat", eLit("a"), eLit("b")),
		},
		{
			name: "concat($A,$B) delegates leaves",
			raw:  "concat($A,$B)",
			want: eCall("concat", eRef("A"), eRef("B")),
		},
		{
			name: "exec(cmd)",
			raw:  "exec(cmd)",
			want: eCall("exec", eLit("cmd")),
		},
		{
			name: "fallback(a,b)",
			raw:  "fallback(a,b)",
			want: eCall("fallback", eLit("a"), eLit("b")),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseValueExpr(tt.raw)
			if err != nil {
				t.Fatalf("ParseValueExpr(%q) unexpected error: %v", tt.raw, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseValueExpr(%q):\n got %+v\nwant %+v", tt.raw, got, tt.want)
			}
		})
	}
}

// TestParseValueExprLeafDelegation covers the E1S4 delegation: leaves
// (no literal/call syntax) go through Expand unchanged.
func TestParseValueExprLeafDelegation(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want Expr
	}{
		{name: "empty", raw: "", want: Expr{}},
		{name: "whitespace only", raw: "   ", want: Expr{}},
		{name: "plain", raw: "plain", want: eLit("plain")},
		{name: "outer whitespace trimmed", raw: "  plain  ", want: eLit("plain")},
		{name: "dollar var", raw: "$VAR", want: eRef("VAR")},
		{name: "braced var", raw: "${A.B}", want: eRef("A.B")},
		{name: "command substitution", raw: "$(cmd)", want: eExec("cmd")},
		{name: "single-quoted verbatim", raw: "'verbatim $X'", want: eLit("verbatim $X")},
		{name: "escaped dollar", raw: `\$X`, want: eLit("$X")},
		{name: "mixed plain and ref", raw: "a $X b", want: Expr{Kind: ExprConcat, Parts: []Expr{eLit("a "), eRef("X"), eLit(" b")}}},
		{name: "container-ish text without bracket start stays leaf", raw: "fn (x)", want: eLit("fn (x)")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseValueExpr(tt.raw)
			if err != nil {
				t.Fatalf("ParseValueExpr(%q) unexpected error: %v", tt.raw, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseValueExpr(%q):\n got %+v\nwant %+v", tt.raw, got, tt.want)
			}
		})
	}
}

// TestParseValueExprFallbacks covers §4.3: an unparseable `{`/`[`-prefixed
// value falls back to a verbatim Literal string — never an error, and the
// fallback text is not expanded (a fallback must never fail).
func TestParseValueExprFallbacks(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want Expr
	}{
		{name: "json-style colon object", raw: "{key:value}", want: eLit("{key:value}")},
		{name: "brace without =", raw: "{foo}", want: eLit("{foo}")},
		{name: "non-identifier key", raw: "{1a=2}", want: eLit("{1a=2}")},
		{name: "unbalanced object", raw: "{a=1", want: eLit("{a=1")},
		{name: "trailing content after object", raw: "{a=1}x", want: eLit("{a=1}x")},
		{name: "empty entry in object", raw: "{a=1,,b=2}", want: eLit("{a=1,,b=2}")},
		{name: "fallback text is verbatim, not expanded", raw: "{foo $BAR}", want: eLit("{foo $BAR}")},
		{name: "unterminated quote inside object", raw: "{a='unterminated", want: eLit("{a='unterminated")},
		{name: "unbalanced array", raw: "[1,2", want: eLit("[1,2")},
		{name: "trailing content after array", raw: "[1,2]]", want: eLit("[1,2]]")},
		{name: "empty element in array", raw: "[1,,2]", want: eLit("[1,,2]")},
		{name: "leading comma in array", raw: "[,1]", want: eLit("[,1]")},
		{name: "unterminated quote inside array", raw: "['unterminated]", want: eLit("['unterminated]")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseValueExpr(tt.raw)
			if err != nil {
				t.Fatalf("ParseValueExpr(%q) unexpected error (must fall back): %v", tt.raw, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseValueExpr(%q):\n got %+v\nwant %+v", tt.raw, got, tt.want)
			}
		})
	}
}

// TestParseValueExprCallErrors covers §4.3: a value that looks like a
// function call but does not parse is an error, never a string.
func TestParseValueExprCallErrors(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{name: "unquoted space in argument (the §4.3 example)", raw: "fn(foo bar)"},
		{name: "unquoted space between args", raw: "fn(a b, c)"},
		{name: "space around = in named arg", raw: "fn(a =1)"},
		{name: "unbalanced call", raw: "fn(1"},
		{name: "missing closing paren", raw: "fn("},
		{name: "trailing content after call", raw: "fn(1)x"},
		{name: "empty argument list entry", raw: "fn(,)"},
		{name: "double comma in args", raw: "fn(1,,2)"},
		{name: "nested call-like in named arg", raw: "fn(a=fn(x y))"},
		{name: "call-like inside object", raw: "{a=fn(foo bar)}"},
		{name: "call-like inside array", raw: "[fn(foo bar)]"},
		{name: "call-like inside nested object", raw: "{a={b=fn(x y)}}"},
		{name: "unbalanced $ inside call", raw: "ref($"},
		{name: "Expand error in leaf position propagates", raw: "echo 'unterminated"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseValueExpr(tt.raw)
			if err == nil {
				t.Fatalf("ParseValueExpr(%q) expected error, got none", tt.raw)
			}
		})
	}
}

// TestParseValueExprCallErrorType checks that call-like failures are
// tagged as callSyntaxError (distinguishing them from structural
// container errors, which trigger the §4.3 string fallback).
func TestParseValueExprCallErrorType(t *testing.T) {
	_, err := ParseValueExpr("fn(foo bar)")
	if err == nil {
		t.Fatal("expected error")
	}
	if _, ok := errors.AsType[callSyntaxError](err); !ok {
		t.Errorf("expected callSyntaxError, got %T: %v", err, err)
	}
	// A structural container error must NOT be a callSyntaxError (it
	// falls back to a literal instead).
	_, err = ParseValueExpr("{foo}")
	if err != nil {
		t.Fatalf("expected fallback literal, got error: %v", err)
	}
}

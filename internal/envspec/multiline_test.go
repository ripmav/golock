package envspec_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
)

// Multi-line literals (WP E1S5): object/array/call values may span
// multiple lines with `#` comments inside; single-line literals/calls
// keep their exact previous behavior (regression cases included below).

// TestParseMultilineLiteralItems covers the document-parser side: line
// consumption, `#`-comment stripping, LF joining, post comments on the
// closing line, and the items that follow.
func TestParseMultilineLiteralItems(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		key      string
		wantVal  string
		wantPost string // expected PostComment.Raw ("" = none)
		nextKey  string // key of the item that must follow ("" = none)
	}{
		{
			name: "object with comments and post comment",
			src: "DB={\n" +
				"  host=localhost, # comment\n" +
				"  port=5432\n" +
				"} # done\n" +
				"NEXT=1\n",
			key:      "DB",
			wantVal:  "{\n  host=localhost,\n  port=5432\n}",
			wantPost: " done",
			nextKey:  "NEXT",
		},
		{
			name: "comment-only line inside",
			src: "A={\n" +
				"  # a setting\n" +
				"  x=1\n" +
				"}\n",
			key:     "A",
			wantVal: "{\n\n  x=1\n}",
		},
		{
			name: "array across lines",
			src: "LIST=[\n" +
				"  1,\n" +
				"  2, # two\n" +
				"  3\n" +
				"]\n",
			key:     "LIST",
			wantVal: "[\n  1,\n  2,\n  3\n]",
		},
		{
			name: "call with named args and trailing comma",
			src: "CFG=render(\n" +
				"  # build settings\n" +
				"  name=app,\n" +
				"  debug=false,\n" +
				")\n",
			key:     "CFG",
			wantVal: "render(\n\n  name=app,\n  debug=false,\n)",
		},
		{
			name: "nested literals across lines",
			src: "A={\n" +
				"  inner=[\n" +
				"    fn(1,\n" +
				"       2)\n" +
				"  ]\n" +
				"}\n",
			key:     "A",
			wantVal: "{\n  inner=[\n    fn(1,\n       2)\n  ]\n}",
		},
		{
			name: "comment on the opening line",
			src: "A={ # opens\n" +
				"  x=1\n" +
				"}\n",
			key:     "A",
			wantVal: "{\n  x=1\n}",
		},
		{
			name: "hash inside quotes is content, not comment",
			src: "A={\n" +
				"  x='a#b',\n" +
				"  y=2\n" +
				"}\n",
			key:     "A",
			wantVal: "{\n  x='a#b',\n  y=2\n}",
		},
		{
			name: "export prefix before multiline value",
			src: "export A={\n" +
				"  x=1\n" +
				"}\n",
			key:     "A",
			wantVal: "{\n  x=1\n}",
		},
		{
			name:    "CRLF line endings normalize to LF in the value",
			src:     "A={\r\n  x=1,\r\n  y=2\r\n}\r\n",
			key:     "A",
			wantVal: "{\n  x=1,\n  y=2\n}",
		},
		{
			name:    "value reaches ParseValueExpr as a typed string",
			src:     "A={\n  x=1\n}\n",
			key:     "A",
			wantVal: "{\n  x=1\n}",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := envspec.Parse(tt.src)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			var item *envspec.ConfigItem
			var next *envspec.ConfigItem
			for _, n := range f.Nodes {
				if ci, ok := n.(*envspec.ConfigItem); ok {
					if item == nil {
						item = ci
					} else if next == nil {
						next = ci
					}
				}
			}
			if item == nil {
				t.Fatalf("no ConfigItem parsed from %q", tt.src)
			}
			if item.Key != tt.key {
				t.Errorf("key = %q, want %q", item.Key, tt.key)
			}
			if item.Value != tt.wantVal {
				t.Errorf("value = %q, want %q", item.Value, tt.wantVal)
			}
			if tt.wantPost == "" {
				if item.PostComment != nil {
					t.Errorf("post comment = %q, want none", item.PostComment.Raw)
				}
			} else if item.PostComment == nil || item.PostComment.Raw != tt.wantPost {
				t.Errorf("post comment = %v, want %q", item.PostComment, tt.wantPost)
			}
			if tt.nextKey != "" {
				if next == nil || next.Key != tt.nextKey {
					t.Errorf("following item = %v, want key %q", next, tt.nextKey)
				}
			}
		})
	}
}

// TestParseMultilineLiteralSingleLineRegression pins the single-line
// behavior: a literal/call value that closes on the opening line must
// keep its exact previous raw capture (including trailing content and
// mismatched closers — the §4.3 string-fallback domain), and must not
// consume following lines.
func TestParseMultilineLiteralSingleLineRegression(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		wantVal string
	}{
		{name: "plain object", src: "A={a=1}\nB=2\n", wantVal: "{a=1}"},
		{name: "object with post comment", src: "A={a=1} # c\nB=2\n", wantVal: "{a=1}"},
		{name: "trailing content stays in the raw value", src: "A={a=1} tail\nB=2\n", wantVal: "{a=1} tail"},
		{name: "mismatched closer stays single-line", src: "A=[1,2}\nB=2\n", wantVal: "[1,2}"},
		{name: "call with spaces in args", src: "A=fn(1, 2)\nB=2\n", wantVal: "fn(1, 2)"},
		{name: "call with quoted closer-like content", src: "A=fn(')')\nB=2\n", wantVal: "fn(')')"},
		{name: "empty object and array", src: "A={}\nB=2\nC=[]\n", wantVal: "{}"},
		{name: "bracket in comment does not close", src: "A={a=1} # }\nB=2\n", wantVal: "{a=1}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := envspec.Parse(tt.src)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			var items []*envspec.ConfigItem
			for _, n := range f.Nodes {
				if ci, ok := n.(*envspec.ConfigItem); ok {
					items = append(items, ci)
				}
			}
			if len(items) == 0 || items[0].Value != tt.wantVal {
				t.Fatalf("first item value = %v, want %q", items, tt.wantVal)
			}
			// The following item(s) must still parse (no line swallowing).
			if tt.src[len(tt.src)-1] == '\n' && strings.Contains(tt.src, "B=2") {
				found := false
				for _, it := range items[1:] {
					if it.Key == "B" {
						found = true
					}
				}
				if !found {
					t.Errorf("item B was swallowed: %v", items)
				}
			}
		})
	}
}

// TestParseSingleLineHashNotDocumentKiller is the E1S5 bug-fix-round
// regression (bug 1, MED): a `#` inside a literal/call opener that does
// not close on the opening line must NOT kill the whole document. Pre-
// E1S5 behavior is restored: the value is captured raw up to the `#`
// (post-comment split), the remainder is the post comment.
func TestParseSingleLineHashNotDocumentKiller(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		wantVal  string
		wantComm string
		wantCol  int
	}{
		{name: "call with hash in args", src: "A=fn(a#b)\nB=2\n", wantVal: "fn(a", wantComm: "#b)", wantCol: 7},
		{name: "array of hash colors", src: "COLORS=[#fff,#000]\n", wantVal: "[", wantComm: "#fff,#000]", wantCol: 9},
		{name: "url fragment in call", src: "A=fetch(https://x/p#anchor)\n", wantVal: "fetch(https://x/p", wantComm: "#anchor)", wantCol: 20},
		{name: "hash colors with following item", src: "COLORS=[#fff,#000]\nB=2\n", wantVal: "[", wantComm: "#fff,#000]", wantCol: 9},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := envspec.Parse(tt.src)
			if err != nil {
				t.Fatalf("Parse(%q) = %v, want success (no document-killer)", tt.src, err)
			}
			var items []*envspec.ConfigItem
			for _, n := range f.Nodes {
				if ci, ok := n.(*envspec.ConfigItem); ok {
					items = append(items, ci)
				}
			}
			if len(items) == 0 || items[0].Value != tt.wantVal {
				t.Fatalf("first item = %v, want value %q", items, tt.wantVal)
			}
			it := items[0]
			if it.PostComment == nil {
				t.Fatalf("item value = %q, want post comment %q", it.Value, tt.wantComm)
			}
			if strings.TrimRight(it.PostComment.Raw, " \t") != strings.TrimLeft(tt.wantComm, "# \t") {
				t.Errorf("post comment raw = %q, want %q", it.PostComment.Raw, strings.TrimLeft(tt.wantComm, "#"))
			}
			if it.PostComment.Position.Column != tt.wantCol {
				t.Errorf("post comment column = %d, want %d", it.PostComment.Position.Column, tt.wantCol)
			}
			if strings.Contains(tt.src, "B=2") {
				found := false
				for _, other := range items[1:] {
					if other.Key == "B" {
						found = true
					}
				}
				if !found {
					t.Errorf("item B was swallowed: %v", items)
				}
			}
		})
	}
}

// TestParseEscapedHashSingleLine is the E1S5 bug-fix-round regression
// (bug 2, MED): `\#` escapes the `#` in single-line values too (spec §5),
// not only inside multi-line literals — comment detection must not be
// line-break dependent. The backslash stays literally in the value.
func TestParseEscapedHashSingleLine(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		wantVal string
	}{
		{name: "escaped hash stays in value", src: "A=a\\#b\n", wantVal: `a\#b`},
		{name: "escaped hash with trailing comment", src: "A=a\\#b # c\n", wantVal: `a\#b`},
		{name: "quoted hash unaffected", src: "A='a#b'\n", wantVal: "'a#b'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := envspec.Parse(tt.src)
			if err != nil {
				t.Fatalf("Parse(%q) = %v", tt.src, err)
			}
			var it *envspec.ConfigItem
			for _, n := range f.Nodes {
				if ci, ok := n.(*envspec.ConfigItem); ok {
					it = ci
				}
			}
			if it == nil || it.Value != tt.wantVal {
				t.Fatalf("value = %v, want %q", it, tt.wantVal)
			}
		})
	}
}

// TestParseMultilineLiteralErrors covers the two new parse errors.
func TestParseMultilineLiteralErrors(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		wantLine int
		wantCol  int
		wantMsg  string
	}{
		{
			name:     "unterminated object at EOF",
			src:      "A={\nB=1\n",
			wantLine: 1, wantCol: 3,
			wantMsg: "unterminated multi-line value",
		},
		{
			name:     "unterminated call at EOF",
			src:      "A=fn(1,\n",
			wantLine: 1, wantCol: 3,
			wantMsg: "unterminated value",
		},
		{
			name:     "lone opener",
			src:      "A={\n",
			wantLine: 1, wantCol: 3,
			wantMsg: "unterminated value",
		},
		{
			name:     "content after closing bracket",
			src:      "A={a=1\n} x\n",
			wantLine: 2, wantCol: 3,
			wantMsg: "unexpected content after closing bracket",
		},
		{
			name:     "unterminated reports the opener position with export prefix",
			src:      "export A=[\nx=1\n",
			wantLine: 1, wantCol: 10,
			wantMsg: "unterminated multi-line value",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := envspec.Parse(tt.src)
			if err == nil {
				t.Fatalf("Parse(%q) = nil error, want failure", tt.src)
			}
			var pe *envspec.ParseError
			if !asParseError(err, &pe) {
				t.Fatalf("err = %v (%T), want *ParseError", err, err)
			}
			if pe.Line != tt.wantLine || pe.Column != tt.wantCol {
				t.Errorf("position = %d:%d, want %d:%d (%s)", pe.Line, pe.Column, tt.wantLine, tt.wantCol, pe.Message)
			}
			if !strings.Contains(pe.Message, tt.wantMsg) {
				t.Errorf("message = %q, want substring %q", pe.Message, tt.wantMsg)
			}
		})
	}
}

func asParseError(err error, target **envspec.ParseError) bool {
	if pe, ok := err.(*envspec.ParseError); ok {
		*target = pe
		return true
	}
	return false
}

// TestParseValueExprMultiline covers the Expr side: the LF-joined,
// comment-free raw values the parser produces must parse into the
// expected expression trees.
func TestParseValueExprMultiline(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want envspec.Expr
	}{
		{
			name: "object",
			raw:  "{\n  a=1,\n  b=2\n}",
			want: envspec.Expr{Kind: envspec.ExprObject, Entries: []envspec.ExprEntry{
				{Key: "a", Value: envspec.Expr{Kind: envspec.ExprLiteral, Text: "1"}},
				{Key: "b", Value: envspec.Expr{Kind: envspec.ExprLiteral, Text: "2"}},
			}},
		},
		{
			name: "array with ref and quoted element",
			raw:  "[\n  $FOO,\n  'lit ert',\n  {a=1}\n]",
			want: envspec.Expr{Kind: envspec.ExprArray, Elements: []envspec.Expr{
				{Kind: envspec.ExprRef, Text: "FOO"},
				{Kind: envspec.ExprLiteral, Text: "lit ert"},
				{Kind: envspec.ExprObject, Entries: []envspec.ExprEntry{
					{Key: "a", Value: envspec.Expr{Kind: envspec.ExprLiteral, Text: "1"}},
				}},
			}},
		},
		{
			name: "call with named args and trailing comma",
			raw:  "render(\n  name=app,\n  debug=false,\n)",
			want: envspec.Expr{Kind: envspec.ExprCall, Name: "render", Args: []envspec.Expr{
				{Kind: envspec.ExprObject, Entries: []envspec.ExprEntry{
					{Key: "name", Value: envspec.Expr{Kind: envspec.ExprLiteral, Text: "app"}},
				}},
				{Kind: envspec.ExprObject, Entries: []envspec.ExprEntry{
					{Key: "debug", Value: envspec.Expr{Kind: envspec.ExprLiteral, Text: "false"}},
				}},
			}},
		},
		{
			name: "nested object in call argument",
			raw:  "fn(\n  cfg={\n    x=1\n  }\n)",
			want: envspec.Expr{Kind: envspec.ExprCall, Name: "fn", Args: []envspec.Expr{
				{Kind: envspec.ExprObject, Entries: []envspec.ExprEntry{
					{Key: "cfg", Value: envspec.Expr{Kind: envspec.ExprObject, Entries: []envspec.ExprEntry{
						{Key: "x", Value: envspec.Expr{Kind: envspec.ExprLiteral, Text: "1"}},
					}}},
				}},
			}},
		},
		{
			// The default text is kept verbatim (no trimming): the newline
			// and indentation are part of it (Expand does not trim).
			name: "fallback expression across lines",
			raw:  "{\n  a=${X:-\n    fallback}\n}",
			want: envspec.Expr{Kind: envspec.ExprObject, Entries: []envspec.ExprEntry{
				{Key: "a", Value: envspec.Expr{
					Kind:    envspec.ExprFallback,
					Ref:     &envspec.Expr{Kind: envspec.ExprRef, Text: "X"},
					Default: &envspec.Expr{Kind: envspec.ExprLiteral, Text: "\n    fallback"},
				}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := envspec.ParseValueExpr(tt.raw)
			if err != nil {
				t.Fatalf("ParseValueExpr: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("expr mismatch:\ngot  %#v\nwant %#v", got, tt.want)
			}
		})
	}
}

// TestParseMultilineValueIsString documents the typed-value side: a
// multi-line literal stays a string at the Value level (its structure is
// the Expr layer's business).
func TestParseMultilineValueIsString(t *testing.T) {
	raw := "{\n  x=1\n}"
	if got := envspec.InferType(raw); got != envspec.TypeString {
		t.Errorf("InferType = %v, want string", got)
	}
	v, err := envspec.ParseValue(raw, envspec.TypeString)
	if err != nil {
		t.Fatalf("ParseValue: %v", err)
	}
	if v.Text() != raw {
		t.Errorf("value text = %q, want %q", v.Text(), raw)
	}
}

// TestParseMultilineThenExprRoundTrip walks the full pipeline: parse a
// document, take the raw value, parse it as an Expr — the composition
// E2 will use.
func TestParseMultilineThenExprRoundTrip(t *testing.T) {
	src := "DB={\n" +
		"  host=localhost, # comment\n" +
		"  port=5432\n" +
		"}\n"
	f, err := envspec.Parse(src)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	item := f.Nodes[0].(*envspec.ConfigItem)
	expr, err := envspec.ParseValueExpr(item.Value)
	if err != nil {
		t.Fatalf("ParseValueExpr(%q): %v", item.Value, err)
	}
	if expr.Kind != envspec.ExprObject || len(expr.Entries) != 2 {
		t.Fatalf("expr = %#v, want object with 2 entries", expr)
	}
	if expr.Entries[0].Key != "host" || expr.Entries[1].Key != "port" {
		t.Errorf("entry keys = %q, %q, want host, port", expr.Entries[0].Key, expr.Entries[1].Key)
	}
}

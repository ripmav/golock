package envspec_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
)

func TestParseDecoratorForms(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    envspec.Decorator // local position: line 1, column of '@'
		wantErr bool
		errLine int
		errCol  int
	}{
		// Bare form: `@name`.
		{
			name: "bare",
			raw:  "@docs",
			want: envspec.Decorator{Name: "docs", Kind: envspec.DecoratorBare, Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "bare with leading space",
			raw:  " @docs",
			want: envspec.Decorator{Name: "docs", Kind: envspec.DecoratorBare, Position: envspec.Position{Line: 1, Column: 2, Offset: 1}},
		},
		{
			name: "bare with leading tab",
			raw:  "\t@docs",
			want: envspec.Decorator{Name: "docs", Kind: envspec.DecoratorBare, Position: envspec.Position{Line: 1, Column: 2, Offset: 1}},
		},
		{
			name: "bare with empty name",
			raw:  "@",
			want: envspec.Decorator{Name: "", Kind: envspec.DecoratorBare, Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "bare with trailing content ignored",
			raw:  "@foo bar",
			want: envspec.Decorator{Name: "foo", Kind: envspec.DecoratorBare, Position: envspec.Position{Line: 1, Column: 1}},
		},
		// Value form: `@name=value` — Raw verbatim, no validation (E1S3).
		{
			name: "value",
			raw:  "@type=string",
			want: envspec.Decorator{Name: "type", Kind: envspec.DecoratorValue, Raw: "string", Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "value with empty raw",
			raw:  "@type=",
			want: envspec.Decorator{Name: "type", Kind: envspec.DecoratorValue, Raw: "", Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "value shaped like a call stays a value",
			raw:  "@type=string(minLength=3)",
			want: envspec.Decorator{Name: "type", Kind: envspec.DecoratorValue, Raw: "string(minLength=3)", Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "value raw kept verbatim incl. spaces and unbalanced paren",
			raw:  "@type=a b c(d",
			want: envspec.Decorator{Name: "type", Kind: envspec.DecoratorValue, Raw: "a b c(d", Position: envspec.Position{Line: 1, Column: 1}},
		},
		// Call form: `@name(args)` — Raw = args up to the last `)`.
		{
			name: "call",
			raw:  "@docs(url)",
			want: envspec.Decorator{Name: "docs", Kind: envspec.DecoratorCall, Raw: "url", Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "call with empty args",
			raw:  "@docs()",
			want: envspec.Decorator{Name: "docs", Kind: envspec.DecoratorCall, Raw: "", Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "call with nested parens",
			raw:  "@docs(a(b),c)",
			want: envspec.Decorator{Name: "docs", Kind: envspec.DecoratorCall, Raw: "a(b),c", Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "call with paren inside quotes",
			raw:  `@docs("a)b")`,
			want: envspec.Decorator{Name: "docs", Kind: envspec.DecoratorCall, Raw: `"a)b"`, Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "call args kept verbatim",
			raw:  "@docs( url )",
			want: envspec.Decorator{Name: "docs", Kind: envspec.DecoratorCall, Raw: " url ", Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "call with trailing content ignored",
			raw:  "@docs(url) trailing",
			want: envspec.Decorator{Name: "docs", Kind: envspec.DecoratorCall, Raw: "url", Position: envspec.Position{Line: 1, Column: 1}},
		},
		// Permissive names: the parser scans until `=`, `(`, whitespace
		// or end; strict validation is ValidateDecoratorName.
		{
			name: "permissive name with hyphen",
			raw:  "@my-name",
			want: envspec.Decorator{Name: "my-name", Kind: envspec.DecoratorBare, Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "permissive name starting with digit",
			raw:  "@123",
			want: envspec.Decorator{Name: "123", Kind: envspec.DecoratorBare, Position: envspec.Position{Line: 1, Column: 1}},
		},
		{
			name: "permissive value name with hyphen",
			raw:  "@my-name=x",
			want: envspec.Decorator{Name: "my-name", Kind: envspec.DecoratorValue, Raw: "x", Position: envspec.Position{Line: 1, Column: 1}},
		},
		// Errors: missing `@` and unbalanced `(`.
		{
			name:    "empty content",
			raw:     "",
			wantErr: true,
			errLine: 1,
			errCol:  1,
		},
		{
			name:    "missing at-sign",
			raw:     "docs",
			wantErr: true,
			errLine: 1,
			errCol:  1,
		},
		{
			name:    "unbalanced paren in call",
			raw:     "@docs(url",
			wantErr: true,
			errLine: 1,
			errCol:  6, // column of the `(`
		},
		{
			name:    "unbalanced paren with empty args",
			raw:     "@docs(",
			wantErr: true,
			errLine: 1,
			errCol:  6,
		},
		{
			name:    "unbalanced paren position after leading space",
			raw:     "  @docs(",
			wantErr: true,
			errLine: 1,
			errCol:  8, // `(` sits at column 8 of the raw content
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := envspec.ParseDecorator(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseDecorator(%q) = %#v, want error", tc.raw, got)
				}
				var perr *envspec.ParseError
				if !errors.As(err, &perr) {
					t.Fatalf("ParseDecorator(%q) error is %T, want *envspec.ParseError", tc.raw, err)
				}
				if perr.Line != tc.errLine || perr.Column != tc.errCol {
					t.Errorf("ParseDecorator(%q) error position = line %d col %d, want line %d col %d",
						tc.raw, perr.Line, perr.Column, tc.errLine, tc.errCol)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseDecorator(%q): unexpected error: %v", tc.raw, err)
			}
			if *got != tc.want {
				t.Errorf("ParseDecorator(%q) = %#v, want %#v", tc.raw, *got, tc.want)
			}
		})
	}
}

func TestValidateDecoratorName(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"simple", "docs", true},
		{"single letter", "A", true},
		{"digits allowed after first", "x9", true},
		{"underscore allowed", "a_b", true},
		{"underscore in middle", "my_decorator_2", true},
		{"empty rejected", "", false},
		{"leading underscore rejected", "_x", false},
		{"underscore alone rejected", "_", false},
		{"leading digit rejected", "9x", false},
		{"hyphen rejected", "my-name", false},
		{"space rejected", "a b", false},
		{"at-sign rejected", "@foo", false},
		{"dot rejected", "foo.bar", false},
		{"non-ascii rejected", "dör", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := envspec.ValidateDecoratorName(tc.in); got != tc.want {
				t.Errorf("ValidateDecoratorName(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseDecoratorBinding(t *testing.T) {
	tests := []struct {
		name  string
		src   string
		check func(t *testing.T, f *envspec.File)
	}{
		{
			name: "item decorators from pre-comments in order, plain comments skipped",
			src:  "# plain note\n# @docs(api)\n# @type=string\nFOO=bar\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[1].(*envspec.ConfigItem)
				if len(item.Decorators) != 2 {
					t.Fatalf("got %d decorators, want 2", len(item.Decorators))
				}
				wantDocs := envspec.Decorator{Name: "docs", Kind: envspec.DecoratorCall, Raw: "api", Position: envspec.Position{Line: 2, Column: 3, Offset: 15}}
				wantType := envspec.Decorator{Name: "type", Kind: envspec.DecoratorValue, Raw: "string", Position: envspec.Position{Line: 3, Column: 3, Offset: 28}}
				if *item.Decorators[0] != wantDocs {
					t.Errorf("decorator[0] = %#v, want %#v", *item.Decorators[0], wantDocs)
				}
				if *item.Decorators[1] != wantType {
					t.Errorf("decorator[1] = %#v, want %#v", *item.Decorators[1], wantType)
				}
				if len(item.PreComments) != 3 {
					t.Errorf("got %d pre-comments, want 3", len(item.PreComments))
				}
			},
		},
		{
			name: "multiple @docs lines accumulate into multiple nodes",
			src:  "# @docs(one)\n# @docs(two)\nFOO=bar\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[1].(*envspec.ConfigItem)
				if len(item.Decorators) != 2 {
					t.Fatalf("got %d decorators, want 2", len(item.Decorators))
				}
				if item.Decorators[0].Name != "docs" || item.Decorators[0].Raw != "one" {
					t.Errorf("decorator[0] = %#v", *item.Decorators[0])
				}
				if item.Decorators[1].Name != "docs" || item.Decorators[1].Raw != "two" {
					t.Errorf("decorator[1] = %#v", *item.Decorators[1])
				}
				if item.Decorators[0] == item.Decorators[1] {
					t.Error("decorators share one node, want distinct nodes")
				}
			},
		},
		{
			name: "leading-space raw is trimmed before parsing",
			src:  "#  @docs(x)\nFOO=bar\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[1].(*envspec.ConfigItem)
				if len(item.Decorators) != 1 {
					t.Fatalf("got %d decorators, want 1", len(item.Decorators))
				}
				want := envspec.Decorator{Name: "docs", Kind: envspec.DecoratorCall, Raw: "x", Position: envspec.Position{Line: 1, Column: 4, Offset: 3}}
				if *item.Decorators[0] != want {
					t.Errorf("decorator = %#v, want %#v", *item.Decorators[0], want)
				}
			},
		},
		{
			name: "plain comments only yield no decorators",
			src:  "# just a comment\n# another one\nFOO=bar\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[1].(*envspec.ConfigItem)
				if item.Decorators != nil {
					t.Errorf("got decorators %#v, want nil", item.Decorators)
				}
				if f.RootDecorators != nil {
					t.Errorf("got root decorators %#v, want nil", f.RootDecorators)
				}
			},
		},
		{
			name: "header decorators become root decorators",
			src:  "# @docs(header)\n# @sensitive\n\nFOO=bar\n",
			check: func(t *testing.T, f *envspec.File) {
				if len(f.RootDecorators) != 2 {
					t.Fatalf("got %d root decorators, want 2", len(f.RootDecorators))
				}
				wantDocs := envspec.Decorator{Name: "docs", Kind: envspec.DecoratorCall, Raw: "header", Position: envspec.Position{Line: 1, Column: 3, Offset: 2}}
				wantSens := envspec.Decorator{Name: "sensitive", Kind: envspec.DecoratorBare, Position: envspec.Position{Line: 2, Column: 3, Offset: 18}}
				if *f.RootDecorators[0] != wantDocs {
					t.Errorf("root[0] = %#v, want %#v", *f.RootDecorators[0], wantDocs)
				}
				if *f.RootDecorators[1] != wantSens {
					t.Errorf("root[1] = %#v, want %#v", *f.RootDecorators[1], wantSens)
				}
				item := f.Nodes[2].(*envspec.ConfigItem)
				if item.Decorators != nil || item.PreComments != nil {
					t.Errorf("item got decorators %#v / pre-comments %#v, want nil", item.Decorators, item.PreComments)
				}
			},
		},
		{
			name: "first item pre-comments are item decorators, not root",
			src:  "# @docs(item)\nFOO=bar\n",
			check: func(t *testing.T, f *envspec.File) {
				if f.RootDecorators != nil {
					t.Errorf("got root decorators %#v, want nil", f.RootDecorators)
				}
				item := f.Nodes[1].(*envspec.ConfigItem)
				if len(item.Decorators) != 1 || item.Decorators[0].Name != "docs" {
					t.Errorf("item decorators = %#v", item.Decorators)
				}
			},
		},
		{
			name: "unbound decorator block behind the first item stays a comment",
			src:  "FOO=bar\n\n# @docs(standalone)\n",
			check: func(t *testing.T, f *envspec.File) {
				if f.RootDecorators != nil {
					t.Errorf("got root decorators %#v, want nil", f.RootDecorators)
				}
				found := false
				for _, n := range f.Nodes {
					block, ok := n.(*envspec.CommentBlock)
					if !ok {
						continue
					}
					for _, c := range block.Comments {
						if c.Kind == envspec.CommentDecorator {
							found = true
						}
					}
				}
				if !found {
					t.Error("decorator comment node not found in Nodes")
				}
			},
		},
		{
			name: "leading-space raw in header is trimmed",
			src:  "#  @docs(r)\n\nFOO=bar\n",
			check: func(t *testing.T, f *envspec.File) {
				if len(f.RootDecorators) != 1 {
					t.Fatalf("got %d root decorators, want 1", len(f.RootDecorators))
				}
				want := envspec.Decorator{Name: "docs", Kind: envspec.DecoratorCall, Raw: "r", Position: envspec.Position{Line: 1, Column: 4, Offset: 3}}
				if *f.RootDecorators[0] != want {
					t.Errorf("root[0] = %#v, want %#v", *f.RootDecorators[0], want)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, err := envspec.Parse(tc.src)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			tc.check(t, f)
		})
	}
}

func TestParseDecoratorUnbalancedInDocument(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		wantErr string // substring of the error message
		errLine int
	}{
		{
			name:    "unbalanced paren on item pre-comment",
			src:     "# @docs(oops\nFOO=bar\n",
			wantErr: "unbalanced '('",
			errLine: 1,
		},
		{
			name:    "unbalanced paren in header root block",
			src:     "# @docs(oops\n\nFOO=bar\n",
			wantErr: "unbalanced '('",
			errLine: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := envspec.Parse(tc.src)
			if err == nil {
				t.Fatal("Parse succeeded, want error")
			}
			var perr *envspec.ParseError
			if !errors.As(err, &perr) {
				t.Fatalf("error is %T, want *envspec.ParseError", err)
			}
			if !strings.Contains(perr.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", perr.Error(), tc.wantErr)
			}
			if perr.Line != tc.errLine {
				t.Errorf("error line = %d, want %d", perr.Line, tc.errLine)
			}
		})
	}
}

package envspec_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
)

func TestParseNodeKindsGolden(t *testing.T) {
	// Golden test: one document containing every node kind.
	src := "# header comment\n" +
		"# @type=string\n" +
		"\n" +
		"# --- divider ---\n" +
		"# desc of FOO\n" +
		"FOO=bar # post\n" +
		"\n"

	want := &envspec.File{
		Header: []envspec.Node{
			&envspec.CommentBlock{
				Comments: []*envspec.Comment{
					{Raw: " header comment", Position: envspec.Position{Line: 1, Column: 1, Offset: 0}},
					{Kind: envspec.CommentDecorator, Raw: " @type=string", Position: envspec.Position{Line: 2, Column: 1, Offset: 17}},
				},
				Position: envspec.Position{Line: 1, Column: 1, Offset: 0},
			},
			&envspec.BlankLine{Position: envspec.Position{Line: 3, Column: 1, Offset: 32}}, &envspec.Divider{Raw: " --- divider ---", Position: envspec.Position{Line: 4, Column: 1, Offset: 33}},
			&envspec.CommentBlock{
				Comments: []*envspec.Comment{
					{Raw: " desc of FOO", Position: envspec.Position{Line: 5, Column: 1, Offset: 51}},
				},
				Position: envspec.Position{Line: 5, Column: 1, Offset: 51},
			},
		},
		Nodes: nil, // filled below
	}

	got, err := envspec.Parse(src)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	desc := &envspec.Comment{Raw: " desc of FOO", Position: envspec.Position{Line: 5, Column: 1, Offset: 51}}
	wantItem := &envspec.ConfigItem{
		Key:         "FOO",
		Value:       "bar",
		PreComments: []*envspec.Comment{desc},
		PostComment: &envspec.Comment{Raw: " post", Position: envspec.Position{Line: 6, Column: 9, Offset: 73}},
		Position:    envspec.Position{Line: 6, Column: 1, Offset: 65},
	}
	want.Nodes = append(want.Header, wantItem,
		&envspec.BlankLine{Position: envspec.Position{Line: 7, Column: 1, Offset: 80}})

	if !equalFiles(got, want) {
		t.Errorf("golden mismatch:\ngot  %#v\nwant %#v", got, want)
	}
}

func TestParseRules(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		wantErr bool
		check   func(t *testing.T, f *envspec.File)
	}{
		{
			name:    "strict key rejected",
			src:     "FOO-BAR=1\n",
			wantErr: true,
		},
		{
			name:    "key error position",
			src:     "  9FOO=1\n",
			wantErr: true,
		},
		{
			name:    "missing equals",
			src:     "FOO bar\n",
			wantErr: true,
		},
		{
			name: "indented comment and item allowed",
			src:  "  # indented comment\n  FOO=bar\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[1].(*envspec.ConfigItem)
				if len(item.PreComments) != 1 || item.PreComments[0].Raw != " indented comment" {
					t.Errorf("precomments = %#v", item.PreComments)
				}
			},
		},
		{
			name: "divider dashes and equals",
			src:  "# ---\n# === end\n",
			check: func(t *testing.T, f *envspec.File) {
				if _, ok := f.Nodes[0].(*envspec.Divider); !ok {
					t.Errorf("node 0 = %T, want Divider", f.Nodes[0])
				}
				if _, ok := f.Nodes[1].(*envspec.Divider); !ok {
					t.Errorf("node 1 = %T, want Divider", f.Nodes[1])
				}
			},
		},
		{
			name: "export prefix discarded",
			src:  "export FOO=bar\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[0].(*envspec.ConfigItem)
				if item.Key != "FOO" || item.Value != "bar" {
					t.Errorf("item = %#v", item)
				}
				if item.Position.Column != 8 {
					t.Errorf("key column = %d, want 8", item.Position.Column)
				}
			},
		},
		{
			// Regression (bug 1): PostComment position must include the
			// `export ` prefix length.
			name: "post comment position with export prefix",
			src:  "  export FOO=bar # c\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[0].(*envspec.ConfigItem)
				if item.PostComment == nil {
					t.Fatalf("PostComment = nil, want %q at offset 17", " c")
				}
				if item.PostComment.Raw != " c" {
					t.Errorf("post raw = %q, want %q", item.PostComment.Raw, " c")
				}
				want := envspec.Position{Line: 1, Column: 18, Offset: 17}
				if item.PostComment.Position != want {
					t.Errorf("post position = %#v, want %#v", item.PostComment.Position, want)
				}
			},
		},
		{
			// Regression (bug 2): \' is an escape in single-quoted
			// values too (spec §4.3, all quote styles), so the trailing
			// `# c` must still be detected as a post comment.
			name: "escaped quote in single-quoted value",
			src:  `KEY='it\'s' # c` + "\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[0].(*envspec.ConfigItem)
				if item.Value != `'it\'s'` {
					t.Errorf("value = %q, want %q", item.Value, `'it\'s'`)
				}
				if item.PostComment == nil || item.PostComment.Raw != " c" {
					t.Fatalf("post = %#v, want raw %q", item.PostComment, " c")
				}
				want := envspec.Position{Line: 1, Column: 13, Offset: 12}
				if item.PostComment.Position != want {
					t.Errorf("post position = %#v, want %#v", item.PostComment.Position, want)
				}
			},
		},
		{
			name: "header spans blank lines and dividers",
			src:  "# a\n\n# ---\n# b\nFOO=1\n",
			check: func(t *testing.T, f *envspec.File) {
				if len(f.Header) != 4 {
					t.Fatalf("header len = %d, want 4: %#v", len(f.Header), f.Header)
				}
				if len(f.Nodes) != 5 {
					t.Fatalf("nodes len = %d, want 5", len(f.Nodes))
				}
			},
		},
		{
			name: "blank line breaks binding",
			src:  "# desc\n\nFOO=1\n",
			check: func(t *testing.T, f *envspec.File) {
				block := f.Nodes[0].(*envspec.CommentBlock)
				if len(block.Comments) != 1 {
					t.Errorf("block = %#v", block)
				}
				item := f.Nodes[2].(*envspec.ConfigItem)
				if len(item.PreComments) != 0 {
					t.Errorf("precomments = %#v", item.PreComments)
				}
			},
		},
		{
			name: "divider breaks binding",
			src:  "# desc\n# ---\nFOO=1\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[2].(*envspec.ConfigItem)
				if len(item.PreComments) != 0 {
					t.Errorf("precomments = %#v", item.PreComments)
				}
			},
		},
		{
			name: "commented-out item flagged, not a description",
			src:  "# OLD_KEY=old\nFOO=1\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[1].(*envspec.ConfigItem)
				if len(item.PreComments) != 1 || !item.PreComments[0].CommentedItem {
					t.Errorf("precomments = %#v", item.PreComments)
				}
			},
		},
		{
			name: "post comment with quoted hash",
			src:  `FOO="a # b" # real post` + "\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[0].(*envspec.ConfigItem)
				if item.Value != `"a # b"` {
					t.Errorf("value = %q", item.Value)
				}
				if item.PostComment == nil || item.PostComment.Raw != " real post" {
					t.Errorf("post = %#v", item.PostComment)
				}
			},
		},
		{
			name: "crlf input",
			src:  "# c\r\nFOO=bar\r\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[1].(*envspec.ConfigItem)
				if item.Key != "FOO" || item.Value != "bar" {
					t.Errorf("item = %#v", item)
				}
				if item.Position.Line != 2 || item.Position.Offset != 5 {
					t.Errorf("pos = %#v", item.Position)
				}
			},
		},
		{
			name: "empty value",
			src:  "FOO=\n",
			check: func(t *testing.T, f *envspec.File) {
				item := f.Nodes[0].(*envspec.ConfigItem)
				if item.Value != "" {
					t.Errorf("value = %q", item.Value)
				}
			},
		},
		{
			name: "empty document",
			src:  "",
			check: func(t *testing.T, f *envspec.File) {
				if len(f.Nodes) != 0 {
					t.Errorf("nodes = %#v", f.Nodes)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := envspec.Parse(tt.src)
			if tt.wantErr {
				if _, ok := errors.AsType[*envspec.ParseError](err); !ok {
					t.Fatalf("Parse error = %v, want *ParseError", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			tt.check(t, f)
		})
	}
}

func TestParseErrorPositions(t *testing.T) {
	tests := []struct {
		name         string
		src          string
		wantLine     int
		wantColumn   int
		wantOffset   int
		wantContains string
	}{
		{name: "invalid key lf", src: "FOO=1\n9BAD=2\n", wantLine: 2, wantColumn: 1, wantOffset: 6, wantContains: "expected KEY=value"},
		{name: "invalid key crlf", src: "FOO=1\r\n9BAD=2\r\n", wantLine: 2, wantColumn: 1, wantOffset: 7, wantContains: "expected KEY=value"},
		{name: "missing equals column", src: "FOO 1\n", wantLine: 1, wantColumn: 4, wantOffset: 3, wantContains: "expected '='"},
		{name: "garbage line", src: "OK=1\n$weird\n", wantLine: 2, wantColumn: 1, wantOffset: 5, wantContains: "expected KEY=value"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := envspec.Parse(tt.src)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var pe *envspec.ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("error type %T, want *ParseError", err)
			}
			if pe.Line != tt.wantLine || pe.Column != tt.wantColumn || pe.Offset != tt.wantOffset {
				t.Errorf("pos = (%d,%d,%d), want (%d,%d,%d)", pe.Line, pe.Column, pe.Offset, tt.wantLine, tt.wantColumn, tt.wantOffset)
			}
			if !strings.Contains(pe.Message, tt.wantContains) {
				t.Errorf("message = %q, want substring %q", pe.Message, tt.wantContains)
			}
		})
	}
}

// equalFiles compares two parsed files structurally (positions included).
func equalFiles(got, want *envspec.File) bool {
	return equalNodes(got.Header, want.Header) && equalNodes(got.Nodes, want.Nodes)
}

func equalNodes(got, want []envspec.Node) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if !equalNode(got[i], want[i]) {
			return false
		}
	}
	return true
}

func equalNode(got, want envspec.Node) bool {
	switch w := want.(type) {
	case *envspec.CommentBlock:
		g, ok := got.(*envspec.CommentBlock)
		return ok && g.Position == w.Position && equalComments(g.Comments, w.Comments)
	case *envspec.Divider:
		g, ok := got.(*envspec.Divider)
		return ok && g.Position == w.Position && g.Raw == w.Raw
	case *envspec.BlankLine:
		g, ok := got.(*envspec.BlankLine)
		return ok && g.Position == w.Position
	case *envspec.ConfigItem:
		g, ok := got.(*envspec.ConfigItem)
		if !ok || g.Position != w.Position || g.Key != w.Key || g.Value != w.Value {
			return false
		}
		if !equalComments(g.PreComments, w.PreComments) {
			return false
		}
		if (g.PostComment == nil) != (w.PostComment == nil) {
			return false
		}
		return g.PostComment == nil || equalComment(g.PostComment, w.PostComment)
	default:
		return false
	}
}

func equalComments(got, want []*envspec.Comment) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if !equalComment(got[i], want[i]) {
			return false
		}
	}
	return true
}

func equalComment(got, want *envspec.Comment) bool {
	return got != nil && want != nil && got.Kind == want.Kind &&
		got.Raw == want.Raw && got.Position == want.Position &&
		got.CommentedItem == want.CommentedItem
}

func TestParseMultilineGolden(t *testing.T) {
	// Golden test for the triple-quote forms (WP E1S2): both `"""…"""`
	// and ``` ```…``` ``` multi-line, a single-line triple with a
	// post comment, and a regular item afterwards.
	src := "A=\"\"\"\nfirst\nsecond\"\"\"\n" +
		"B=```\ncode\n```\n" +
		"C=\"\"\"single-line\"\"\" # post\n" +
		"D=tail\n"

	want := &envspec.File{Nodes: []envspec.Node{
		&envspec.ConfigItem{Key: "A", Value: "\"\"\"\nfirst\nsecond\"\"\"",
			Position: envspec.Position{Line: 1, Column: 1, Offset: 0}},
		&envspec.ConfigItem{Key: "B", Value: "```\ncode\n```",
			Position: envspec.Position{Line: 4, Column: 1, Offset: 22}},
		&envspec.ConfigItem{Key: "C", Value: "\"\"\"single-line\"\"\"",
			PostComment: &envspec.Comment{Raw: " post", Position: envspec.Position{Line: 7, Column: 21, Offset: 57}},
			Position:    envspec.Position{Line: 7, Column: 1, Offset: 37}},
		&envspec.ConfigItem{Key: "D", Value: "tail",
			Position: envspec.Position{Line: 8, Column: 1, Offset: 64}},
	}}

	got, err := envspec.Parse(src)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !equalFiles(got, want) {
		t.Errorf("golden mismatch:\ngot  %#v\nwant %#v", got, want)
	}
}

func TestParseMultiline(t *testing.T) {
	tests := []struct {
		name  string
		src   string
		check func(t *testing.T, f *envspec.File)
	}{
		{
			name: "hash in triple content is content",
			src:  "A=\"\"\"\n# not a comment\n\"\"\"\nB=1\n",
			check: func(t *testing.T, f *envspec.File) {
				if len(f.Nodes) != 2 {
					t.Fatalf("nodes = %d, want 2", len(f.Nodes))
				}
				a := f.Nodes[0].(*envspec.ConfigItem)
				if a.Value != "\"\"\"\n# not a comment\n\"\"\"" {
					t.Errorf("A value = %q", a.Value)
				}
				if a.PostComment != nil {
					t.Errorf("A post comment = %#v, want nil", a.PostComment)
				}
				b := f.Nodes[1].(*envspec.ConfigItem)
				if b.Key != "B" || b.Value != "1" {
					t.Errorf("B = %#v", b)
				}
			},
		},
		{
			name: "blank line inside triple is content",
			src:  "A=\"\"\"\n\n\"\"\"\n",
			check: func(t *testing.T, f *envspec.File) {
				if len(f.Nodes) != 1 {
					t.Fatalf("nodes = %d, want 1", len(f.Nodes))
				}
				a := f.Nodes[0].(*envspec.ConfigItem)
				if a.Value != "\"\"\"\n\n\"\"\"" {
					t.Errorf("A value = %q", a.Value)
				}
			},
		},
		{
			// First-occurrence rule: the closing triple may sit anywhere
			// in a line; everything before it (indentation included) is
			// content.
			name: "indented triple closer keeps indentation as content",
			src:  "A=\"\"\"\nx\n  \"\"\"\n",
			check: func(t *testing.T, f *envspec.File) {
				a := f.Nodes[0].(*envspec.ConfigItem)
				if a.Value != "\"\"\"\nx\n  \"\"\"" {
					t.Errorf("A value = %q", a.Value)
				}
			},
		},
		{
			name: "triple content CRLF normalized to LF",
			src:  "A=\"\"\"\nx\r\ny\"\"\"\n",
			check: func(t *testing.T, f *envspec.File) {
				a := f.Nodes[0].(*envspec.ConfigItem)
				if a.Value != "\"\"\"\nx\ny\"\"\"" {
					t.Errorf("A value = %q", a.Value)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := envspec.Parse(tt.src)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			tt.check(t, f)
		})
	}
}

func TestParseQuoteAndMultilineErrors(t *testing.T) {
	tests := []struct {
		name         string
		src          string
		wantLine     int
		wantColumn   int
		wantOffset   int
		wantContains string
	}{
		{name: "unterminated double triple", src: "A=\"\"\"\nabc\n",
			wantLine: 1, wantColumn: 3, wantOffset: 2, wantContains: "unterminated triple-quoted value"},
		{name: "unterminated backtick triple", src: "A=```\n",
			wantLine: 1, wantColumn: 3, wantOffset: 2, wantContains: "unterminated triple-quoted value"},
		{name: "unterminated triple at EOF", src: "A=\"\"\"\nabc",
			wantLine: 1, wantColumn: 3, wantOffset: 2, wantContains: "unterminated triple-quoted value"},
		{name: "unterminated double quote", src: "FOO=\"abc\n",
			wantLine: 1, wantColumn: 5, wantOffset: 4, wantContains: "unterminated quoted value"},
		{name: "unterminated single quote crlf", src: "FOO='abc\r\n",
			wantLine: 1, wantColumn: 5, wantOffset: 4, wantContains: "unterminated quoted value"},
		{name: "unterminated quote with hash", src: "FOO=\"abc # c\n",
			wantLine: 1, wantColumn: 5, wantOffset: 4, wantContains: "unterminated quoted value"},
		{name: "escaped quote does not terminate", src: "FOO=\"a\\\"\n",
			wantLine: 1, wantColumn: 5, wantOffset: 4, wantContains: "unterminated quoted value"},
		{name: "content after closing triple", src: "A=\"\"\"x\"\"\" junk\n",
			wantLine: 1, wantColumn: 11, wantOffset: 10, wantContains: "unexpected content after closing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := envspec.Parse(tt.src)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var pe *envspec.ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("error type %T, want *ParseError", err)
			}
			if pe.Line != tt.wantLine || pe.Column != tt.wantColumn || pe.Offset != tt.wantOffset {
				t.Errorf("pos = (%d,%d,%d), want (%d,%d,%d)", pe.Line, pe.Column, pe.Offset, tt.wantLine, tt.wantColumn, tt.wantOffset)
			}
			if !strings.Contains(pe.Message, tt.wantContains) {
				t.Errorf("message = %q, want substring %q", pe.Message, tt.wantContains)
			}
		})
	}
}

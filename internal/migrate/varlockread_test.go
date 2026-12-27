package migrate

import (
	"errors"
	"strings"
	"testing"
)

// TestParseVarlock covers the dedicated fallback reader: the varlock
// syntax the golock grammar cannot express, plus the structural rules
// it mirrors (functional analysis §4.1).
func TestParseVarlock(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		src  string
		// wantItems: key → raw value of every ConfigItem.
		wantItems map[string]string
		// wantErr: substring of the expected parse error ("" = no error).
		wantErr string
		// wantRootDecorators: expected root decorator names.
		wantRootDecorators []string
		// wantHeaderNodes: expected node count of the header.
		wantHeaderNodes int
	}{
		{
			name:      "permissive key with dot and dash",
			src:       "MY.KEY=x\nMY-KEY=y\n",
			wantItems: map[string]string{"MY.KEY": "x", "MY-KEY": "y"},
		},
		{
			name:      "multi-line double-quoted value",
			src:       "CERT=\"line1\nline2\"\nAFTER=1\n",
			wantItems: map[string]string{"CERT": "\"line1\nline2\"", "AFTER": "1"},
		},
		{
			name:      "multi-line single-quoted value",
			src:       "KEY='a\nb'\n",
			wantItems: map[string]string{"KEY": "'a\nb'"},
		},
		{
			name:      "multi-line backtick value",
			src:       "KEY=`a\nb`\n",
			wantItems: map[string]string{"KEY": "`a\nb`"},
		},
		{
			name:      "escaped quote inside multi-line value",
			src:       "KEY=\"a\\\"\nb\"\n",
			wantItems: map[string]string{"KEY": "\"a\\\"\nb\""},
		},
		{
			name:      "export prefix tolerated",
			src:       "export KEY=value\n",
			wantItems: map[string]string{"KEY": "value"},
		},
		{
			name:      "indented items and comments accepted",
			src:       "  # comment\n  KEY=value\n",
			wantItems: map[string]string{"KEY": "value"},
		},
		{
			name:      "CRLF normalized",
			src:       "A=1\r\nB=2\r\n",
			wantItems: map[string]string{"A": "1", "B": "2"},
		},
		{
			name:            "divider and blank line structure",
			src:             "# header\n\n# ---\n\nA=1\n\n# tail\n",
			wantItems:       map[string]string{"A": "1"},
			wantHeaderNodes: 4, // header comment, blank, divider, blank
		},
		{
			name:               "root decorators in the header",
			src:                "# @currentEnv=$VARLOCK_ENV\n\nA=1\n",
			wantItems:          map[string]string{"A": "1"},
			wantRootDecorators: []string{"currentEnv"},
		},
		{
			name:      "triple-quoted value",
			src:       "KEY=\"\"\"a\nb\"\"\"\n",
			wantItems: map[string]string{"KEY": "\"\"\"a\nb\"\"\""},
		},
		{
			name:      "bracket literal value",
			src:       "KEY=[1,\n2]\n",
			wantItems: map[string]string{"KEY": "[1,\n2]"},
		},
		{
			name:      "post comment",
			src:       "KEY=value # note\n",
			wantItems: map[string]string{"KEY": "value"},
		},
		{
			name:      "commented-out item flagged",
			src:       "# MY-KEY=value\nA=1\n",
			wantItems: map[string]string{"A": "1"},
		},
		{
			name:    "unterminated multi-line quote",
			src:     "KEY=\"abc\n",
			wantErr: "unterminated quoted value",
		},
		{
			name:    "unterminated triple quote",
			src:     "KEY=\"\"\"abc\n",
			wantErr: "unterminated triple-quoted value",
		},
		{
			name:    "missing equals",
			src:     "KEY value\n",
			wantErr: "expected '=' after key",
		},
		{
			name:    "decorator call without closing paren",
			src:     "# @tag(abc\nA=1\n",
			wantErr: "unbalanced",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			file, err := parseVarlock(tt.src)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("parseVarlock(%q) = no error, want %q", tt.src, tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("parseVarlock(%q) error = %q, want it to contain %q", tt.src, err.Error(), tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseVarlock(%q): unexpected error %v", tt.src, err)
			}
			got := map[string]string{}
			for _, it := range items(file) {
				got[it.Key] = it.Value
			}
			if len(got) != len(tt.wantItems) {
				t.Errorf("items = %v, want %v", got, tt.wantItems)
			}
			for key, want := range tt.wantItems {
				if got[key] != want {
					t.Errorf("item %q = %q, want %q", key, got[key], want)
				}
			}
			if len(tt.wantRootDecorators) > 0 {
				var names []string
				for _, d := range file.RootDecorators {
					names = append(names, d.Name)
				}
				if strings.Join(names, ",") != strings.Join(tt.wantRootDecorators, ",") {
					t.Errorf("root decorators = %v, want %v", names, tt.wantRootDecorators)
				}
			}
			if tt.wantHeaderNodes > 0 && len(file.Header) != tt.wantHeaderNodes {
				t.Errorf("header nodes = %d, want %d", len(file.Header), tt.wantHeaderNodes)
			}
		})
	}
}

// TestParseProjectFileReaderChoice pins the parser strategy: input the
// golock grammar parses goes through envspec; input only the varlock
// reader can handle goes through the fallback — and errors from both
// readers surface as *SyntaxError with the file name.
func TestParseProjectFileReaderChoice(t *testing.T) {
	t.Parallel()
	// Golock-grammar input: parsed by envspec (strict keys accepted).
	file, err := parseProjectFile(".env", []byte("KEY=value\n"))
	if err != nil {
		t.Fatalf("parseProjectFile golock input: %v", err)
	}
	if len(items(file)) != 1 {
		t.Errorf("items = %d, want 1", len(items(file)))
	}
	// Varlock-only input: the fallback reader takes over.
	file, err = parseProjectFile(".env", []byte("MY.KEY=value\n"))
	if err != nil {
		t.Fatalf("parseProjectFile varlock input: %v", err)
	}
	if got := items(file)[0].Key; got != "MY.KEY" {
		t.Errorf("key = %q, want MY.KEY (fallback reader)", got)
	}
	// Both readers failing: a *SyntaxError with file:line.
	_, err = parseProjectFile(".env", []byte("KEY=\"unterminated\n"))
	var synErr *SyntaxError
	if !errors.As(err, &synErr) {
		t.Fatalf("error = %v (%T), want *SyntaxError", err, err)
	}
	if synErr.File != ".env" || synErr.Line != 1 {
		t.Errorf("SyntaxError = %+v, want .env:1", synErr)
	}
}

// TestParseVarlockPositions checks that reader positions map onto the
// original text (the file:line reports depend on them).
func TestParseVarlockPositions(t *testing.T) {
	t.Parallel()
	src := "# header\n\nKEY=value # note\n"
	file, err := parseVarlock(src)
	if err != nil {
		t.Fatalf("parseVarlock: %v", err)
	}
	it := items(file)[0]
	if it.Position.Line != 3 || it.Position.Column != 1 {
		t.Errorf("item position = %+v, want line 3 column 1", it.Position)
	}
	if it.PostComment == nil || it.PostComment.Position.Line != 3 {
		t.Errorf("post comment position = %+v, want line 3", it.PostComment)
	}
	// A CRLF file keeps original offsets.
	file, err = parseVarlock("A=1\r\nB=2\r\n")
	if err != nil {
		t.Fatalf("parseVarlock CRLF: %v", err)
	}
	itemB := items(file)[1]
	if itemB.Position.Line != 2 {
		t.Errorf("item B line = %d, want 2", itemB.Position.Line)
	}
	if want := len("A=1\r\n"); itemB.Position.Offset != want {
		t.Errorf("item B offset = %d, want %d", itemB.Position.Offset, want)
	}
}

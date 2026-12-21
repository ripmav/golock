package resolve

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyEditsPreservesStructure(t *testing.T) {
	tests := []struct {
		name    string
		content string
		edits   []pendingEdit
		want    string
	}{
		{
			name:    "plain value",
			content: "KEY=old\n",
			edits:   []pendingEdit{{key: "KEY", oldValue: "old", newValue: "new"}},
			want:    "KEY=new\n",
		},
		{
			name:    "post-comment preserved",
			content: "KEY=old # keep me\n",
			edits:   []pendingEdit{{key: "KEY", oldValue: "old", newValue: "new"}},
			want:    "KEY=new # keep me\n",
		},
		{
			name:    "hash inside quotes is not a post-comment",
			content: `KEY=go"lo#ck" old # tail` + "\n",
			edits:   []pendingEdit{{key: "KEY", oldValue: `go"lo#ck" old`, newValue: "new"}},
			want:    `KEY=new # tail` + "\n",
		},
		{
			name:    "export prefix and indent preserved",
			content: "  export KEY=old\n",
			edits:   []pendingEdit{{key: "KEY", oldValue: "old", newValue: "new"}},
			want:    "  export KEY=new\n",
		},
		{
			name:    "decorators and comments untouched",
			content: "# @sensitive\n# note\nKEY=old\nOTHER=x\n",
			edits:   []pendingEdit{{key: "KEY", oldValue: "old", newValue: "new"}},
			want:    "# @sensitive\n# note\nKEY=new\nOTHER=x\n",
		},
		{
			name:    "crlf endings preserved",
			content: "KEY=old\r\nOTHER=x\r\n",
			edits:   []pendingEdit{{key: "KEY", oldValue: "old", newValue: "new"}},
			want:    "KEY=new\r\nOTHER=x\r\n",
		},
		{
			name:    "last line without newline",
			content: "KEY=old",
			edits:   []pendingEdit{{key: "KEY", oldValue: "old", newValue: "new"}},
			want:    "KEY=new",
		},
		{
			name:    "multiple edits one file",
			content: "A=old1\nB=old2\n",
			edits: []pendingEdit{
				{key: "A", oldValue: "old1", newValue: "new1"},
				{key: "B", oldValue: "old2", newValue: "new2"},
			},
			want: "A=new1\nB=new2\n",
		},
		{
			name:    "later duplicate line wins (parser merge)",
			content: "KEY=old\nKEY=old\n",
			edits:   []pendingEdit{{key: "KEY", oldValue: "old", newValue: "new"}},
			want:    "KEY=old\nKEY=new\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ".env")
			if err := os.WriteFile(path, []byte(tt.content), 0o644); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := applyEdits(path, tt.edits); err != nil {
				t.Fatalf("applyEdits: %v", err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestApplyEditsErrors(t *testing.T) {
	t.Run("missing value errors, file untouched", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), ".env")
		content := "KEY=other\n"
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		err := applyEdits(path, []pendingEdit{{key: "KEY", oldValue: "old", newValue: "new"}})
		if err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("expected not-found error, got %v", err)
		}
		got, _ := os.ReadFile(path)
		if string(got) != content {
			t.Errorf("file changed on error: %q", got)
		}
		assertNoTempFiles(t, filepath.Dir(path))
	})
	t.Run("wrong key errors", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), ".env")
		if err := os.WriteFile(path, []byte("KEY=old\n"), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		err := applyEdits(path, []pendingEdit{{key: "OTHER", oldValue: "old", newValue: "new"}})
		if err == nil {
			t.Fatal("expected error for wrong key")
		}
	})
}

func TestApplyEditsKeepsFileMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("KEY=old\n"), 0o640); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := applyEdits(path, []pendingEdit{{key: "KEY", oldValue: "old", newValue: "new"}}); err != nil {
		t.Fatalf("applyEdits: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %o, want 640", info.Mode().Perm())
	}
}

func TestScanItemLine(t *testing.T) {
	tests := []struct {
		line    string
		ok      bool
		key     string
		value   string
		post    string
		prefix  string
		comment string // not an item line
	}{
		{line: "KEY=val\n", ok: true, key: "KEY", value: "val", prefix: "KEY="},
		{line: "KEY=val # c\n", ok: true, key: "KEY", value: "val ", post: "# c", prefix: "KEY="},
		{line: "export KEY=val\n", ok: true, key: "KEY", value: "val", prefix: "export KEY="},
		{line: "  KEY=val\n", ok: true, key: "KEY", value: "val", prefix: "  KEY="},
		{line: "KEY=golock(\"a#b\")\n", ok: true, key: "KEY", value: `golock("a#b")`, prefix: "KEY="},
		{line: "# comment\n", ok: false},
		{line: "\n", ok: false},
		{line: "noequals\n", ok: false},
		{line: "9BAD=x\n", ok: false},
	}
	for _, tt := range tests {
		s, ok := scanItemLine(tt.line)
		if ok != tt.ok {
			t.Errorf("scanItemLine(%q) ok = %v, want %v", tt.line, ok, tt.ok)
			continue
		}
		if !tt.ok {
			continue
		}
		if s.key != tt.key || s.value != tt.value || s.post != tt.post || s.prefix != tt.prefix {
			t.Errorf("scanItemLine(%q) = %+v, want key=%q value=%q post=%q prefix=%q",
				tt.line, s, tt.key, tt.value, tt.post, tt.prefix)
		}
	}
}

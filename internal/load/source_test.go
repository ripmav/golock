package load

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewSource(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		dir := t.TempDir()
		src, err := NewSource(dir)
		if err != nil {
			t.Fatalf("NewSource(%q) error = %v", dir, err)
		}
		if src.Kind != KindDir {
			t.Errorf("Kind = %v, want dir", src.Kind)
		}
		if src.Path != dir {
			t.Errorf("Path = %q, want %q", src.Path, dir)
		}
	})

	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), ".env")
		if err := os.WriteFile(path, []byte("A=1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src, err := NewSource(path)
		if err != nil {
			t.Fatalf("NewSource(%q) error = %v", path, err)
		}
		if src.Kind != KindFile {
			t.Errorf("Kind = %v, want file", src.Kind)
		}
	})

	t.Run("missing path is an error", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "nope")
		_, err := NewSource(missing)
		if err == nil {
			t.Fatal("NewSource(missing) error = nil, want error")
		}
		if !strings.Contains(err.Error(), "does not exist") {
			t.Errorf("error = %v, want it to mention 'does not exist'", err)
		}
	})

	t.Run("empty path is an error", func(t *testing.T) {
		if _, err := NewSource(""); err == nil {
			t.Error("NewSource(\"\") error = nil, want error")
		}
	})
}

func TestSourceFilesDir(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".env", "A=1\n")
	write(".env.schema", "A=0\n")
	write(".env.local", "B=2\n")
	write(".env.development", "C=3\n")
	write(".env.sample", "D=4\n")
	// Non-matching entries must be skipped.
	write(".envrc", "nope\n")
	write("config.txt", "nope\n")
	if err := os.Mkdir(filepath.Join(dir, ".env.d"), 0o755); err != nil {
		t.Fatal(err)
	}

	src, err := NewSource(dir)
	if err != nil {
		t.Fatal(err)
	}
	files, err := src.Files()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, filepath.Base(f))
	}
	want := []string{".env", ".env.development", ".env.local", ".env.sample", ".env.schema"}
	if len(names) != len(want) {
		t.Fatalf("Files() = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] { // also checks sorted order
			t.Errorf("Files()[%d] = %q, want %q", i, names[i], want[i])
		}
	}
}

func TestSourceFilesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env.custom")
	if err := os.WriteFile(path, []byte("A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src, err := NewSource(path)
	if err != nil {
		t.Fatal(err)
	}
	files, err := src.Files()
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0] != path {
		t.Errorf("Files() = %v, want [%q]", files, path)
	}
}

func TestKindString(t *testing.T) {
	tests := []struct {
		kind Kind
		want string
	}{
		{KindDir, "dir"},
		{KindFile, "file"},
		{Kind(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.kind.String(); got != tt.want {
			t.Errorf("Kind(%d).String() = %q, want %q", tt.kind, got, tt.want)
		}
	}
}

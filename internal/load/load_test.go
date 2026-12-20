package load

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFile writes content to name inside dir and returns the full path.
func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDirBaseOrderAndPrecedence(t *testing.T) {
	dir := t.TempDir()
	schemaPath := writeFile(t, dir, ".env.schema", "SHARED=schema\nSCHEMA_ONLY=s\n")
	writeFile(t, dir, ".env", "SHARED=base\nBASE_ONLY=b\n")
	localPath := writeFile(t, dir, ".env.local", "SHARED=local\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", dir, err)
	}

	// Merge order: .env.schema → .env → .env.local (§5.2/§5.3 basis).
	wantFiles := []string{schemaPath, filepath.Join(dir, ".env"), localPath}
	if len(cfg.Files) != len(wantFiles) {
		t.Fatalf("cfg.Files = %v, want %v", cfg.Files, wantFiles)
	}
	for i := range wantFiles {
		if cfg.Files[i] != wantFiles[i] {
			t.Errorf("cfg.Files[%d] = %q, want %q", i, cfg.Files[i], wantFiles[i])
		}
	}

	// Precedence merge: later file wins per key.
	tests := []struct {
		key        string
		wantRaw    string
		wantSource string
	}{
		{"SHARED", "local", localPath},
		{"SCHEMA_ONLY", "s", schemaPath},
		{"BASE_ONLY", "b", filepath.Join(dir, ".env")},
	}
	for _, tt := range tests {
		item := cfg.Get(tt.key)
		if item == nil {
			t.Errorf("Get(%q) = nil, want item", tt.key)
			continue
		}
		if item.RawValue != tt.wantRaw {
			t.Errorf("Get(%q).RawValue = %q, want %q", tt.key, item.RawValue, tt.wantRaw)
		}
		if item.Source != tt.wantSource {
			t.Errorf("Get(%q).Source = %q, want %q", tt.key, item.Source, tt.wantSource)
		}
		if item.Key != tt.key {
			t.Errorf("Get(%q).Key = %q", tt.key, item.Key)
		}
	}
	if len(cfg.Items) != 3 {
		t.Errorf("len(cfg.Items) = %d, want 3", len(cfg.Items))
	}
}

func TestLoadDirMissingBaseFiles(t *testing.T) {
	t.Run("only .env", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, ".env", "A=1\n")
		cfg, err := Load(dir, LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Files) != 1 || cfg.Files[0] != filepath.Join(dir, ".env") {
			t.Errorf("cfg.Files = %v, want only .env", cfg.Files)
		}
	})

	t.Run("no base files at all yields empty config", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, ".env.development", "A=1\n") // env files are E2S3, not loaded in E2S1
		cfg, err := Load(dir, LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Files) != 0 || len(cfg.Items) != 0 {
			t.Errorf("empty dir: Files = %v, Items = %v; want empty", cfg.Files, cfg.Items)
		}
	})

	t.Run("sample files are not auto-loaded", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, ".env.sample", "A=sample\n")
		writeFile(t, dir, ".env.defaults", "B=defaults\n")
		cfg, err := Load(dir, LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Files) != 0 {
			t.Errorf("cfg.Files = %v, want empty (example/defaults not loaded in E2S1)", cfg.Files)
		}
	})
}

func TestLoadDirWithinFilePrecedence(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env", "A=first\nA=second\n")
	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	item := cfg.Get("A")
	if item == nil || item.RawValue != "second" {
		t.Errorf("Get(A) = %+v, want RawValue 'second' (later item wins within a file)", item)
	}
}

func TestLoadFileSource(t *testing.T) {
	t.Run("explicit file loads regardless of classification", func(t *testing.T) {
		path := writeFile(t, t.TempDir(), ".env.example", "A=example\n")
		cfg, err := Load(path, LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		item := cfg.Get("A")
		if item == nil || item.RawValue != "example" || item.Source != path {
			t.Errorf("Get(A) = %+v, want RawValue 'example', Source %q", item, path)
		}
		if len(cfg.Files) != 1 || cfg.Files[0] != path {
			t.Errorf("cfg.Files = %v, want [%q]", cfg.Files, path)
		}
	})

	t.Run("missing file is an error", func(t *testing.T) {
		_, err := Load(filepath.Join(t.TempDir(), "nope.env"), LoadOptions{})
		if err == nil {
			t.Fatal("Load(missing) error = nil, want error")
		}
	})
}

func TestLoadItemsCarryDecorators(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env", "# @required\nA=1\n")
	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	item := cfg.Get("A")
	if item == nil {
		t.Fatal("Get(A) = nil")
	}
	if len(item.Decorators) != 1 {
		t.Fatalf("len(Decorators) = %d, want 1", len(item.Decorators))
	}
	if item.Decorators[0].Name != "required" {
		t.Errorf("Decorator name = %q, want 'required'", item.Decorators[0].Name)
	}
}

func TestLoadParseErrorIsWrapped(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env", "A=1\n")
	bad := writeFile(t, dir, ".env.local", "this is not valid\n=oops\n")
	_, err := Load(dir, LoadOptions{})
	if err == nil {
		t.Fatal("Load error = nil, want parse error")
	}
	if !strings.Contains(err.Error(), bad) {
		t.Errorf("error = %v, want it to mention %q", err, bad)
	}
}

func TestLoadZeroValueConfigUsable(t *testing.T) {
	var cfg Config
	if cfg.Get("A") != nil {
		t.Error("zero-value Config.Get(A) != nil")
	}
	cfg.Set(&Item{Key: "A", RawValue: "1"})
	if cfg.Get("A") == nil || cfg.Get("A").RawValue != "1" {
		t.Error("Set on zero-value Config did not store item")
	}
}

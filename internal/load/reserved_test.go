package load

import (
	"strings"
	"testing"
)

// WP E12S3 scope 4 tests: a `_GOLOCK_*` schema/base item yields a
// reserved-namespace warning reaching cfg.Warnings (the channel the CLI
// commands print to stderr); no warning for normal or double-underscore
// internal keys.

func TestReservedNamespaceWarning(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env.schema",
		"_GOLOCK_OTHER=x\nNORMAL=1\n_GOLOCK_FOO=bar\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if len(cfg.Warnings) != 2 {
		t.Fatalf("cfg.Warnings = %v, want exactly 2 reserved-namespace warnings", cfg.Warnings)
	}
	// Deterministic order: sorted by key.
	if !strings.Contains(cfg.Warnings[0], "_GOLOCK_FOO") {
		t.Errorf("cfg.Warnings[0] = %q, want the _GOLOCK_FOO warning first", cfg.Warnings[0])
	}
	if !strings.Contains(cfg.Warnings[1], "_GOLOCK_OTHER") {
		t.Errorf("cfg.Warnings[1] = %q, want the _GOLOCK_OTHER warning second", cfg.Warnings[1])
	}
	for _, w := range cfg.Warnings {
		if !strings.Contains(w, "reserved") {
			t.Errorf("cfg warning %q does not mention 'reserved'", w)
		}
		// The warning is located at the item's source file.
		if !strings.Contains(w, ".env.schema") {
			t.Errorf("cfg warning %q does not carry the source file", w)
		}
	}
	// The items themselves stay in the config (warning is non-fatal).
	if cfg.Get("_GOLOCK_FOO") == nil || cfg.Get("NORMAL") == nil {
		t.Error("reserved/normal items must stay in the config")
	}
}

func TestReservedNamespaceWarningFromBaseFile(t *testing.T) {
	// A reserved item in a non-schema base file (.env) warns too.
	dir := t.TempDir()
	writeFile(t, dir, ".env", "_GOLOCK_LEAK=1\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], "_GOLOCK_LEAK") {
		t.Errorf("cfg.Warnings = %v, want the _GOLOCK_LEAK warning", cfg.Warnings)
	}
}

func TestReservedNamespaceNoFalsePositive(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env.schema",
		"__GOLOCK_ENV=blob-ish\nGOLOCK_ENV=production\nGOLOCK_BRANCH=main\nNORMAL=1\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("cfg.Warnings = %v, want none (double-underscore internal keys and bare GOLOCK_* items are not the reserved _GOLOCK_* namespace)", cfg.Warnings)
	}
}

func TestReservedNamespaceWarningFileSource(t *testing.T) {
	// Explicit file data sources warn as well (the item is in the
	// config regardless of its origin).
	dir := t.TempDir()
	filePath := writeFile(t, dir, "custom.env", "_GOLOCK_X=1\n")

	cfg, err := Load(filePath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], "_GOLOCK_X") {
		t.Errorf("cfg.Warnings = %v, want the _GOLOCK_X warning", cfg.Warnings)
	}
}

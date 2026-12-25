package codegen

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ripmav/golock/internal/filter"
	"github.com/ripmav/golock/internal/load"
)

// writeSchema writes the fixture content into a temp dir's
// .env.schema and loads it (test helper).
func writeSchema(t *testing.T, content string) *load.Config {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env.schema"), []byte(content), 0o644); err != nil {
		t.Fatalf("write schema: %v", err)
	}
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return cfg
}

func TestSelectKeysSensitivityModel(t *testing.T) {
	cfg := writeSchema(t, `# @defaultRequired=true
# @defaultSensitive=false
# @generateGoEnv is a root decorator; this schema feeds SelectKeys.

PUBLIC_URL=https://example.com
# @sensitive
API_KEY=secret
# @internal
HIDDEN_KEY=x
`)
	keys, ok := SelectKeys(cfg, Options{})
	if !ok {
		t.Fatal("SelectKeys: ok = false")
	}
	// Sorted by name; @internal is excluded; the E4S1 model decides
	// sensitivity (root default false here, explicit @sensitive wins).
	want := []Key{
		{Name: "API_KEY", Sensitive: true},
		{Name: "PUBLIC_URL", Sensitive: false},
	}
	if !slices.Equal(keys, want) {
		t.Errorf("keys = %+v, want %+v", keys, want)
	}
}

func TestSelectKeysDefaultSensitive(t *testing.T) {
	// Without a root @defaultSensitive, golock's model defaults to
	// sensitive (E4S1): SensitiveKeys reflects that.
	cfg := writeSchema(t, "PLAIN=value\n# @public\nOPEN=value\n")
	keys, ok := SelectKeys(cfg, Options{})
	if !ok {
		t.Fatal("SelectKeys: ok = false")
	}
	want := []Key{
		{Name: "OPEN", Sensitive: false},
		{Name: "PLAIN", Sensitive: true},
	}
	if !slices.Equal(keys, want) {
		t.Errorf("keys = %+v, want %+v", keys, want)
	}
}

func TestSelectKeysFilter(t *testing.T) {
	cfg := writeSchema(t, `# @tag(api, backend)
API_KEY=secret
# @tag(backend)
DB_URL=postgres://localhost
# @tag(frontend)
PUBLIC_URL=https://example.com
`)
	f := mustFilter(t, "#api")
	keys, ok := SelectKeys(cfg, Options{Filter: f, HasFilter: true})
	if !ok {
		t.Fatal("SelectKeys: ok = false")
	}
	want := []Key{{Name: "API_KEY", Sensitive: true}}
	if !slices.Equal(keys, want) {
		t.Errorf("keys = %+v, want %+v", keys, want)
	}

	// Tag AND glob selectors combine (union semantics). This fixture
	// has no root @defaultSensitive, so the E4S1 model defaults the
	// untagged-by-filter key to sensitive.
	f = mustFilter(t, "#frontend,DATABASE_*")
	keys, ok = SelectKeys(cfg, Options{Filter: f, HasFilter: true})
	if !ok {
		t.Fatal("SelectKeys: ok = false")
	}
	want = []Key{{Name: "PUBLIC_URL", Sensitive: true}}
	if !slices.Equal(keys, want) {
		t.Errorf("keys = %+v, want %+v", keys, want)
	}
}

func TestSelectKeysEmptyResults(t *testing.T) {
	cfg := writeSchema(t, "VISIBLE=value\n")
	// A filter that matches nothing: ok = false (the command skips
	// the emitter run with a warning).
	f := mustFilter(t, "NOPE")
	if keys, ok := SelectKeys(cfg, Options{Filter: f, HasFilter: true}); ok || keys != nil {
		t.Errorf("no-match filter: keys = %+v, ok = %v", keys, ok)
	}
	// Only @internal keys: ok = false.
	cfg = writeSchema(t, "# @internal\nHIDDEN=value\n")
	if keys, ok := SelectKeys(cfg, Options{}); ok || keys != nil {
		t.Errorf("internal-only: keys = %+v, ok = %v", keys, ok)
	}
	// Empty config.
	if keys, ok := SelectKeys(&load.Config{}, Options{}); ok || keys != nil {
		t.Errorf("empty config: keys = %+v, ok = %v", keys, ok)
	}
}

// mustFilter parses a filter expression or fails the test.
func mustFilter(t *testing.T, expr string) *filter.Filter {
	t.Helper()
	f, err := filter.ParseList([]string{expr})
	if err != nil {
		t.Fatalf("parse filter %q: %v", expr, err)
	}
	return f
}

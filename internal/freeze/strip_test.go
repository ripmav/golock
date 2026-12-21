package freeze

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFreezeStripsInternedAndReservedKeys pins the WP E6S4 stripping
// rule: `@internal` items and reserved golock-prefixed keys never
// reach the frozen document (each with a warning); ordinary items are
// kept.
func TestFreezeStripsInternedAndReservedKeys(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fixture := `# golock E6S4 strip fixture
# @public
KEEP_PLAIN=visible
# @sensitive
KEEP_SECRET=hunter2
# @internal
# @sensitive
INT_SECRET=internal-value
# @public
_GOLOCK_SHADOW=control-plane
# @public
__GOLOCK_INTERNAL=internal-marker
`
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	res, err := Run(Options{Path: dir, Version: "test"})
	if err != nil {
		t.Fatalf("freeze.Run: %v", err)
	}
	doc := res.Doc
	if _, ok := doc.Config["INT_SECRET"]; ok {
		t.Errorf("@internal item INT_SECRET must be stripped from the document: %v", doc.Config)
	}
	if _, ok := doc.Config["_GOLOCK_SHADOW"]; ok {
		t.Errorf("reserved key _GOLOCK_SHADOW must be stripped: %v", doc.Config)
	}
	if _, ok := doc.Config["__GOLOCK_INTERNAL"]; ok {
		t.Errorf("reserved key __GOLOCK_INTERNAL must be stripped: %v", doc.Config)
	}
	if doc.Config["KEEP_PLAIN"] == nil || doc.Config["KEEP_SECRET"] == nil {
		t.Errorf("ordinary items must survive stripping: %v", doc.Config)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "INT_SECRET") || !strings.Contains(joined, "@internal") {
		t.Errorf("warnings lack the @internal exclusion: %v", res.Warnings)
	}
	if !strings.Contains(joined, "_GOLOCK_SHADOW") || !strings.Contains(joined, "reserved") {
		t.Errorf("warnings lack the reserved-prefix exclusion: %v", res.Warnings)
	}
	if !strings.Contains(joined, "__GOLOCK_INTERNAL") {
		t.Errorf("warnings lack the reserved-prefix exclusion: %v", res.Warnings)
	}
	// The stripped values must not appear anywhere in the document.
	if strings.Contains(mustJSON(t, doc), "internal-value") {
		t.Errorf("document still carries the internal value")
	}
}

// mustJSON marshals v (test helper; fails the test on error).
func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(data)
}

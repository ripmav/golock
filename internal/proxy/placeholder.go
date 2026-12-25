package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/ripmav/golock/internal/envspec"
)

// PlaceholderPrefix is the generic placeholder prefix (D9 naming:
// GOLOCK_*/golock). Generic placeholders have the shape
// golock_placeholder_<KEY>_<run suffix>, where the run suffix is
// random per proxy run so placeholders are unique within a run.
const PlaceholderPrefix = "golock_placeholder_"

// TypePlaceholder returns the type-based placeholder for a canonical
// env-spec type name (the §7.2 chain: explicit @placeholder →
// type-based → generic). Types without a distinctive type-shaped value
// (string) report false so the caller falls through to the generic
// form.
//
// Caveat (documented decision): type-based placeholders are
// type-shaped but carry no run marker, so very short values (e.g. "0"
// for int) can in principle collide with ordinary request content
// inside substitution targets. Substitution is confined to
// rule-matched hosts and targets, which bounds the blast radius;
// users needing unambiguous placeholders should set @placeholder or
// leave the item type-less (generic form).
func TypePlaceholder(typeName string) (string, bool) {
	t, ok := envspec.ParseType(typeName)
	if !ok {
		return "", false
	}
	switch t {
	case envspec.TypeBool:
		return "true", true
	case envspec.TypeInt:
		return "0", true
	case envspec.TypeFloat:
		return "0.0", true
	case envspec.TypeURL:
		return "https://example.invalid", true
	case envspec.TypeTimestamp:
		return "1970-01-01T00:00:00Z", true
	case envspec.TypePath:
		return "/placeholder", true
	default:
		return "", false
	}
}

// GenericPlaceholder returns the generic placeholder for key with the
// given run suffix: golock_placeholder_<KEY>_<suffix>.
func GenericPlaceholder(key, runSuffix string) string {
	return PlaceholderPrefix + key + "_" + runSuffix
}

// NewRunSuffix returns a random per-run placeholder suffix (8 hex
// characters from crypto/rand).
func NewRunSuffix() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("proxy: generating placeholder run suffix: %w", err)
	}
	return hex.EncodeToString(b), nil
}

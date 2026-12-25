package load

import (
	"fmt"

	"github.com/ripmav/golock/internal/envspec"
)

// Item is one merged configuration item (WP E2S1 scope items 4/5). The
// values stay unresolved: RawValue is the raw text of the winning file;
// resolution of references and decorators is E2S4.
type Item struct {
	Key string
	// RawValue is the raw value text of the winning file (raw capture,
	// not interpreted).
	RawValue string
	// Decorators holds the decorators of the winning file's ConfigItem,
	// in source order; the *Decorator pointers are shared with the
	// parsed AST — treat them as read-only.
	Decorators []*envspec.Decorator
	// Source is the path of the file the item came from.
	Source string
	// Imported marks items that entered the config via @import
	// resolution (WP E2S2). Imported items lose to a file's own items
	// with the same key; among imported items, the later merge wins.
	Imported bool
}

// Config is the merged configuration of a load (WP E2S1 scope item 5).
//
// Merge semantics (§5.3 inspiration): a later-merged file overwrites an
// earlier one per key; within one file a later item overwrites an
// earlier item with the same key. Zero value is usable (Items starts
// nil; Set initializes lazily).
type Config struct {
	// Items maps keys to the winning items.
	Items map[string]*Item
	// Files holds the paths of the merged files in processing order;
	// used for observability and tests. NOTE: this is NOT a precedence
	// order: files pulled in via @import (WP E2S2) are appended after
	// the files that triggered them and appear only once (diamond dedup),
	// although their items have LOWER precedence than the importing
	// files'. Item precedence is decided per item at merge time, not by
	// this list.
	Files []string
	// Warnings collects non-fatal load warnings (WP E2S2: imports
	// skipped because the path is missing but allowMissing is set).
	Warnings []string
	// RootDecorators maps loaded file paths to the root decorators
	// parsed from their header comment blocks, in source order (WP E2S2:
	// @import is a root decorator; the map also serves E2S3's
	// @currentEnv). Files without root decorators have no entry.
	RootDecorators map[string][]*envspec.Decorator
	// CurrentEnv is the selected current environment (WP E2S3): the
	// value resolved from `@currentEnv=$FLAG` (process.env > flag item
	// > GOLOCK_ENV auto-detect), the `--env` fallback, or empty. If
	// `.env.<env>`/`.env.<env>.local` exist, they have been loaded; the
	// selection is recorded regardless.
	CurrentEnv string
	// CurrentEnvFlag is the flag key of the `@currentEnv=$FLAG`
	// decorator that selected CurrentEnv ("" when the env came from the
	// --env fallback or no env was selected).
	CurrentEnvFlag string
}

// Get returns the item for key, or nil if absent.
func (c *Config) Get(key string) *Item {
	return c.Items[key]
}

// Set stores item under item.Key, replacing any previous winner
// (precedence merge: later wins, per key).
func (c *Config) Set(item *Item) {
	if c.Items == nil {
		c.Items = make(map[string]*Item)
	}
	c.Items[item.Key] = item
}

func (c *Config) recordFile(path string) {
	c.Files = append(c.Files, path)
}

// recordRootDecorators stores the root decorators parsed from the file
// at path (WP E2S2; called by loadFile for every loaded file).
func (c *Config) recordRootDecorators(path string, decs []*envspec.Decorator) {
	if len(decs) == 0 {
		return
	}
	if c.RootDecorators == nil {
		c.RootDecorators = make(map[string][]*envspec.Decorator)
	}
	c.RootDecorators[path] = decs
}

func (c *Config) warnf(format string, args ...any) {
	c.Warnings = append(c.Warnings, fmt.Sprintf(format, args...))
}

package load

import "github.com/ripmav/golock/internal/envspec"

// Item is one merged configuration item (WP E2S1 scope items 4/5).
//
// The values stay unresolved: RawValue is the raw text of the winning
// file; resolution of references and decorators is E2S4.
type Item struct {
	// Key is the item key (map key in Config.Items).
	Key string
	// RawValue is the raw value text of the winning file (raw capture,
	// not interpreted).
	RawValue string
	// Decorators holds the decorators of the winning file's ConfigItem,
	// in source order. The *Decorator pointers are shared with the parsed
	// AST; treat them as read-only. Zero value: nil.
	Decorators []*envspec.Decorator
	// Source is the path of the file the item came from.
	Source string
}

// Config is the merged configuration of a load (WP E2S1 scope item 5).
//
// Merge semantics (§5.3 inspiration): a later-merged file overwrites an
// earlier one per key; within one file a later item overwrites an earlier
// item with the same key. Zero value is usable (Items starts nil; Set
// initializes lazily).
type Config struct {
	// Items maps keys to the winning items, in no particular order.
	Items map[string]*Item
	// Files holds the paths of the merged files in merge order (lowest
	// precedence first); used for observability and tests.
	Files []string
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

// recordFile appends path to the merge-order file list.
func (c *Config) recordFile(path string) {
	c.Files = append(c.Files, path)
}

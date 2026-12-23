package commands

import (
	"errors"
	"fmt"
	"io"

	"github.com/ripmav/golock/internal/cache"
)

// CacheFlags are the per-invocation cache flags (WP E9S1, functional
// analysis §7.3), accepted by every golock command. They are embedded
// in every command's argument struct, so the flags work after the
// subcommand (`golock load --skip-cache`).
//
// The cache() resolver (E9S2) and the `cache` command (E9S3) build on
// them; E9S1 delivers the store, the TTL parser, the mode selection
// and this flag surface:
//
//   - --clear-cache removes the cache file of the current cache key
//     (GOLOCK_CACHE_KEY) before the command runs. Without a cache key
//     set it warns and continues: there is nothing scoped to clear,
//     and a full, scoped clear is the `cache clear` command of E9S3.
//   - --skip-cache is parsed and recorded now; it takes effect when
//     the resolver consults the cache (E9S2 wires it into resolution;
//     the library side already exists — cache.Options.SkipCache
//     forces the disabled store).
type CacheFlags struct {
	SkipCache  bool `name:"skip-cache" help:"Skip the cache for this invocation (no cache reads or writes)."`
	ClearCache bool `name:"clear-cache" help:"Clear the cache file of the current cache key (GOLOCK_CACHE_KEY) before running."`
}

// applyCacheFlags applies the per-invocation cache flags at command
// start: --clear-cache removes the current cache key's cache file
// (status or warning on stderr), --skip-cache needs no action until
// the cache resolver lands (E9S2). getenv reads the process
// environment (nil selects os.Getenv; tests inject their own).
func applyCacheFlags(f *CacheFlags, stderr io.Writer, getenv func(string) string) error {
	if f == nil || !f.ClearCache {
		return nil
	}
	removed, err := cache.ClearKey(getenv)
	if err != nil {
		return fmt.Errorf("clear-cache: %w", err)
	}
	if removed {
		_, _ = fmt.Fprintf(stderr, "cache: cleared the cache file of the current cache key (%s)\n", cache.KeyEnvVar)
		return nil
	}
	// ClearKey reports removed=false both when no key is set and when
	// the key IS set but its cache file does not exist; tell the two
	// cases apart so the diagnostic is not misleading. KeyIDFromEnv
	// only fails with ErrNoKey or ErrInvalidKey here (a malformed key
	// is a hard error above), and the messages never echo key
	// material.
	if _, kerr := cache.KeyIDFromEnv(getenv); errors.Is(kerr, cache.ErrNoKey) {
		_, _ = fmt.Fprintln(stderr, "warning: --clear-cache: no cache key set ("+cache.KeyEnvVar+"); nothing cleared")
	} else {
		_, _ = fmt.Fprintln(stderr, "cache: nothing to clear (no cache file for the current cache key)")
	}
	return nil
}

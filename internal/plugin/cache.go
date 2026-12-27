package plugin

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ripmav/golock/internal/cache"
)

// Cache is one plugin's scoped value cache (functional analysis §7.5:
// plugin-scoped cache access, clean-room). Keys are prefixed with the
// plugin name ("plugin:<name>:"), so two plugins cannot collide on a
// bare key; the cache is in-memory (process lifetime), stampede-safe
// (one producer per key — concurrent callers wait for the running one)
// and TTL-bounded (cache.ParseTTL specs: "forever", "30m", "500", bare
// number = ms; the cache package owns the parser — no second one).
type Cache struct {
	prefix  string
	mu      sync.Mutex
	entries map[string]*cacheEntry
	now     func() time.Time
}

// cacheEntry is one key's state: the producer runs with done open;
// waiters block on done and then read value/err.
type cacheEntry struct {
	value   string
	expires time.Time
	done    chan struct{}
	err     error
}

func newCache(prefix string, now func() time.Time) *Cache {
	return &Cache{prefix: prefix, entries: map[string]*cacheEntry{}, now: now}
}

// GetOrSet returns the cached value for key: a live entry
// short-circuits; on a miss (or expiry) the producer runs exactly once
// per key — concurrent callers with the same key wait for the running
// producer and share its result (stampede-safe). A producer error (or
// panic — it becomes an error, the cli.go precedent, so waiters never
// block on a dead producer) goes to every waiter and is NOT cached (the
// next call retries). ttl is a cache.ParseTTL spec; an invalid spec, an
// empty key or a nil producer is an error before any state changes.
func (c *Cache) GetOrSet(key, ttl string, producer func() (string, error)) (string, error) {
	if key == "" {
		return "", errors.New("plugin: empty cache key")
	}
	if producer == nil {
		return "", errors.New("plugin: nil cache producer")
	}
	ttlDur, err := cache.ParseTTL(ttl)
	if err != nil {
		return "", fmt.Errorf("plugin: cache: %w", err)
	}
	full := c.prefix + key

	c.mu.Lock()
	if e, ok := c.entries[full]; ok && c.live(e) {
		c.mu.Unlock()
		<-e.done
		return e.value, e.err
	}
	e := &cacheEntry{done: make(chan struct{}), expires: c.now().Add(ttlDur)}
	c.entries[full] = e
	c.mu.Unlock()

	e.value, e.err = runProducer(producer)
	if e.err != nil {
		// Errors are not cached: drop the entry (unless a newer
		// generation replaced it) so the next caller retries.
		c.mu.Lock()
		if cur, ok := c.entries[full]; ok && cur == e {
			delete(c.entries, full)
		}
		c.mu.Unlock()
	}
	close(e.done)
	return e.value, e.err
}

// runProducer runs the producer, turning a panic into an error (the
// cli.go runCommand precedent) so a buggy producer cannot leave the
// key's waiters blocked forever.
func runProducer(producer func() (string, error)) (v string, err error) {
	defer func() {
		if r := recover(); r != nil {
			v = ""
			err = fmt.Errorf("plugin: cache producer panicked: %v", r)
		}
	}()
	return producer()
}

func (c *Cache) live(e *cacheEntry) bool {
	return c.now().Before(e.expires)
}

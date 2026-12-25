package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// memoryStore is the in-process cache: entries live in a map for the
// lifetime of the process and are never persisted. Expired entries are
// deleted lazily on read (same contract as the disk store).
type memoryStore struct {
	mu      sync.Mutex
	entries map[string]memoryEntry
	now     func() time.Time
}

type memoryEntry struct {
	payload json.RawMessage
	expires time.Time
}

func newMemoryStore(now func() time.Time) *memoryStore {
	return &memoryStore{entries: map[string]memoryEntry{}, now: now}
}

func (s *memoryStore) Get(_ context.Context, key string) (json.RawMessage, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok {
		return nil, false, nil
	}
	if !s.now().Before(entry.expires) {
		delete(s.entries, key)
		return nil, false, nil
	}
	return entry.payload, true, nil
}

func (s *memoryStore) Set(_ context.Context, key string, value any, ttl time.Duration) error {
	if key == "" {
		return fmt.Errorf("cache: empty cache key")
	}
	if ttl <= 0 {
		return fmt.Errorf("%w: got %s", ErrZeroTTL, ttl)
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("cache: marshal value for %q: %w", key, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[key] = memoryEntry{payload: payload, expires: s.now().Add(ttl)}
	return nil
}

func (s *memoryStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, key)
	return nil
}

func (s *memoryStore) Clear(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = map[string]memoryEntry{}
	return nil
}

func (s *memoryStore) Mode() Mode { return ModeMemory }

// disabledStore turns caching off entirely: every Get is a miss, every
// mutation is a no-op (the --skip-cache / disabled-mode store).
type disabledStore struct{}

func (s *disabledStore) Get(context.Context, string) (json.RawMessage, bool, error) {
	return nil, false, nil
}

func (s *disabledStore) Set(context.Context, string, any, time.Duration) error { return nil }

func (s *disabledStore) Delete(context.Context, string) error { return nil }

func (s *disabledStore) Clear(context.Context) error { return nil }

func (s *disabledStore) Mode() Mode { return ModeDisabled }

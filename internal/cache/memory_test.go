package cache

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// TestMemoryRoundTrip stores and reads values in the in-process store.
func TestMemoryRoundTrip(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newMemoryStore(func() time.Time { return now })
	ctx := t.Context()

	if err := s.Set(ctx, "k", "value", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, found, err := s.Get(ctx, "k")
	if err != nil || !found {
		t.Fatalf("Get = (%s, %t, %v), want a hit", got, found, err)
	}
	var sv string
	if err := json.Unmarshal(got, &sv); err != nil || sv != "value" {
		t.Errorf("Get = %s (%v), want \"value\"", got, err)
	}
	if s.Mode() != ModeMemory {
		t.Errorf("Mode = %q, want %q", s.Mode(), ModeMemory)
	}

	if err := s.Delete(ctx, "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, found, err := s.Get(ctx, "k"); found || err != nil {
		t.Errorf("Get after delete = (%t, %v), want a miss", found, err)
	}

	if err := s.Set(ctx, "a", 1, time.Hour); err != nil {
		t.Fatalf("Set a: %v", err)
	}
	if err := s.Set(ctx, "b", 2, time.Hour); err != nil {
		t.Fatalf("Set b: %v", err)
	}
	if err := s.Clear(ctx); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, found, _ := s.Get(ctx, "a"); found {
		t.Error("entry survived Clear")
	}
}

// TestMemoryLazyExpiry checks that an expired entry is deleted lazily
// on read (same contract as the disk store).
func TestMemoryLazyExpiry(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cur := base
	s := newMemoryStore(func() time.Time { return cur })
	ctx := t.Context()

	if err := s.Set(ctx, "k", "v", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}
	cur = base.Add(59 * time.Minute)
	if _, found, err := s.Get(ctx, "k"); !found || err != nil {
		t.Fatalf("Get before expiry = (%t, %v), want a hit", found, err)
	}
	cur = base.Add(time.Hour) // exactly at expiry: expired
	if _, found, err := s.Get(ctx, "k"); found || err != nil {
		t.Fatalf("Get at expiry = (%t, %v), want a miss", found, err)
	}
	if len(s.entries) != 0 {
		t.Error("expired entry was not deleted lazily")
	}
}

// TestMemorySetRejectsBadInput covers the TTL/key validation shared
// with the disk store.
func TestMemorySetRejectsBadInput(t *testing.T) {
	t.Parallel()
	s := newMemoryStore(time.Now)
	ctx := t.Context()
	if err := s.Set(ctx, "k", "v", 0); !errors.Is(err, ErrZeroTTL) {
		t.Errorf("Set ttl 0 error = %v, want ErrZeroTTL", err)
	}
	if err := s.Set(ctx, "", "v", time.Hour); err == nil {
		t.Error("Set empty key: want error")
	}
}

// TestDisabledStore pins the disabled semantics: every Get misses,
// every mutation is a no-op.
func TestDisabledStore(t *testing.T) {
	t.Parallel()
	s := &disabledStore{}
	ctx := t.Context()
	if s.Mode() != ModeDisabled {
		t.Errorf("Mode = %q, want %q", s.Mode(), ModeDisabled)
	}
	if err := s.Set(ctx, "k", "v", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if _, found, err := s.Get(ctx, "k"); found || err != nil {
		t.Errorf("Get = (%t, %v), want a miss", found, err)
	}
	if err := s.Delete(ctx, "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := s.Clear(ctx); err != nil {
		t.Fatalf("Clear: %v", err)
	}
}

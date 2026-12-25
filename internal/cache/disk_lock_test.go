package cache

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/lockdir"
)

// holdStoreLock acquires the store lock of the disk store over keyHex
// in dir from "outside" (a second process stand-in: same pid, fresh
// heartbeat, so the lock reads as alive to waiters).
func holdStoreLock(t *testing.T, ctx context.Context, dir, keyHex string, timeout time.Duration) *lockdir.Lock {
	t.Helper()
	raw := mustParseKey(t, keyHex)
	l, err := lockdir.Acquire(ctx, lockdir.Options{
		Dir:     filepath.Join(dir, "locks"),
		Name:    "store-" + keyID(raw[:]),
		Timeout: timeout,
	})
	if err != nil {
		t.Fatalf("hold store lock: %v", err)
	}
	t.Cleanup(func() { _ = l.Release() })
	return l
}

// TestDiskConcurrentSetsNoLostUpdate is the E9S1 hand-off test: two
// disk stores sharing one cache file write concurrently; the store
// lock serializes the read-modify-write, so every entry survives
// (without the lock, last-writer-wins lost updates drop entries).
func TestDiskConcurrentSetsNoLostUpdate(t *testing.T) {
	t.Parallel()
	const writersPerStore = 8
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for round := range 3 {
		dir := t.TempDir()
		sa := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now }).(*diskStore)
		sb := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now }).(*diskStore)
		ctx := t.Context()

		var wg sync.WaitGroup
		errCh := make(chan error, 2*writersPerStore)
		for i := range writersPerStore {
			wg.Add(2)
			go func(i int) {
				defer wg.Done()
				if err := sa.Set(ctx, fmt.Sprintf("a%d", i), fmt.Sprintf("value-a%d", i), time.Hour); err != nil {
					errCh <- fmt.Errorf("store A set a%d: %w", i, err)
				}
			}(i)
			go func(i int) {
				defer wg.Done()
				if err := sb.Set(ctx, fmt.Sprintf("b%d", i), fmt.Sprintf("value-b%d", i), time.Hour); err != nil {
					errCh <- fmt.Errorf("store B set b%d: %w", i, err)
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("round %d: %v", round, err)
		}

		file := readCacheFile(t, diskPath(t, testKeyA, dir))
		for i := range writersPerStore {
			if _, ok := file.Entries[fmt.Sprintf("a%d", i)]; !ok {
				t.Fatalf("round %d: lost entry a%d (lost update)", round, i)
			}
			if _, ok := file.Entries[fmt.Sprintf("b%d", i)]; !ok {
				t.Fatalf("round %d: lost entry b%d (lost update)", round, i)
			}
		}
	}
}

// TestDiskSetFailsWhenStoreLockBusy: a Set that cannot take the store
// lock within the timeout fails loudly instead of racing.
func TestDiskSetFailsWhenStoreLockBusy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now }).(*diskStore)
	s.lockTimeout = 100 * time.Millisecond
	holdStoreLock(t, t.Context(), dir, testKeyA, 5*time.Second)

	start := time.Now()
	err := s.Set(t.Context(), "k", "v", time.Hour)
	if err == nil {
		t.Fatal("Set succeeded although the store lock is held by another process")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("Set waited %v for the busy lock, want the short timeout", elapsed)
	}
	if _, found, gerr := s.Get(t.Context(), "k"); gerr != nil {
		t.Errorf("Get after the failed Set: %v", gerr)
	} else if found {
		t.Error("entry appeared despite the failed Set")
	}
}

// TestDiskGetLazyDeleteBusyLock: the lazy delete of an expired entry
// needs the store lock; when it is busy the Get stays a miss and the
// failed cleanup is reported (found=false stays authoritative).
func TestDiskGetLazyDeleteBusyLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	s := newDiskStoreFor(t, testKeyA, dir, clock).(*diskStore)
	s.lockTimeout = 100 * time.Millisecond
	if err := s.Set(t.Context(), "k", "v", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}
	now = now.Add(2 * time.Hour) // the entry is expired.
	holdStoreLock(t, t.Context(), dir, testKeyA, 5*time.Second)

	_, found, err := s.Get(t.Context(), "k")
	if found {
		t.Fatal("expired entry reported as a hit")
	}
	if err == nil {
		t.Error("lazy delete against a busy lock reported no cleanup error")
	}
	// The entry is still there: the failed cleanup changed nothing.
	file := readCacheFile(t, diskPath(t, testKeyA, dir))
	if _, ok := file.Entries["k"]; !ok {
		t.Error("busy-lock lazy delete removed the entry anyway")
	}
}

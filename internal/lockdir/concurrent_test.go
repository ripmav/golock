package lockdir

import (
	"context"
	"sync"
	"testing"
	"time"
)

// TestConcurrentAcquireRelease is the contention regression test: many
// goroutines acquire and release the same lock in a tight loop. It
// guards the creation race (winner reclaimed mid-creation must retry,
// never fail or remove a foreign lock) that the inode-identity check
// and the orphan grace of Acquire fix.
func TestConcurrentAcquireRelease(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const goroutines, iterations = 8, 25
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*iterations)
	for range goroutines {
		wg.Go(func() {
			for range iterations {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				l, err := Acquire(ctx, Options{Dir: dir, Name: "contended", Timeout: 30 * time.Second})
				cancel()
				if err != nil {
					errCh <- err
					return
				}
				if err := l.Release(); err != nil {
					errCh <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("contended Acquire/Release: %v", err)
	}
}

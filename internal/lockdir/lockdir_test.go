package lockdir

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// readOwnerFile reads and parses the owner.json of a lock path.
func readOwnerFile(t *testing.T, path string) owner {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(path, ownerFileName))
	if err != nil {
		t.Fatalf("read owner file: %v", err)
	}
	var own owner
	if err := json.Unmarshal(data, &own); err != nil {
		t.Fatalf("parse owner file: %v", err)
	}
	return own
}

// seedLock creates a lock directory with a given owner document, as a
// (possibly foreign, possibly dead) holder would have left it.
func seedLock(t *testing.T, dir, name string, own owner) string {
	t.Helper()
	path := lockPath(dir, name)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	if err := os.Mkdir(path, dirPerm); err != nil {
		t.Fatalf("seed lock dir: %v", err)
	}
	data, err := json.Marshal(own)
	if err != nil {
		t.Fatalf("marshal owner: %v", err)
	}
	if err := os.WriteFile(filepath.Join(path, ownerFileName), data, ownerFilePerm); err != nil {
		t.Fatalf("write owner file: %v", err)
	}
	return path
}

func TestAcquireRelease(t *testing.T) {
	dir := t.TempDir()
	l, err := Acquire(context.Background(), Options{Dir: dir, Name: "value-a"})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	path := lockPath(dir, "value-a")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("lock dir missing after Acquire: %v", err)
	}
	if fi.Mode().Perm() != dirPerm {
		t.Errorf("lock dir mode = %v, want %v", fi.Mode().Perm(), dirPerm)
	}
	own := readOwnerFile(t, path)
	if own.Version != 1 || own.PID != os.Getpid() || own.Token == "" {
		t.Errorf("owner.json = %+v, want version 1, own pid, non-empty token", own)
	}
	if own.Host != hostName() {
		t.Errorf("owner host = %q, want %q", own.Host, hostName())
	}
	if _, err := time.Parse(time.RFC3339Nano, own.CreatedAt); err != nil {
		t.Errorf("created_at %q: %v", own.CreatedAt, err)
	}
	if _, err := time.Parse(time.RFC3339Nano, own.Heartbeat); err != nil {
		t.Errorf("heartbeat %q: %v", own.Heartbeat, err)
	}
	// Release is idempotent and removes the lock directory.
	if err := l.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if err := l.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("lock dir still present after Release: %v", err)
	}
}

func TestAcquireWaitsForLiveOwnerAndTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		seedLock(t, dir, "busy", owner{Version: 1, PID: os.Getpid(), Host: hostName(), Token: "other", CreatedAt: "2026-01-01T00:00:00Z", Heartbeat: "2026-01-01T00:00:00Z"})
		alive := func(pid int, host string, lastBeat time.Time) bool { return true }
		start := time.Now()
		_, err := Acquire(context.Background(), Options{
			Dir:     dir,
			Name:    "busy",
			Timeout: 2 * time.Second,
			Alive:   alive,
		})
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("Acquire err = %v, want ErrTimeout (fail-open signal)", err)
		}
		if elapsed := time.Since(start); elapsed < 2*time.Second {
			t.Errorf("Acquire returned after %v, want the full timeout", elapsed)
		}
		// The live owner's lock must be untouched.
		if own := readOwnerFile(t, lockPath(dir, "busy")); own.Token != "other" {
			t.Errorf("waiter touched the live owner: %+v", own)
		}
	})
}

func TestAcquireReclaimsStaleHeartbeat(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	// A fresh heartbeat but a pid that cannot be alive on any host:
	// the default liveness check reclaims via the stale-heartbeat
	// branch only when the heartbeat is old, so seed an old one.
	seedLock(t, dir, "stale", owner{Version: 1, PID: 999999, Host: "other-host", Token: "dead", CreatedAt: base.Add(-2 * time.Hour).Format(time.RFC3339Nano), Heartbeat: base.Add(-2 * time.Hour).Format(time.RFC3339Nano)})
	l, err := Acquire(context.Background(), Options{
		Dir:     dir,
		Name:    "stale",
		Timeout: time.Second,
		Now:     func() time.Time { return base },
	})
	if err != nil {
		t.Fatalf("Acquire over a stale owner: %v", err)
	}
	defer func() { _ = l.Release() }()
	own := readOwnerFile(t, lockPath(dir, "stale"))
	if own.Token == "dead" {
		t.Error("stale lock was not reclaimed")
	}
	if own.PID != os.Getpid() {
		t.Errorf("new owner pid = %d, want %d", own.PID, os.Getpid())
	}
}

func TestAcquireReclaimsDeadPid(t *testing.T) {
	// A verifiably dead pid (spawned and reaped) is reclaimed even
	// with a fresh heartbeat: the pid check is the fast path.
	cmd := exec.Command("sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot spawn helper process: %v", err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper process: %v", err)
	}
	if alive, known := pidAlive(pid); alive {
		t.Skipf("pid %d is unexpectedly still alive", pid)
	} else if !known {
		t.Skip("pid liveness unknown on this platform")
	}

	dir := t.TempDir()
	now := time.Now()
	seedLock(t, dir, "dead", owner{Version: 1, PID: pid, Host: hostName(), Token: "dead", CreatedAt: now.Format(time.RFC3339Nano), Heartbeat: now.Format(time.RFC3339Nano)})
	l, err := Acquire(context.Background(), Options{Dir: dir, Name: "dead", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Acquire over a dead owner: %v", err)
	}
	defer func() { _ = l.Release() }()
	if own := readOwnerFile(t, lockPath(dir, "dead")); own.Token == "dead" {
		t.Error("dead owner's lock was not reclaimed")
	}
}

func TestAcquireReclaimsOrphanLockDir(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		// A lock directory without owner.json (a crashed creator or
		// manual litter): after the creation grace it is reclaimed.
		path := lockPath(dir, "orphan")
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			t.Fatalf("mkdir root: %v", err)
		}
		if err := os.Mkdir(path, dirPerm); err != nil {
			t.Fatalf("mkdir orphan: %v", err)
		}
		l, err := Acquire(context.Background(), Options{Dir: dir, Name: "orphan", Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("Acquire over an orphan lock dir: %v", err)
		}
		defer func() { _ = l.Release() }()
		own := readOwnerFile(t, path)
		if own.Token == "" || own.PID != os.Getpid() {
			t.Errorf("orphan not reclaimed cleanly: %+v", own)
		}
	})
}

func TestHeartbeatRefreshesOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// No Now injection: inside the bubble time.Now is the fake
		// clock, which advances with the sleeps below.
		dir := t.TempDir()
		l, err := Acquire(context.Background(), Options{
			Dir:               dir,
			Name:              "beat",
			HeartbeatInterval: time.Second,
		})
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		path := lockPath(dir, "beat")
		first := readOwnerFile(t, path)
		time.Sleep(3500 * time.Millisecond) // fake time inside the bubble.
		synctest.Wait()
		second := readOwnerFile(t, path)
		if second.Heartbeat == first.Heartbeat {
			t.Errorf("heartbeat not refreshed: %q", second.Heartbeat)
		}
		if second.Token != first.Token {
			t.Errorf("token changed across heartbeat: %q -> %q", first.Token, second.Token)
		}
		if err := l.Release(); err != nil {
			t.Fatalf("Release: %v", err)
		}
		// After the release no heartbeat may land anymore: the lock
		// directory is gone and stays gone.
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("lock dir reappeared or remained after Release: %v", err)
		}
	})
}

// TestHeartbeatSurvivesTransientErrors is the regression test for E9S2
// bug review 1 (bug 3): a transient read/write failure must NOT kill
// the heartbeat goroutine — the holder is still working, and going
// quiet would make the lock look stale after StaleAfter and invite a
// reclaim (two concurrent holders). Only the stop channel (Release),
// a token mismatch (reclaimed and reacquired by someone else) or
// errStolen stop the beating.
func TestHeartbeatSurvivesTransientErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// No Now injection: inside the bubble time.Now is the fake
		// clock, which advances with the sleeps below — the tick
		// schedule below is therefore deterministic.
		dir := t.TempDir()
		l, err := Acquire(context.Background(), Options{
			Dir:               dir,
			Name:              "transient",
			HeartbeatInterval: time.Second,
		})
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		path := lockPath(dir, "transient")
		ownerPath := filepath.Join(path, ownerFileName)

		// Beats land normally (ticks at t=1s and t=2s of the bubble).
		time.Sleep(2500 * time.Millisecond)
		synctest.Wait()
		before := readOwnerFile(t, path)

		// Transient failure window: the owner document is unreadable
		// for three ticks (an ENOSPC/EIO-class read failure stand-in).
		backup := ownerPath + ".bak"
		if err := os.Rename(ownerPath, backup); err != nil {
			t.Fatalf("hide owner file: %v", err)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()

		// The document is back: the heartbeat MUST resume (before the
		// fix the goroutine died on the first failed read and the
		// heartbeat stayed frozen at `before`).
		if err := os.Rename(backup, ownerPath); err != nil {
			t.Fatalf("restore owner file: %v", err)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		after := readOwnerFile(t, path)
		if after.Heartbeat == before.Heartbeat {
			t.Errorf("heartbeat stopped across a transient error: %q (want it to keep beating)", after.Heartbeat)
		}
		if after.Token != before.Token {
			t.Errorf("token changed across transient errors: %q -> %q", before.Token, after.Token)
		}

		// A genuine lock loss (reclaimed and reacquired by someone
		// else) still stops the beating: no further writes land.
		own := after
		own.Token = "new-holder"
		data, err := json.Marshal(own)
		if err != nil {
			t.Fatalf("marshal owner: %v", err)
		}
		if err := os.WriteFile(ownerPath, data, ownerFilePerm); err != nil {
			t.Fatalf("rewrite owner: %v", err)
		}
		lost := readOwnerFile(t, path)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if got := readOwnerFile(t, path); got.Heartbeat != lost.Heartbeat {
			t.Errorf("heartbeat kept beating after the lock was lost: %q -> %q", lost.Heartbeat, got.Heartbeat)
		}
		// The simulated new holder owns the lock now: Release must
		// report ErrLost and leave its directory alone.
		if err := l.Release(); !errors.Is(err, ErrLost) {
			t.Fatalf("Release err = %v, want ErrLost", err)
		}
		if err := os.RemoveAll(path); err != nil {
			t.Fatalf("cleanup: %v", err)
		}
	})
}

func TestReleaseAfterReclaimDoesNotRemoveNewOwner(t *testing.T) {
	dir := t.TempDir()
	l, err := Acquire(context.Background(), Options{Dir: dir, Name: "race"})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	path := lockPath(dir, "race")
	// Simulate a reclaim + reacquisition by someone else.
	own := readOwnerFile(t, path)
	own.Token = "new-holder"
	data, err := json.Marshal(own)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(path, ownerFileName), data, ownerFilePerm); err != nil {
		t.Fatalf("rewrite owner: %v", err)
	}
	if err := l.Release(); !errors.Is(err, ErrLost) {
		t.Fatalf("Release err = %v, want ErrLost", err)
	}
	if got := readOwnerFile(t, path); got.Token != "new-holder" {
		t.Error("Release removed or altered the new holder's lock")
	}
	// Clean up the simulated new holder.
	if err := os.RemoveAll(path); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
}

func TestAcquireContextCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		seedLock(t, dir, "busy", owner{Version: 1, PID: os.Getpid(), Host: hostName(), Token: "other", CreatedAt: "2026-01-01T00:00:00Z", Heartbeat: "2026-01-01T00:00:00Z"})
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(100 * time.Millisecond)
			cancel()
		}()
		_, err := Acquire(ctx, Options{
			Dir:     dir,
			Name:    "busy",
			Timeout: time.Minute,
			Alive:   func(int, string, time.Time) bool { return true },
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Acquire err = %v, want context.Canceled", err)
		}
	})
}

func TestAcquireValidation(t *testing.T) {
	dir := t.TempDir()
	if _, err := Acquire(context.Background(), Options{Name: "x"}); err == nil {
		t.Error("empty Dir accepted")
	}
	if _, err := Acquire(context.Background(), Options{Dir: dir}); err == nil {
		t.Error("empty Name accepted")
	}
}

func TestLockPathIsSafe(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"resolve:auto:KEY:abcd1234", "../escape", "with space/and:slash", "umlaut-hälter"} {
		p := lockPath(dir, name)
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "" || strings.ContainsAny(rel, `/\\`) || !strings.HasSuffix(rel, ".lock") {
			t.Errorf("lockPath(%q) = %q, want a single safe segment under dir", name, p)
		}
	}
	if lockPath(dir, "a") == lockPath(dir, "b") {
		t.Error("different names share a lock path")
	}
	p1, p2 := lockPath(dir, "a"), lockPath(dir, "a")
	if p1 != p2 {
		t.Error("same name maps to different lock paths")
	}
}

func TestDefaultAlive(t *testing.T) {
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := base
	alive := defaultAlive(func() time.Time { return now }, time.Minute)
	fresh := base.Add(-time.Second)
	stale := base.Add(-2 * time.Minute)
	// Stale heartbeat: dead regardless of pid/host.
	if alive(os.Getpid(), hostName(), stale) {
		t.Error("stale heartbeat reported alive")
	}
	// Foreign host with a fresh heartbeat: alive (no pid check there).
	if !alive(1, "some-other-host", fresh) {
		t.Error("fresh foreign-host owner reported dead")
	}
	// Own host, our own live pid, fresh heartbeat: alive.
	if !alive(os.Getpid(), hostName(), fresh) {
		t.Error("own live pid reported dead")
	}
}

package cache

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// The E9S3 admin primitives (ListEntries, CollectStats, SweepLitter,
// the locked removeCacheFile path) — unit tests in the cache package.

// adminDirs creates a temp XDG config home and returns it together
// with the cache directory the environment resolution lands on
// ($XDG_CONFIG_HOME/golock/cache).
func adminDirs(t *testing.T) (xdg, cacheDir string) {
	t.Helper()
	xdg = t.TempDir()
	return xdg, filepath.Join(xdg, "golock", "cache")
}

// seedAdminStore opens a disk store for keyHex in dir and sets one
// entry per key (the value is "value-of-<key>", the TTL as given).
func seedAdminStore(t *testing.T, keyHex, dir string, entries map[string]time.Duration) {
	t.Helper()
	s := newDiskStoreFor(t, keyHex, dir, time.Now)
	ctx := t.Context()
	for key, ttl := range entries {
		if err := s.Set(ctx, key, "value-of-"+key, ttl); err != nil {
			t.Fatalf("Set %q: %v", key, err)
		}
	}
}

// adminKeyID derives the cache key id of keyHex (test helper).
func adminKeyID(t *testing.T, keyHex string) string {
	t.Helper()
	raw := mustParseKey(t, keyHex)
	return keyID(raw[:])
}

// writeCacheFile persists a cache file document (test helper; mode
// 0600 like the store's writer).
func writeCacheFile(t *testing.T, path string, file *cacheFile) {
	t.Helper()
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("marshal cache file: %v", err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatalf("write cache file %s: %v", path, err)
	}
}

// TestListEntriesMetadata checks the browser's entry listing: sorted
// keys, parsed timestamps, decryption-free value sizes and the -1
// sentinel for a non-base64 (corrupt) value.
func TestListEntriesMetadata(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	seedAdminStore(t, testKeyA, dir, map[string]time.Duration{
		"b-key": time.Hour,
		"a-key": 24 * time.Hour,
	})
	// A corrupt entry: the value is not valid base64 (ValueLen -1).
	path := diskPath(t, testKeyA, dir)
	file := readCacheFile(t, path)
	file.Entries["corrupt"] = cacheEntry{K: "corrupt", V: "!!!not-base64!!!", C: now.Format(time.RFC3339Nano), E: now.Add(time.Hour).Format(time.RFC3339Nano)}
	writeCacheFile(t, path, &file)

	entries, err := ListEntries(dir, adminKeyID(t, testKeyA))
	if err != nil {
		t.Fatalf("ListEntries: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("ListEntries returned %d entries, want 3", len(entries))
	}
	// Sorted by key.
	for i, want := range []string{"a-key", "b-key", "corrupt"} {
		if entries[i].Key != want {
			t.Errorf("entry %d = %q, want %q", i, entries[i].Key, want)
		}
	}
	for _, e := range entries {
		if e.CreatedAt.IsZero() {
			t.Errorf("entry %q CreatedAt is zero, want a parsed timestamp", e.Key)
		}
		if e.ExpiresAt.IsZero() {
			t.Errorf("entry %q ExpiresAt is zero, want a parsed timestamp", e.Key)
		}
		switch e.Key {
		case "corrupt":
			if e.ValueLen != -1 {
				t.Errorf("corrupt entry ValueLen = %d, want -1", e.ValueLen)
			}
		default:
			// The sealed payload is nonce+ciphertext+tag.
			if e.ValueLen < minPayloadLen {
				t.Errorf("entry %q ValueLen = %d, want at least %d", e.Key, e.ValueLen, minPayloadLen)
			}
		}
	}
	// The listing is read-only: the corrupt entry is still there.
	if _, err := os.Stat(path); err != nil {
		t.Errorf("ListEntries changed the cache file: %v", err)
	}
}

// TestListEntriesMissingFile: a missing cache file yields an empty
// list, not an error.
func TestListEntriesMissingFile(t *testing.T) {
	t.Parallel()
	entries, err := ListEntries(t.TempDir(), adminKeyID(t, testKeyA))
	if err != nil {
		t.Fatalf("ListEntries on a missing file: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("ListEntries on a missing file = %d entries, want 0", len(entries))
	}
}

// TestListEntriesCorruptFile: a cache file that cannot be parsed is a
// hard error (the store's read strictness); `cache clear` fixes it.
func TestListEntriesCorruptFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := diskPath(t, testKeyA, dir)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	if _, err := ListEntries(dir, adminKeyID(t, testKeyA)); err == nil {
		t.Fatal("ListEntries on a corrupt file succeeded, want an error")
	}
}

// TestCollectStatsFull checks the `cache status` report: location, key
// id, file, size, entries (with the expired count) and the directory
// totals across all cache keys.
func TestCollectStatsFull(t *testing.T) {
	t.Parallel()
	xdg, dir := adminDirs(t)
	now := time.Now()
	seedAdminStore(t, testKeyA, dir, map[string]time.Duration{
		"live-1": time.Hour,
		"live-2": ForeverTTL,
	})
	// Expire one entry by rewriting its expires_at into the past.
	path := diskPath(t, testKeyA, dir)
	file := readCacheFile(t, path)
	file.Entries["live-2"] = cacheEntry{
		K: "live-2",
		V: file.Entries["live-2"].V,
		C: now.Add(-2 * time.Hour).Format(time.RFC3339Nano),
		E: now.Add(-time.Hour).Format(time.RFC3339Nano),
	}
	writeCacheFile(t, path, &file)
	// A second cache key contributes to the totals only.
	seedAdminStore(t, testKeyB, dir, map[string]time.Duration{"other": time.Hour})

	getenv := fixedGetenv(map[string]string{KeyEnvVar: testKeyA, "XDG_CONFIG_HOME": xdg})
	stats, err := CollectStats(getenv)
	if err != nil {
		t.Fatalf("CollectStats: %v", err)
	}
	if stats.Dir != dir {
		t.Errorf("Dir = %q, want %q", stats.Dir, dir)
	}
	if stats.KeyID != adminKeyID(t, testKeyA) {
		t.Errorf("KeyID = %q, want %q", stats.KeyID, adminKeyID(t, testKeyA))
	}
	if stats.File != path {
		t.Errorf("File = %q, want %q", stats.File, path)
	}
	if !stats.Exists || stats.Size <= 0 {
		t.Errorf("Exists/Size = %t/%d, want true/positive", stats.Exists, stats.Size)
	}
	if stats.Entries != 2 {
		t.Errorf("Entries = %d, want 2", stats.Entries)
	}
	if stats.Expired != 1 {
		t.Errorf("Expired = %d, want 1", stats.Expired)
	}
	// Totals: both cache files (*.json), not the locks directory.
	if stats.Files != 2 {
		t.Errorf("Files = %d, want 2 (both cache keys)", stats.Files)
	}
	if stats.Bytes <= stats.Size {
		t.Errorf("Bytes = %d, want more than the current file's %d", stats.Bytes, stats.Size)
	}
}

// TestCollectStatsNoKey: without a cache key the report degrades to
// the directory totals (no error).
func TestCollectStatsNoKey(t *testing.T) {
	t.Parallel()
	xdg, dir := adminDirs(t)
	seedAdminStore(t, testKeyA, dir, map[string]time.Duration{"k": time.Hour})
	getenv := fixedGetenv(map[string]string{"XDG_CONFIG_HOME": xdg})
	stats, err := CollectStats(getenv)
	if err != nil {
		t.Fatalf("CollectStats without a key: %v", err)
	}
	if stats.KeyID != "" || stats.File != "" {
		t.Errorf("KeyID/File = %q/%q, want empty without a key", stats.KeyID, stats.File)
	}
	if stats.Exists || stats.Entries != 0 {
		t.Errorf("Exists/Entries = %t/%d, want false/0 without a key", stats.Exists, stats.Entries)
	}
	if stats.Files != 1 || stats.Bytes <= 0 {
		t.Errorf("totals = %d files/%d bytes, want the one existing cache file", stats.Files, stats.Bytes)
	}
}

// TestCollectStatsMissingFile: the key is set but its cache file was
// never written — the zero report, no error.
func TestCollectStatsMissingFile(t *testing.T) {
	t.Parallel()
	xdg, _ := adminDirs(t)
	getenv := fixedGetenv(map[string]string{KeyEnvVar: testKeyA, "XDG_CONFIG_HOME": xdg})
	stats, err := CollectStats(getenv)
	if err != nil {
		t.Fatalf("CollectStats with a missing file: %v", err)
	}
	if stats.Exists || stats.Size != 0 || stats.Entries != 0 || stats.Files != 0 || stats.Bytes != 0 {
		t.Errorf("stats = %+v, want the zero report", stats)
	}
}

// TestCollectStatsCorruptFile: the current key's cache file is corrupt
// — a hard error (`cache clear` fixes it).
func TestCollectStatsCorruptFile(t *testing.T) {
	t.Parallel()
	xdg, dir := adminDirs(t)
	path := diskPath(t, testKeyA, dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir cache dir: %v", err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	getenv := fixedGetenv(map[string]string{KeyEnvVar: testKeyA, "XDG_CONFIG_HOME": xdg})
	if _, err := CollectStats(getenv); err == nil {
		t.Fatal("CollectStats on a corrupt current file succeeded, want an error")
	}
}

// TestCollectStatsNoDir: a missing cache directory reports the empty
// totals, not an error.
func TestCollectStatsNoDir(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	getenv := fixedGetenv(map[string]string{KeyEnvVar: testKeyA, "XDG_CONFIG_HOME": parent})
	stats, err := CollectStats(getenv)
	if err != nil {
		t.Fatalf("CollectStats with a missing dir: %v", err)
	}
	if stats.Exists || stats.Files != 0 || stats.Bytes != 0 {
		t.Errorf("stats = %+v, want the empty report", stats)
	}
}

// TestSweepLitterRemovesOnlyLitter checks the crash-litter sweep: the
// interrupted-write temp files and the lockdir quarantine leftovers go,
// cache files, live locks and look-alikes stay.
func TestSweepLitterRemovesOnlyLitter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	locks := filepath.Join(dir, "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatalf("mkdir locks: %v", err)
	}
	// Litter: an interrupted atomic write (a file) and a quarantine
	// leftover (a directory — the reclaim renames before removing).
	// The temp litter must carry an OLD mtime: a young temp file is a
	// concurrent writer's in-flight write and is deliberately kept
	// (TestSweepLitterKeepsYoungTempFile pins that rule).
	tmpFile := filepath.Join(dir, ".golock-cache-123456.tmp")
	staleDir := filepath.Join(locks, "ab12.lock.stale-1700000000000000000")
	// Keep: a cache file, a live lock directory, a look-alike name and
	// a directory with the temp-file shape (only files are swept).
	cacheFile := filepath.Join(dir, "abcd.json")
	liveLock := filepath.Join(locks, "ef01.lock")
	lookAlike := filepath.Join(locks, "note.stale-notdigits")
	tmpDirLitter := filepath.Join(dir, ".golock-cache-9.tmp")
	if err := os.WriteFile(tmpFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write temp litter: %v", err)
	}
	old := time.Now().Add(-2 * minTempFileAge)
	if err := os.Chtimes(tmpFile, old, old); err != nil {
		t.Fatalf("age temp litter: %v", err)
	}
	if err := os.WriteFile(cacheFile, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write cache file: %v", err)
	}
	if err := os.WriteFile(lookAlike, []byte("x"), 0o600); err != nil {
		t.Fatalf("write look-alike: %v", err)
	}
	for _, p := range []string{staleDir, liveLock, tmpDirLitter} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
	}

	removed, err := SweepLitter(dir)
	if err != nil {
		t.Fatalf("SweepLitter: %v", err)
	}
	if len(removed) != 2 {
		t.Errorf("removed %d paths (%v), want 2", len(removed), removed)
	}
	for _, p := range []string{tmpFile, staleDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("litter %s survived the sweep", p)
		}
	}
	for _, p := range []string{cacheFile, liveLock, lookAlike, tmpDirLitter} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("kept path %s was removed: %v", p, err)
		}
	}
}

// TestSweepLitterMissingDir: a missing cache (or locks) directory is
// not an error.
func TestSweepLitterMissingDir(t *testing.T) {
	t.Parallel()
	removed, err := SweepLitter(filepath.Join(t.TempDir(), "not-created"))
	if err != nil {
		t.Fatalf("SweepLitter on a missing dir: %v", err)
	}
	if len(removed) != 0 {
		t.Errorf("removed = %v, want none", removed)
	}
}

// TestSweepLitterKeepsYoungTempFile pins the concurrent-writer rule:
// the sweep runs without the store lock, so a .golock-cache-*.tmp
// younger than minTempFileAge is a live atomic writer's in-flight file
// and must survive the sweep (removing it would fail the writer's
// rename); one at least the threshold old is genuine crash litter and
// must be removed.
func TestSweepLitterKeepsYoungTempFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	young := filepath.Join(dir, ".golock-cache-young.tmp")
	oldFile := filepath.Join(dir, ".golock-cache-old.tmp")
	for _, p := range []string{young, oldFile} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	oldTime := time.Now().Add(-2 * minTempFileAge)
	if err := os.Chtimes(oldFile, oldTime, oldTime); err != nil {
		t.Fatalf("age old temp: %v", err)
	}
	removed, err := SweepLitter(dir)
	if err != nil {
		t.Fatalf("SweepLitter: %v", err)
	}
	if !slices.Equal(removed, []string{oldFile}) {
		t.Errorf("removed = %v, want only the old temp %s", removed, oldFile)
	}
	if _, err := os.Stat(young); err != nil {
		t.Errorf("young temp file was swept (a concurrent writer would fail its rename): %v", err)
	}
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Errorf("old temp litter survived the sweep: %v", err)
	}
}

// TestSweepLitterUnreadableLocksKeepsReport pins the partial-failure
// report rule: when the locks path cannot be read with a non-NotExist
// error (e.g. locks exists as a regular file → ENOTDIR), the sweep
// still reports the temp litter it already removed instead of
// dropping the paths (the hard error itself stays intentional).
func TestSweepLitterUnreadableLocksKeepsReport(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tmpFile := filepath.Join(dir, ".golock-cache-123456.tmp")
	if err := os.WriteFile(tmpFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write temp litter: %v", err)
	}
	oldTime := time.Now().Add(-2 * minTempFileAge)
	if err := os.Chtimes(tmpFile, oldTime, oldTime); err != nil {
		t.Fatalf("age temp litter: %v", err)
	}
	// `locks` as a regular file: os.ReadDir fails with a non-NotExist
	// error (ENOTDIR on Linux), the pathological shape the review
	// flags.
	if err := os.WriteFile(filepath.Join(dir, "locks"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write locks-as-file: %v", err)
	}
	removed, err := SweepLitter(dir)
	if err == nil {
		t.Fatal("SweepLitter with an unreadable locks path: want a hard error")
	}
	if !slices.Equal(removed, []string{tmpFile}) {
		t.Errorf("removed = %v, want the already-swept temp %s (report must survive the error)", removed, tmpFile)
	}
	if _, err := os.Stat(tmpFile); !os.IsNotExist(err) {
		t.Errorf("temp litter survived the sweep: %v", err)
	}
}

// TestRemoveCacheFileBusyLock pins the E9S3 clear-under-lock rule:
// the locked removal path (shared by --clear-cache, `cache clear` and
// the disk store's Clear) fails fast while the store lock is held by
// another process — it never deletes underneath a live writer.
func TestRemoveCacheFileBusyLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now }).(*diskStore)
	if err := s.Set(t.Context(), "k", "v", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}
	holdStoreLock(t, t.Context(), dir, testKeyA, 5*time.Second)

	start := time.Now()
	if _, err := removeCacheFile(t.Context(), dir, adminKeyID(t, testKeyA), 100*time.Millisecond); err == nil {
		t.Fatal("removeCacheFile succeeded although the store lock is held")
	} else if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("removeCacheFile waited %v for the busy lock, want the short timeout", elapsed)
	}
	// The file survived the failed clear.
	if _, serr := os.Stat(diskPath(t, testKeyA, dir)); serr != nil {
		t.Errorf("cache file gone after the failed clear: %v", serr)
	}
}

// TestClearKeyTakesStoreLock: the exported ClearKey (--clear-cache)
// runs through the same locked path: with the store lock held it does
// NOT delete (the bounded context stops the wait); once the lock is
// released it removes the file.
func TestClearKeyTakesStoreLock(t *testing.T) {
	t.Parallel()
	xdg, dir := adminDirs(t)
	getenv := fixedGetenv(map[string]string{KeyEnvVar: testKeyA, "XDG_CONFIG_HOME": xdg})
	seedAdminStore(t, testKeyA, dir, map[string]time.Duration{"k": time.Hour})
	lock := holdStoreLock(t, t.Context(), dir, testKeyA, 5*time.Second)

	// ClearKey uses the default lock timeout (30 s); the cancelled
	// context bounds the wait — the error proves the locked path
	// (an unlocked ClearKey would have deleted the file at once).
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := ClearKey(ctx, getenv); err == nil {
		t.Fatal("ClearKey succeeded although the store lock is held")
	}
	if _, serr := os.Stat(diskPath(t, testKeyA, dir)); serr != nil {
		t.Fatalf("cache file gone after the blocked clear: %v", serr)
	}

	// Release the held lock, then ClearKey removes the file.
	if err := lock.Release(); err != nil {
		t.Fatalf("release store lock: %v", err)
	}
	removed, err := ClearKey(t.Context(), getenv)
	if err != nil || !removed {
		t.Fatalf("ClearKey after release = (%t, %v), want (true, nil)", removed, err)
	}
}

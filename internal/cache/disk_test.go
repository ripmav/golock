package cache

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fixed 256-bit hex test keys (64 hex characters each): key A and key
// B stand for "the cache key" and "the rotated cache key".
var (
	testKeyA = strings.Repeat("11", 32)
	testKeyB = strings.Repeat("22", 32)
)

// fixedGetenv returns a getenv func serving the given variables;
// unknown names yield "" (the cache never reads anything else).
func fixedGetenv(env map[string]string) func(string) string {
	return func(name string) string { return env[name] }
}

// newDiskStoreFor opens a disk-mode store with an explicit cache key,
// cache directory and injectable clock.
func newDiskStoreFor(t *testing.T, keyHex, dir string, now func() time.Time) Store {
	t.Helper()
	s, err := Open(Options{
		Mode:   ModeDisk,
		Dir:    dir,
		Getenv: fixedGetenv(map[string]string{KeyEnvVar: keyHex}),
		Now:    now,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

// diskPath returns the cache-file path of a key in dir.
func diskPath(t *testing.T, keyHex, dir string) string {
	t.Helper()
	raw := mustParseKey(t, keyHex)
	return filepath.Join(dir, keyID(raw[:])+".json")
}

// readCacheFile reads and parses the cache file at path.
func readCacheFile(t *testing.T, path string) cacheFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read cache file %s: %v", path, err)
	}
	var f cacheFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse cache file %s: %v", path, err)
	}
	return f
}

// TestDiskRoundTrip stores and reads values of several JSON shapes.
func TestDiskRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now })
	ctx := t.Context()

	if err := s.Set(ctx, "string", "hello", time.Hour); err != nil {
		t.Fatalf("Set string: %v", err)
	}
	if err := s.Set(ctx, "object", map[string]any{"a": 1, "b": []string{"x"}}, 2*time.Hour); err != nil {
		t.Fatalf("Set object: %v", err)
	}
	if err := s.Set(ctx, "number", 42, ForeverTTL); err != nil {
		t.Fatalf("Set number: %v", err)
	}

	got, found, err := s.Get(ctx, "string")
	if err != nil || !found {
		t.Fatalf("Get string = (%s, %t, %v), want a hit", got, found, err)
	}
	var sv string
	if err := json.Unmarshal(got, &sv); err != nil || sv != "hello" {
		t.Errorf("Get string = %s (%v), want \"hello\"", got, err)
	}

	got, found, err = s.Get(ctx, "object")
	if err != nil || !found {
		t.Fatalf("Get object = (%s, %t, %v), want a hit", got, found, err)
	}
	var ov map[string]any
	if err := json.Unmarshal(got, &ov); err != nil || len(ov) != 2 {
		t.Errorf("Get object = %s (%v), want the stored object", got, err)
	}

	// Overwriting the same key replaces the entry.
	if err := s.Set(ctx, "string", "world", time.Hour); err != nil {
		t.Fatalf("Set overwrite: %v", err)
	}
	got, found, err = s.Get(ctx, "string")
	if err != nil || !found {
		t.Fatalf("Get after overwrite = (%s, %t, %v), want a hit", got, found, err)
	}
	if err := json.Unmarshal(got, &sv); err != nil || sv != "world" {
		t.Errorf("Get after overwrite = %s, want \"world\"", got)
	}

	// Unknown keys miss without error.
	if _, found, err := s.Get(ctx, "absent"); found || err != nil {
		t.Errorf("Get absent = (%t, %v), want (false, nil)", found, err)
	}
}

// TestDiskLazyTTLExpiry pins the lazy-delete acceptance criterion: an
// expired entry is gone on read AND removed from the file.
func TestDiskLazyTTLExpiry(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cur := base
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return cur })
	ctx := t.Context()
	path := diskPath(t, testKeyA, dir)

	if err := s.Set(ctx, "short", "value", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Set(ctx, "long", "value", 48*time.Hour); err != nil {
		t.Fatalf("Set long: %v", err)
	}

	// Before expiry: hits.
	cur = base.Add(59 * time.Minute)
	if _, found, err := s.Get(ctx, "short"); !found || err != nil {
		t.Fatalf("Get before expiry = (%t, %v), want a hit", found, err)
	}

	// At/after expiry: miss, and the entry is deleted from the file.
	cur = base.Add(2 * time.Hour)
	if _, found, err := s.Get(ctx, "short"); found || err != nil {
		t.Fatalf("Get after expiry = (%t, %v), want a miss without error", found, err)
	}
	file := readCacheFile(t, path)
	if _, ok := file.Entries["short"]; ok {
		t.Error("expired entry still in the cache file: lazy delete did not persist")
	}
	if _, ok := file.Entries["long"]; !ok {
		t.Error("the unexpired entry was deleted together with the expired one")
	}
	if _, found, err := s.Get(ctx, "long"); !found || err != nil {
		t.Errorf("Get long after lazy delete = (%t, %v), want a hit", found, err)
	}

	// Deleting the last entry removes the file entirely.
	if err := s.Delete(ctx, "long"); err != nil {
		t.Fatalf("Delete last: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("cache file still present after the last entry was deleted: %v", err)
	}
}

// TestDiskKeyRotationInvalidates pins the key-rotation acceptance
// criterion: a cache written under key A is not read under key B —
// different key id (different file) and, even with the file planted at
// B's path, the ciphertext stays unreadable.
func TestDiskKeyRotationInvalidates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	ctx := t.Context()

	sa := newDiskStoreFor(t, testKeyA, dir, clock)
	if err := sa.Set(ctx, "secret", "value-under-A", time.Hour); err != nil {
		t.Fatalf("Set under A: %v", err)
	}
	pathA := diskPath(t, testKeyA, dir)
	pathB := diskPath(t, testKeyB, dir)
	if pathA == pathB {
		t.Fatal("key A and key B derived the same cache file")
	}

	// B never sees A's file (its own key id points elsewhere).
	sb := newDiskStoreFor(t, testKeyB, dir, clock)
	if _, found, err := sb.Get(ctx, "secret"); found || err != nil {
		t.Fatalf("Get under rotated key = (%t, %v), want a miss without error", found, err)
	}

	// Adversarial case: A's file planted at B's path. The file identity
	// check (key_id in the file vs. the derived key id) rejects it —
	// B must never return A's plaintext.
	data, err := os.ReadFile(pathA)
	if err != nil {
		t.Fatalf("read A's file: %v", err)
	}
	if err := os.WriteFile(pathB, data, 0o600); err != nil {
		t.Fatalf("plant A's file at B's path: %v", err)
	}
	got, found, err := sb.Get(ctx, "secret")
	if found {
		t.Fatalf("rotated key read A's cache: %s", got)
	}
	if err == nil {
		t.Fatal("planted file yielded a miss without an error: the identity check is missing")
	}
	if strings.Contains(string(got), "value-under-A") {
		t.Error("A's plaintext leaked")
	}
}

// TestDiskFileModesAndPath pins the on-disk contract: the cache file
// sits at <dir>/<keyID>.json with mode 0600, the directory with 0700.
func TestDiskFileModesAndPath(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "cache") // not created yet
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now })
	ctx := t.Context()

	if err := s.Set(ctx, "k", "v", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}

	path := diskPath(t, testKeyA, dir)
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat cache file %s: %v", path, err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("cache file mode = %o, want 600", perm)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat cache dir %s: %v", dir, err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("cache dir mode = %o, want 700", perm)
	}

	// The file name is the derived key id.
	raw := mustParseKey(t, testKeyA)
	want := filepath.Join(dir, keyID(raw[:])+".json")
	if path != want {
		t.Errorf("cache path = %s, want %s", path, want)
	}
}

// TestDiskTightensLooseDirMode pins the pre-existing-directory fix
// (bug review 2): MkdirAll applies dirPerm only to directories it
// creates, so a cache directory that already exists with a looser
// mode (manual setup, restored backup, another tool) must be
// re-tightened to 0700 when the store writes.
func TestDiskTightensLooseDirMode(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "cache") // not created yet
	// Pre-create the directory looser than 0700. Chmod (not just
	// MkdirAll's perm) enforces the mode regardless of umask.
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("precondition: dir mode = %v (stat: %v), want 755", fi.Mode().Perm(), err)
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now })
	if err := s.Set(t.Context(), "k", "v", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}

	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat cache dir: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Errorf("cache dir mode = %o, want 700 (a pre-existing loose dir must be re-tightened)", perm)
	}
	// The cache file itself stays 0600.
	ff, err := os.Stat(diskPath(t, testKeyA, dir))
	if err != nil {
		t.Fatalf("stat cache file: %v", err)
	}
	if perm := ff.Mode().Perm(); perm != 0o600 {
		t.Errorf("cache file mode = %o, want 600", perm)
	}
}

// TestDiskSwapProtection pins the envelope binding: swapping two
// entries' ciphertexts (or forging the envelope k) fails
// authentication and lazily deletes the corrupted entries — no value
// is ever returned under the wrong key.
func TestDiskSwapProtection(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now })
	ctx := t.Context()
	path := diskPath(t, testKeyA, dir)

	if err := s.Set(ctx, "alpha", "value-alpha", time.Hour); err != nil {
		t.Fatalf("Set alpha: %v", err)
	}
	if err := s.Set(ctx, "beta", "value-beta", time.Hour); err != nil {
		t.Fatalf("Set beta: %v", err)
	}

	// Swap the ciphertexts between the two entries.
	file := readCacheFile(t, path)
	a := file.Entries["alpha"]
	b := file.Entries["beta"]
	file.Entries["alpha"] = cacheEntry{K: "alpha", V: b.V, C: a.C, E: a.E}
	file.Entries["beta"] = cacheEntry{K: "beta", V: a.V, C: b.C, E: b.E}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("marshal swapped file: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write swapped file: %v", err)
	}

	for _, key := range []string{"alpha", "beta"} {
		got, found, err := s.Get(ctx, key)
		if found {
			t.Errorf("Get %q after swap returned %s: swap protection failed", key, got)
		}
		if err != nil {
			t.Errorf("Get %q after swap error = %v, want a miss without error (lazy delete)", key, err)
		}
	}
	// Both corrupted entries are gone from the file.
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("swapped entries were not lazily deleted: %v", err)
	}
}

// TestDiskCorruptEntryLazyDeleted checks that an undecryptable entry
// (garbage ciphertext) is a miss and is removed — a corrupt entry must
// not poison the cache.
func TestDiskCorruptEntryLazyDeleted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now })
	ctx := t.Context()
	path := diskPath(t, testKeyA, dir)

	if err := s.Set(ctx, "good", "value", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}
	file := readCacheFile(t, path)
	file.Entries["broken"] = cacheEntry{K: "broken", V: "!!!not-base64!!!", C: now.Format(time.RFC3339Nano), E: now.Add(time.Hour).Format(time.RFC3339Nano)}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	if _, found, err := s.Get(ctx, "broken"); found || err != nil {
		t.Fatalf("Get broken = (%t, %v), want a miss without error", found, err)
	}
	file = readCacheFile(t, path)
	if _, ok := file.Entries["broken"]; ok {
		t.Error("corrupt entry still in the cache file")
	}
	if _, found, err := s.Get(ctx, "good"); !found || err != nil {
		t.Errorf("Get good after corrupt cleanup = (%t, %v), want a hit", found, err)
	}
}

// TestDiskEnvelopeShape pins the {k,v,c,e} envelope: field presence,
// plaintext k, base64 v, RFC 3339 c/e and e-c == TTL.
func TestDiskEnvelopeShape(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now })
	ctx := t.Context()

	const ttl = 2 * time.Hour
	if err := s.Set(ctx, "shaped", "value", ttl); err != nil {
		t.Fatalf("Set: %v", err)
	}
	file := readCacheFile(t, diskPath(t, testKeyA, dir))
	if file.Version != fileVersion {
		t.Errorf("file version = %d, want %d", file.Version, fileVersion)
	}
	raw := mustParseKey(t, testKeyA)
	if file.KeyID != keyID(raw[:]) {
		t.Errorf("file key id = %q, want %q", file.KeyID, keyID(raw[:]))
	}
	entry, ok := file.Entries["shaped"]
	if !ok {
		t.Fatal("entry missing")
	}
	if entry.K != "shaped" {
		t.Errorf("envelope k = %q, want %q", entry.K, "shaped")
	}
	payload, err := base64.StdEncoding.DecodeString(entry.V)
	if err != nil {
		t.Fatalf("envelope v is not base64: %v", err)
	}
	if len(payload) < minPayloadLen {
		t.Errorf("envelope payload too short: %d bytes", len(payload))
	}
	created, err := time.Parse(time.RFC3339Nano, entry.C)
	if err != nil {
		t.Fatalf("envelope c: %v", err)
	}
	expires, err := time.Parse(time.RFC3339Nano, entry.E)
	if err != nil {
		t.Fatalf("envelope e: %v", err)
	}
	if !created.Equal(now) {
		t.Errorf("envelope c = %s, want %s", created, now)
	}
	if expires.Sub(created) != ttl {
		t.Errorf("envelope e-c = %s, want %s", expires.Sub(created), ttl)
	}
}

// TestDiskClearAndDelete covers Clear (file removal) and Delete
// (single entry) including their no-op cases.
func TestDiskClearAndDelete(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now })
	ctx := t.Context()
	path := diskPath(t, testKeyA, dir)

	if err := s.Set(ctx, "one", 1, time.Hour); err != nil {
		t.Fatalf("Set one: %v", err)
	}
	if err := s.Set(ctx, "two", 2, time.Hour); err != nil {
		t.Fatalf("Set two: %v", err)
	}

	if err := s.Delete(ctx, "one"); err != nil {
		t.Fatalf("Delete one: %v", err)
	}
	if _, found, err := s.Get(ctx, "one"); found || err != nil {
		t.Errorf("Get one after delete = (%t, %v), want a miss", found, err)
	}
	if _, found, err := s.Get(ctx, "two"); !found || err != nil {
		t.Errorf("Get two after delete = (%t, %v), want a hit", found, err)
	}
	// Deleting a missing key is not an error.
	if err := s.Delete(ctx, "absent"); err != nil {
		t.Errorf("Delete absent: %v", err)
	}

	if err := s.Clear(ctx); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("cache file still present after Clear: %v", err)
	}
	// Clearing an absent file is not an error.
	if err := s.Clear(ctx); err != nil {
		t.Errorf("Clear again: %v", err)
	}
}

// TestDiskSetRejectsBadInput covers the Set validation: 0 and negative
// TTLs and empty keys are rejected.
func TestDiskSetRejectsBadInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now })
	ctx := t.Context()

	if err := s.Set(ctx, "k", "v", 0); !errors.Is(err, ErrZeroTTL) {
		t.Errorf("Set ttl 0 error = %v, want ErrZeroTTL", err)
	}
	if err := s.Set(ctx, "k", "v", -time.Second); err == nil {
		t.Error("Set negative ttl: want error")
	}
	if err := s.Set(ctx, "", "v", time.Hour); err == nil {
		t.Error("Set empty key: want error")
	}
}

// TestDiskFileIdentityHardError checks the whole-file corruption
// policy: a cache file with a foreign key id, an unknown version or
// broken JSON is a hard error (visible corruption, --clear-cache
// fixes it), never a silent miss.
func TestDiskFileIdentityHardError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now })
	ctx := t.Context()
	path := diskPath(t, testKeyA, dir)

	tests := []struct {
		name string
		data string
	}{
		{"foreign key id", `{"version":1,"key_id":"deadbeefdeadbeef","entries":{}}`},
		{"unknown version", func() string {
			raw := mustParseKey(t, testKeyA)
			return `{"version":99,"key_id":"` + keyID(raw[:]) + `","entries":{}}`
		}()},
		{"broken json", `{not json`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			if _, _, err := s.Get(ctx, "k"); err == nil {
				t.Error("Get on a corrupt file: want a hard error")
			}
			if err := s.Set(ctx, "k", "v", time.Hour); err == nil {
				t.Error("Set on a corrupt file: want a hard error")
			}
		})
	}
}

// TestDiskMissingDirIsMiss checks that reading before the cache
// directory exists is a clean miss (no error, no directory created).
func TestDiskMissingDirIsMiss(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "not-created")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newDiskStoreFor(t, testKeyA, dir, func() time.Time { return now })
	if _, found, err := s.Get(t.Context(), "k"); found || err != nil {
		t.Errorf("Get = (%t, %v), want a miss without error", found, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Error("Get created the cache directory")
	}
}

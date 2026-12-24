package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ripmav/golock/internal/lockdir"
)

const (
	// fileVersion is the cache-file format version; bump on
	// incompatible changes and reject unknown versions on read.
	fileVersion = 1
	// filePerm is the permission of cache files: the values are
	// encrypted, but the key names are plaintext structures — private
	// mode keeps the structure (and any plaintext leak) tight.
	filePerm os.FileMode = 0o600
	// dirPerm is the permission of the cache directory.
	dirPerm os.FileMode = 0o700
)

// cacheFile is the on-disk JSON document of one cache key: the header
// identifies the file format and the cache key id, entries maps every
// cache key name to its envelope.
type cacheFile struct {
	Version int                   `json:"version"`
	KeyID   string                `json:"key_id"`
	Entries map[string]cacheEntry `json:"entries"`
}

// cacheEntry is the entry envelope {k,v,c,e} of §7.3 (field names and
// types are the golock clean-room format, docs/tasks/E9S1.log.md):
//
//	k  the cache key (plaintext; duplicates the map key on purpose —
//	   the swap-protection binding, and it is sealed into the AAD)
//	v  base64(nonce || ciphertext || GCM tag) of the JSON value
//	c  createdAt, RFC 3339 Nano (UTC)
//	e  expiresAt, RFC 3339 Nano (UTC); "forever" ≈ 100 years
type cacheEntry struct {
	K string `json:"k"`
	V string `json:"v"`
	C string `json:"c"`
	E string `json:"e"`
}

// diskStore persists encrypted entries as one JSON file per cache key
// under the cache directory: <dir>/<keyID>.json, mode 0600.
//
// # Concurrency (resolved in E9S2)
//
// Every read-modify-write of the cache file (Set, Delete, Clear and
// Get's lazy delete) runs under a lockdir lock (<dir>/locks,
// name "store-<keyID>"), so concurrent golock processes sharing
// GOLOCK_CACHE_KEY serialize their writes instead of racing
// lost-update style — the E9S1 known limitation (bug review 1) is
// fixed here. Plain reads need no lock: the file is renamed
// atomically, so a reader always sees a complete old or new version.
// A write that cannot take the lock within the timeout fails loudly
// (Set/Del/Clear) or degrades to a reported cleanup error (Get's lazy
// delete); the stampede lock of the cache() resolver (E9S2) is a
// separate, per-value lock taken BEFORE the store operations.
type diskStore struct {
	dir   string
	keyID string
	enc   [keyLen]byte
	now   func() time.Time
	// lockTimeout caps the store-lock wait; zero selects the
	// lockdir default (tests shorten it).
	lockTimeout time.Duration
}

func newDiskStore(dir string, raw cacheKey, enc [keyLen]byte, now func() time.Time) *diskStore {
	return &diskStore{dir: dir, keyID: keyID(raw[:]), enc: enc, now: now}
}

// Mode reports ModeDisk.
func (s *diskStore) Mode() Mode { return ModeDisk }

func (s *diskStore) path() string { return filepath.Join(s.dir, s.keyID+".json") }

func (s *diskStore) emptyFile() *cacheFile {
	return &cacheFile{Version: fileVersion, KeyID: s.keyID, Entries: map[string]cacheEntry{}}
}

// Get returns the cached JSON value of key. A missing file is a miss;
// an expired, corrupt or foreign entry is a miss and is deleted lazily
// (the removal is persisted under the store lock; a failed removal is
// reported alongside the miss — found=false stays authoritative).
// The plain read path takes no lock (atomic rename gives readers a
// complete version); only the lazy-delete rewrite serializes.
func (s *diskStore) Get(ctx context.Context, key string) (json.RawMessage, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if key == "" {
		return nil, false, nil
	}
	file, err := s.read()
	if err != nil {
		return nil, false, err
	}
	entry, ok := file.Entries[key]
	if !ok {
		return nil, false, nil
	}
	payload, err := s.decryptEntry(key, entry)
	if err == nil {
		return json.RawMessage(payload), true, nil
	}
	// Expired, corrupt or swapped: lazy delete, then miss.
	if derr := s.discardLocked(ctx, key); derr != nil {
		return nil, false, fmt.Errorf("cache: lazy-delete expired or corrupt entry %q: %w", key, derr)
	}
	return nil, false, nil
}

// discardLocked removes key under the store lock: re-read the file,
// re-check the entry (it may have been rewritten healthily in the
// meantime) and delete it only when it is still bad.
func (s *diskStore) discardLocked(ctx context.Context, key string) error {
	return s.withFileLock(ctx, func() error {
		file, err := s.read()
		if err != nil {
			return err
		}
		entry, ok := file.Entries[key]
		if !ok {
			return nil
		}
		if _, err := s.decryptEntry(key, entry); err == nil {
			return nil // rewritten healthily meanwhile; leave it alone.
		}
		return s.discard(file, key)
	})
}

// withFileLock runs fn with the store lock of this cache file held;
// the lock serializes the read-modify-write against concurrent
// processes (E9S2, fixing the E9S1 lost-update race).
func (s *diskStore) withFileLock(ctx context.Context, fn func() error) error {
	l, err := lockdir.Acquire(ctx, lockdir.Options{
		Dir:     filepath.Join(s.dir, "locks"),
		Name:    "store-" + s.keyID,
		Timeout: s.lockTimeout,
	})
	if err != nil {
		return fmt.Errorf("cache: lock cache file %s: %w", s.path(), err)
	}
	defer func() { _ = l.Release() }()
	return fn()
}

// Set encrypts and stores value under key with the given TTL, merging
// into the existing cache file under the store lock (concurrent
// processes serialize; the E9S1 lost-update race is fixed). A lock
// that cannot be taken within the timeout is an error.
func (s *diskStore) Set(ctx context.Context, key string, value any, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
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
	sealed, err := seal(s.enc, s.keyID, key, payload)
	if err != nil {
		return err
	}
	return s.withFileLock(ctx, func() error {
		file, err := s.read()
		if err != nil {
			return err
		}
		created := s.now().UTC()
		file.Entries[key] = cacheEntry{
			K: key,
			V: sealed,
			C: created.Format(time.RFC3339Nano),
			E: created.Add(ttl).Format(time.RFC3339Nano),
		}
		return s.write(file)
	})
}

// Delete removes the entry of key; a missing key or file is not an
// error. The removal runs under the store lock.
func (s *diskStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.withFileLock(ctx, func() error {
		file, err := s.read()
		if err != nil {
			return err
		}
		if _, ok := file.Entries[key]; !ok {
			return nil
		}
		return s.discard(file, key)
	})
}

// Clear removes the cache file of this cache key entirely; a missing
// file is not an error. The removal runs under the store lock so a
// concurrent Set cannot resurrect entries into a removed file.
func (s *diskStore) Clear(ctx context.Context) error {
	_, err := removeCacheFile(ctx, s.dir, s.keyID, s.lockTimeout)
	return err
}

// removeCacheFile removes <dir>/<keyID>.json under the store lock and
// reports whether a file was removed. The lock (the E9S2 store lock,
// "store-<keyID>") serializes the removal against the concurrent
// read-modify-write operations (Set, Delete, the lazy delete), so a
// concurrent Set cannot resurrect entries into the removed file — the
// E9S2 follow-up that routed --clear-cache and `cache clear` through
// the same locked path. lockTimeout <= 0 selects the lockdir default.
func removeCacheFile(ctx context.Context, dir, keyID string, lockTimeout time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	path := filepath.Join(dir, keyID+".json")
	l, err := lockdir.Acquire(ctx, lockdir.Options{
		Dir:     filepath.Join(dir, "locks"),
		Name:    "store-" + keyID,
		Timeout: lockTimeout,
	})
	if err != nil {
		return false, fmt.Errorf("cache: lock cache file %s: %w", path, err)
	}
	defer func() { _ = l.Release() }()
	rerr := os.Remove(path)
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return false, fmt.Errorf("cache: remove cache file %s: %w", path, rerr)
	}
	return !errors.Is(rerr, os.ErrNotExist), nil
}

// decryptEntry validates and decrypts one entry. It returns the JSON
// payload or an error when the entry must be discarded: an envelope k
// mismatch, unparseable timestamps, expiry, or a ciphertext that is
// not authentic for this key and entry (swap protection, tampering,
// key rotation).
func (s *diskStore) decryptEntry(key string, entry cacheEntry) ([]byte, error) {
	if entry.K != key {
		return nil, fmt.Errorf("cache: entry %q: envelope k=%q does not match", key, entry.K)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, entry.E)
	if err != nil {
		return nil, fmt.Errorf("cache: entry %q: expires_at: %w", key, err)
	}
	if !s.now().Before(expiresAt) {
		return nil, fmt.Errorf("cache: entry %q expired at %s", key, entry.E)
	}
	if _, err := time.Parse(time.RFC3339Nano, entry.C); err != nil {
		return nil, fmt.Errorf("cache: entry %q: created_at: %w", key, err)
	}
	return open(s.enc, s.keyID, key, entry.V)
}

// read loads the cache file; a missing file yields an empty one. A
// file that cannot be parsed or whose version/key id does not match is
// a hard error (corruption the user should see — --clear-cache fixes
// it); only per-entry problems are handled lazily.
func (s *diskStore) read() (*cacheFile, error) {
	file, err := loadCacheFile(s.path(), s.keyID)
	if errors.Is(err, os.ErrNotExist) {
		return s.emptyFile(), nil
	}
	return file, err
}

// loadCacheFile reads and validates the cache file at path: JSON
// parse, format-version check and key-id check against wantKeyID. A
// missing file reports os.ErrNotExist (callers decide whether that is
// an empty file or an error).
func loadCacheFile(path, wantKeyID string) (*cacheFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("cache: read cache file %s: %w", path, err)
	}
	var file cacheFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("cache: parse cache file %s: %w", path, err)
	}
	if file.Version != fileVersion {
		return nil, fmt.Errorf("cache: cache file %s: unsupported version %d (want %d)", path, file.Version, fileVersion)
	}
	if file.KeyID != wantKeyID {
		return nil, fmt.Errorf("cache: cache file %s holds key id %q, want %q", path, file.KeyID, wantKeyID)
	}
	if file.Entries == nil {
		file.Entries = map[string]cacheEntry{}
	}
	return &file, nil
}

// discard removes key from file and persists the removal; when the
// last entry is gone the cache file is removed entirely (no stale
// empty files).
func (s *diskStore) discard(file *cacheFile, key string) error {
	delete(file.Entries, key)
	if len(file.Entries) == 0 {
		if err := os.Remove(s.path()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cache: remove cache file %s: %w", s.path(), err)
		}
		return nil
	}
	return s.write(file)
}

// write persists file atomically (temp file in the cache directory +
// rename) with mode 0600, enforcing the mode even under a restrictive
// umask; any failure cleans up the temp file. The pattern follows the
// E5S2 key-file writer (internal/encryption).
func (s *diskStore) write(file *cacheFile) (err error) {
	data, err := json.Marshal(file)
	if err != nil {
		return fmt.Errorf("cache: marshal cache file: %w", err)
	}
	data = append(data, '\n')
	if err := os.MkdirAll(s.dir, dirPerm); err != nil {
		return fmt.Errorf("cache: create cache directory %s: %w", s.dir, err)
	}
	// MkdirAll applies dirPerm only to directories it creates; a
	// pre-existing looser directory (manual setup, restored backup,
	// another tool) would keep its mode forever and expose the cache
	// listing (keyID file names) to other local users. Re-tighten it
	// best-effort: ignore ENOENT (a racing removal) and EPERM/EACCES
	// (a directory we do not own) so a directory we do not own never
	// breaks the write; any other failure surfaces instead.
	if fi, serr := os.Stat(s.dir); serr == nil && fi.Mode().Perm()&^dirPerm != 0 {
		if cerr := os.Chmod(s.dir, dirPerm); cerr != nil &&
			!errors.Is(cerr, os.ErrNotExist) && !errors.Is(cerr, os.ErrPermission) {
			return fmt.Errorf("cache: tighten cache directory %s: %w", s.dir, cerr)
		}
	}
	tmp, err := os.CreateTemp(s.dir, ".golock-cache-*.tmp")
	if err != nil {
		return fmt.Errorf("cache: create temp cache file in %s: %w", s.dir, err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()
	// Enforce the mode regardless of umask (CreateTemp already uses
	// 0600; the explicit chmod also fixes a pre-existing umask edge on
	// some platforms).
	if err = tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cache: chmod temp cache file %s: %w", tmpName, err)
	}
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cache: write temp cache file %s: %w", tmpName, err)
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cache: sync temp cache file %s: %w", tmpName, err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("cache: close temp cache file %s: %w", tmpName, err)
	}
	if err = os.Rename(tmpName, s.path()); err != nil {
		return fmt.Errorf("cache: rename temp cache file to %s: %w", s.path(), err)
	}
	return nil
}

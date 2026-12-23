package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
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
// # Concurrency (known limitation, bug review 1 of E9S1)
//
// The disk store has no inter-process locking: Set is an unlocked
// read-modify-write of the whole cache file, and Get's lazy delete
// rewrites it the same way. Two concurrent golock processes sharing
// GOLOCK_CACHE_KEY therefore race lost-update style — last writer
// wins, and one process's freshly sealed entry can be silently
// dropped (likewise a lazy delete can erase a concurrent Set). The
// consequence is bounded: a lost entry becomes a cache miss and the
// backend is re-fetched (at worst a redundant prompt) — never a wrong
// value, never plaintext, because every read re-verifies the file
// identity (key id), the envelope k and the GCM AAD. E9S2 introduces
// per-value locking (stampede lock / flock) before the cache()
// resolver performs concurrent Sets; until then this limitation is
// accepted and documented (docs/tasks/E9S1.log.md).
type diskStore struct {
	dir   string
	keyID string
	enc   [keyLen]byte
	now   func() time.Time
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
// (the removal is persisted; a failed removal is reported alongside
// the miss — found=false stays authoritative). The lazy-delete
// rewrite is an unlocked read-modify-write: see the diskStore
// concurrency note (cross-process lost-update, fixed by E9S2 locking).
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
	if derr := s.discard(file, key); derr != nil {
		return nil, false, fmt.Errorf("cache: lazy-delete expired or corrupt entry %q: %w", key, derr)
	}
	return nil, false, nil
}

// Set encrypts and stores value under key with the given TTL, merging
// into the existing cache file. The merge is an unlocked
// read-modify-write: concurrent processes sharing GOLOCK_CACHE_KEY
// can lose each other's entries (see the diskStore concurrency note —
// bounded consequence, locking lands with E9S2).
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
}

// Delete removes the entry of key; a missing key or file is not an
// error. When the last entry is removed the cache file is removed too.
func (s *diskStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := s.read()
	if err != nil {
		return err
	}
	if _, ok := file.Entries[key]; !ok {
		return nil
	}
	return s.discard(file, key)
}

// Clear removes the cache file of this cache key entirely; a missing
// file is not an error.
func (s *diskStore) Clear(_ context.Context) error {
	if err := os.Remove(s.path()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cache: remove cache file %s: %w", s.path(), err)
	}
	return nil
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
	path := s.path()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s.emptyFile(), nil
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
	if file.KeyID != s.keyID {
		return nil, fmt.Errorf("cache: cache file %s holds key id %q, want %q", path, file.KeyID, s.keyID)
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

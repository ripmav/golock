package cache

// Cache-management primitives for the `cache` command (WP E9S3):
// entry listing (metadata only — never decrypts values), the
// on-disk statistics of `cache status` and the crash-litter sweep of
// `cache clear`. The value primitives (Get/Set/Delete/Clear) live in
// disk.go/memory.go; this file adds the read-only and maintenance
// surfaces the command builds on (the E9S1/E9S2 hand-off: Dir,
// KeyIDFromEnv, ClearKey and Store.Clear).

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// EntryInfo describes one cache entry for the browser of the `cache`
// command: metadata only. The encrypted value is NEVER decrypted or
// shown here — the cache can hold resolved secret values, and
// printing them is the reveal/printenv route, not the cache-management
// route (decision, docs/tasks/E9S3.log.md).
type EntryInfo struct {
	// Key is the cache key (the map key of the file's entries).
	Key string
	// CreatedAt is the entry's creation time; the zero time reports
	// an unparseable created_at timestamp.
	CreatedAt time.Time
	// ExpiresAt is the entry's expiry; the zero time reports an
	// unparseable expires_at timestamp (such an entry is not live).
	ExpiresAt time.Time
	// ValueLen is the size in bytes of the encrypted value payload
	// (nonce+ciphertext+GCM tag, base64-decoded from the envelope v);
	// -1 reports a value that is not valid base64 (a corrupt entry).
	ValueLen int
}

// ListEntries returns the entries of the cache file of keyID under
// dir, sorted by key. It is strictly read-only: no lock, no lazy
// delete — expired or corrupt entries are listed as they are (the
// browser shows them; the store's lazy delete removes them on the
// next read). A missing cache file yields an empty list; a file that
// cannot be parsed or whose version/key id does not match is an error
// (the same hard errors as the store's read path — `cache clear`
// fixes them).
func ListEntries(dir, keyID string) ([]EntryInfo, error) {
	file, err := loadCacheFile(filepath.Join(dir, keyID+".json"), keyID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries := make([]EntryInfo, 0, len(file.Entries))
	for key, entry := range file.Entries {
		info := EntryInfo{Key: key, ValueLen: -1}
		if t, perr := time.Parse(time.RFC3339Nano, entry.C); perr == nil {
			info.CreatedAt = t
		}
		if t, perr := time.Parse(time.RFC3339Nano, entry.E); perr == nil {
			info.ExpiresAt = t
		}
		if payload, berr := base64.StdEncoding.DecodeString(entry.V); berr == nil {
			info.ValueLen = len(payload)
		}
		entries = append(entries, info)
	}
	slices.SortFunc(entries, func(a, b EntryInfo) int { return strings.Compare(a.Key, b.Key) })
	return entries, nil
}

// Stats is the on-disk cache report of `cache status` (WP E9S3): the
// cache location, the state of the current cache key's file and the
// totals of the whole cache directory (all cache keys — including
// files of rotated-away keys, which are invisible to the current key
// but still occupy disk space).
type Stats struct {
	// Dir is the cache directory.
	Dir string
	// KeyID is the cache file name of the current cache key
	// (GOLOCK_CACHE_KEY); empty when no key is set.
	KeyID string
	// File is the path of the current key's cache file; empty when
	// no key is set.
	File string
	// Exists reports whether the current key's cache file exists.
	Exists bool
	// Size is the size of the current key's cache file in bytes
	// (0 when the file is absent).
	Size int64
	// Entries is the number of entries in the current key's cache
	// file, including expired and corrupt ones.
	Entries int
	// Expired is the number of those entries that are past expiry or
	// carry an unparseable expiry — the entries that are not live.
	Expired int
	// Files is the number of cache files (*.json regular files) in
	// Dir — all cache keys.
	Files int
	// Bytes is the total size in bytes of those cache files.
	Bytes int64
}

// CollectStats gathers the `cache status` report from the environment:
// the cache directory (Dir), the current cache key (KeyIDFromEnv — no
// key set yields an empty KeyID, not an error; a malformed key is an
// error) and the directory totals. The current key's file is read with
// the store's strictness: a corrupt file is an error (`cache clear`
// fixes it), a missing file reports zero entries and zero bytes.
func CollectStats(getenv func(string) string) (Stats, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	dir, err := Dir(getenv)
	if err != nil {
		return Stats{}, err
	}
	stats := Stats{Dir: dir}
	keyID, keyErr := KeyIDFromEnv(getenv)
	switch {
	case keyErr == nil:
		stats.KeyID = keyID
		stats.File = filepath.Join(dir, keyID+".json")
	case errors.Is(keyErr, ErrNoKey):
		// No cache key: report the directory totals only.
	default:
		return Stats{}, keyErr
	}
	if stats.KeyID != "" {
		if fi, serr := os.Stat(stats.File); serr == nil {
			stats.Exists = true
			stats.Size = fi.Size()
		} else if !errors.Is(serr, os.ErrNotExist) {
			return Stats{}, fmt.Errorf("cache: stat cache file %s: %w", stats.File, serr)
		}
		entries, lerr := ListEntries(dir, keyID)
		if lerr != nil {
			return Stats{}, lerr
		}
		now := time.Now()
		for _, e := range entries {
			stats.Entries++
			if e.ExpiresAt.IsZero() || !now.Before(e.ExpiresAt) {
				stats.Expired++
			}
		}
	}
	// Directory totals: the regular *.json cache files directly under
	// dir (the locks/ subdirectory and crash litter are not cache
	// data; `cache clear` sweeps the litter).
	dirEntries, rerr := os.ReadDir(dir)
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			return stats, nil // no cache directory yet: empty report.
		}
		return Stats{}, fmt.Errorf("cache: read cache directory %s: %w", dir, rerr)
	}
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		fi, ierr := de.Info()
		if ierr != nil || !fi.Mode().IsRegular() {
			continue
		}
		stats.Files++
		stats.Bytes += fi.Size()
	}
	return stats, nil
}

// SweepLitter removes the crash litter of the cache directory and
// returns the removed paths, sorted:
//
//   - <dir>/.golock-cache-*.tmp — the temp files of an interrupted
//     atomic cache-file write (the writer died before the rename).
//     A temp file younger than minTempFileAge is NOT swept: it is a
//     concurrent writer's in-flight atomic write, not crash litter
//     (genuine litter is by definition old — its writer died);
//   - <dir>/locks/*.lock.stale-<ns> — the quarantine directories of
//     the lockdir stale reclaim (a reclaimer died between the atomic
//     rename and the removal).
//
// Only these two exact patterns are matched: cache files (*.json),
// lock directories and anything else are never touched. A missing
// cache or locks directory is not an error (nothing to sweep). The
// sweep is the maintenance action of `cache clear` (decision,
// docs/tasks/E9S3.log.md; the E9S2 follow-up named cache clear as the
// natural sweep point): crash litter has no other removal route. On
// an error the removed paths collected so far are still returned, so
// a caller CAN report what was actually swept even when the sweep
// failed partway (whether it prints that report is the caller's
// choice, not this contract).
func SweepLitter(dir string) ([]string, error) {
	var removed []string
	// Temp files of interrupted atomic writes, directly under dir.
	if dirEntries, err := os.ReadDir(dir); err == nil {
		for _, de := range dirEntries {
			name := de.Name()
			if de.IsDir() || !strings.HasPrefix(name, ".golock-cache-") || !strings.HasSuffix(name, ".tmp") {
				continue
			}
			// Skip a young temp file: the sweep runs WITHOUT the store
			// lock (cache.go calls it after the clear), so a concurrent
			// atomic writer may hold a fresh CreateTemp file whose
			// rename would fail if we removed it. An unreadable mtime
			// does not protect the file — a temp of unknown age is
			// treated as litter and swept.
			if fi, ierr := de.Info(); ierr == nil && time.Since(fi.ModTime()) < minTempFileAge {
				continue
			}
			path := filepath.Join(dir, name)
			if rerr := os.Remove(path); rerr != nil {
				if errors.Is(rerr, os.ErrNotExist) {
					continue // raced away between the listing and the removal.
				}
				return removed, fmt.Errorf("cache: sweep temp file %s: %w", path, rerr)
			}
			removed = append(removed, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("cache: sweep cache directory %s: %w", dir, err)
	}
	// Quarantine leftovers of the lockdir stale reclaim.
	lockDir := filepath.Join(dir, "locks")
	if lockEntries, err := os.ReadDir(lockDir); err == nil {
		for _, de := range lockEntries {
			if !isStaleQuarantine(de.Name()) {
				continue
			}
			path := filepath.Join(lockDir, de.Name())
			if rerr := os.RemoveAll(path); rerr != nil {
				return removed, fmt.Errorf("cache: sweep stale lock %s: %w", path, rerr)
			}
			removed = append(removed, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		// Keep the removed paths collected so far: the report of an
		// already-successful part of the sweep must not be lost (the
		// hard error itself stays — sweepLitter documents it).
		return removed, fmt.Errorf("cache: sweep lock directory %s: %w", lockDir, err)
	}
	slices.Sort(removed)
	return removed, nil
}

// minTempFileAge is the age at which an interrupted-write temp file
// (.golock-cache-*.tmp) counts as crash litter: a concurrent atomic
// writer's temp file is young (the write-and-rename window is
// milliseconds), while genuine litter is old by definition (its
// writer died). A few seconds covers even a heavily loaded machine.
// The cost of a too-small value is that the sweep may remove a
// concurrent writer's in-flight temp file, failing its rename with a
// spurious ENOENT — exactly the failure this constant exists to
// prevent, so do NOT lower it for tidiness. The cost of a too-large
// value is a litter file surviving one sweep (the next `cache clear`
// removes it) and a longer delay for orphan cleanup — bounded and
// harmless.
const minTempFileAge = 5 * time.Second

// isStaleQuarantine reports whether name is a lockdir quarantine
// directory left by an interrupted stale reclaim: the reclaim renames
// a stale lock to "<hash>.lock.stale-<unix-nanos>" before removing it
// (internal/lockdir), so a crash in between leaves exactly that shape
// behind. The digit check keeps the match exact — unrelated files that
// merely mention "stale" are never touched.
func isStaleQuarantine(name string) bool {
	const marker = ".lock.stale-"
	_, after, ok := strings.Cut(name, marker)
	if !ok {
		return false
	}
	digits := after
	if digits == "" {
		return false
	}
	for i := range len(digits) {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

// Package cache implements golock's generic value cache (WP E9S1,
// functional analysis §7.3): secret-backend calls are slow, the cache
// makes repeat runs fast and prevents prompt stampedes.
//
// The store is a generic key/value cache (not just env values): values
// are JSON documents, keys are arbitrary non-empty strings. On disk the
// store keeps one JSON file per cache key under the cache directory
//
//	$XDG_CONFIG_HOME/golock/cache/<keyID>.json   (XDG set)
//	$HOME/.config/golock/cache/<keyID>.json      (fallback)
//
// shared across projects per user (D8/D9 naming: golock-flavored
// paths and GOLOCK_CACHE_KEY, never varlock's — ADR 0002 clean-room).
// Only values are encrypted; keys are plaintext structures.
//
// # Value encryption (decision, docs/tasks/E9S1.log.md)
//
// Cache values are encrypted with AES-256-GCM under a symmetric
// 256-bit key from GOLOCK_CACHE_KEY (64 hex characters) — the
// "local-encrypt resp. cache key" model of §7.3, NOT the E5 ECIES key
// pairs (internal/encryption): the cache needs a cheap, rotatable,
// symmetric key whose GCM AAD can bind each ciphertext to its entry
// (swap protection), which the ECIES envelope cannot express. The raw
// key is domain-separated by HKDF-SHA256 (salt "golock-cache-v1"), so
// the same secret reused as _GOLOCK_ENV_KEY never yields the same
// cache key. The AES-256-GCM construction follows the proven E6S1
// pattern (internal/blobcrypto), but blobcrypto stays untouched: its
// envelope fixes the AAD magic, the cache needs a per-entry AAD.
//
// # Envelope (decision, docs/tasks/E9S1.log.md)
//
// The on-disk file is {"version", "key_id", "entries"}; each entry is
// the envelope {k,v,c,e} of §7.3:
//
//	k  cache key (plaintext; also the map key — the duplication is
//	   the swap-protection binding)
//	v  base64(nonce || ciphertext || GCM tag) of the JSON value; the
//	   GCM AAD binds "golock-cache-entry-v1" + keyID + k, so swapping
//	   ciphertexts between entries (or files) fails authentication
//	c  createdAt (RFC 3339 Nano, UTC)
//	e  expiresAt (RFC 3339 Nano, UTC); "forever" ≈ 100 years
//
// # Invalidation (WP E9S1 scope)
//
//   - TTL: lazy delete — an expired entry is removed on read.
//   - Key rotation: a new GOLOCK_CACHE_KEY derives a new keyID (and a
//     new encryption key), so the old cache file is neither found nor
//     readable; old files are discarded by `--clear-cache`/`cache clear`
//     (E9S3).
//   - Undecryptable entries (tampering, foreign ciphertext): treated
//     as a miss and lazily deleted — a corrupt entry must not poison
//     the cache.
//
// Per-value locking / stampede prevention (atomic mkdir, owner JSON,
// liveness, stale reclaim, fail-open) is E9S2, the cache() resolver is
// E9S2 and the `cache` command is E9S3 — this package is the store,
// the TTL parser and the mode selection only.
package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// KeyEnvVar is the environment variable carrying the cache key: 256
// bits as 64 hex characters (upper- or lowercase). D9 naming —
// deliberately not varlock's _VARLOCK_CACHE_KEY (ADR 0002).
const KeyEnvVar = "GOLOCK_CACHE_KEY"

// ForeverTTL is the "forever" TTL: ≈ 100 years (§7.3), realized as
// 100 × 365 days.
const ForeverTTL = 100 * 365 * 24 * time.Hour

const (
	// appConfigDirName is the golock config directory name under the
	// XDG config home (D9).
	appConfigDirName = "golock"
	// cacheDirName is the cache subdirectory of the config dir.
	cacheDirName = "cache"
)

// Errors reported by this package.
var (
	// ErrZeroTTL reports a TTL that is not greater than zero: "0" is
	// rejected (§7.3), negative durations with it.
	ErrZeroTTL = errors.New("cache: TTL must be greater than zero")

	// ErrNoKey reports a missing cache key where one is required
	// (explicit disk mode, --clear-cache with the disk route).
	ErrNoKey = errors.New("cache: no cache key set (" + KeyEnvVar + ")")

	// ErrInvalidKey reports a cache key that is not exactly 64 hex
	// characters. Error messages never echo the key material.
	ErrInvalidKey = errors.New("cache: invalid cache key")

	// ErrDecrypt reports a failed decryption: the ciphertext was
	// tampered with, bound to another key/entry, or the key does not
	// match.
	ErrDecrypt = errors.New("cache: decryption failed")
)

// Mode selects the cache backend (functional analysis §7.3): auto,
// memory, disk or disabled.
type Mode string

// The four cache modes.
const (
	// ModeAuto applies the auto policy (see Open).
	ModeAuto Mode = "auto"
	// ModeMemory keeps entries in-process only (never persisted).
	ModeMemory Mode = "memory"
	// ModeDisk persists entries under the cache directory; requires a
	// valid GOLOCK_CACHE_KEY.
	ModeDisk Mode = "disk"
	// ModeDisabled turns caching off entirely (every Get is a miss).
	ModeDisabled Mode = "disabled"
)

// ParseMode parses a mode name (case-insensitive, surrounding space
// ignored); the empty string is invalid (use the zero Mode with Open,
// which selects auto).
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case ModeAuto:
		return ModeAuto, nil
	case ModeMemory:
		return ModeMemory, nil
	case ModeDisk:
		return ModeDisk, nil
	case ModeDisabled:
		return ModeDisabled, nil
	default:
		return "", fmt.Errorf("cache: unknown cache mode %q (want auto, memory, disk or disabled)", s)
	}
}

// Store is a generic key/value cache. Values are JSON documents: Set
// marshals the value, Get returns the stored JSON bytes. Expired and
// undecryptable entries are deleted lazily on read; found=false on a
// miss is authoritative, a non-nil error alongside it only reports a
// failed lazy cleanup.
type Store interface {
	// Get returns the cached JSON value of key; found is false when
	// the key is unknown, expired or undecryptable.
	Get(ctx context.Context, key string) (json.RawMessage, bool, error)
	// Set stores value (marshalled as JSON) under key with the given
	// TTL; the TTL must be greater than zero (0 is rejected).
	Set(ctx context.Context, key string, value any, ttl time.Duration) error
	// Delete removes the entry of key; a missing key is not an error.
	Delete(ctx context.Context, key string) error
	// Clear removes every entry of this store (the whole cache file
	// of the disk store).
	Clear(ctx context.Context) error
	// Mode reports the effective mode of the store.
	Mode() Mode
}

// Options configures Open; the zero value selects auto mode with
// production defaults.
type Options struct {
	// Mode selects the cache backend; the empty string selects
	// ModeAuto.
	Mode Mode
	// SkipCache forces the disabled store regardless of Mode
	// (--skip-cache, WP E9S1).
	SkipCache bool
	// Dir overrides the cache directory (tests); empty selects
	// Dir(getenv).
	Dir string
	// Getenv reads environment variables (GOLOCK_CACHE_KEY, CI,
	// XDG_CONFIG_HOME); nil selects os.Getenv.
	Getenv func(string) string
	// Now supplies the current time for TTL expiry; nil selects
	// time.Now.
	Now func() time.Time
}

// Open returns the Store selected by opts (the mode resolution and the
// auto policy are documented on Open). It fails when disk caching is
// selected without a valid cache key.
func Open(opts Options) (Store, error) {
	if opts.SkipCache {
		return &disabledStore{}, nil
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	mode := opts.Mode
	if mode == "" {
		mode = ModeAuto
	}

	var wantDisk bool
	switch mode {
	case ModeDisabled:
		return &disabledStore{}, nil
	case ModeMemory:
		return newMemoryStore(now), nil
	case ModeDisk:
		wantDisk = true
	case ModeAuto:
		am, err := autoMode(getenv)
		if err != nil {
			return nil, err
		}
		wantDisk = am == ModeDisk
	default:
		return nil, fmt.Errorf("cache: unknown cache mode %q", mode)
	}
	if !wantDisk {
		return newMemoryStore(now), nil
	}

	raw, err := keyFromEnv(getenv)
	if err != nil {
		return nil, err
	}
	enc, err := deriveEncKey(raw[:])
	if err != nil {
		return nil, err
	}
	dir := opts.Dir
	if dir == "" {
		if dir, err = Dir(getenv); err != nil {
			return nil, err
		}
	}
	return newDiskStore(dir, raw, enc, now), nil
}

// autoMode applies the auto policy of §7.3 (golock interpretation,
// docs/tasks/E9S1.log.md):
//
//  1. a native backend is available and the process is not CI → disk
//     (the backend holds the cache key). golock has no native backend
//     yet — ADR 0005: the file backend is the only one, hardware
//     backends (keychain, secure enclave) are backlog E14 — so
//     nativeBackend reports false and this branch is unreachable
//     today; it exists so the policy is complete when E14 lands.
//  2. GOLOCK_CACHE_KEY is set → disk (a set-but-invalid key fails
//     loudly in Open, never a silent downgrade to memory).
//  3. otherwise → memory (no persistence without a key).
func autoMode(getenv func(string) string) (Mode, error) {
	if nativeBackend(getenv) && !isCI(getenv) {
		return ModeDisk, nil
	}
	if getenv(KeyEnvVar) != "" {
		return ModeDisk, nil
	}
	return ModeMemory, nil
}

// nativeBackend reports whether golock runs with a native (OS
// keychain / hardware) secret backend that can hold the cache key
// securely. ADR 0005: the file backend is the only backend; hardware
// backends are backlog (E14) — so this is false until one lands. The
// getenv parameter is reserved for backend detection.
func nativeBackend(getenv func(string) string) bool {
	_ = getenv
	return false
}

// isCI reports whether the process runs in CI: the CI environment
// variable is "1" or "true" (case-insensitive) — the common
// convention (GitHub Actions, GitLab CI, …).
func isCI(getenv func(string) string) bool {
	v := getenv("CI")
	return v == "1" || strings.EqualFold(v, "true")
}

// Dir returns the golock cache directory:
//
//	$XDG_CONFIG_HOME/golock/cache   if XDG_CONFIG_HOME is set to an
//	                               absolute path
//	$HOME/.config/golock/cache      otherwise
//
// The resolution mirrors encryption.ConfigDir (same XDG rules); it is
// duplicated here to keep internal/cache independent of
// internal/encryption. The varlock legacy paths are deliberately NOT
// part of the chain (ADR 0002/D8, clean-room).
func Dir(getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if xdg := getenv("XDG_CONFIG_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, appConfigDirName, cacheDirName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cache: resolve home dir for cache fallback: %w", err)
	}
	return filepath.Join(home, ".config", appConfigDirName, cacheDirName), nil
}

// KeyIDFromEnv derives the cache file name (key id) of the cache key
// in the environment; it fails with ErrNoKey when no key is set and
// ErrInvalidKey on a malformed one (exported for --clear-cache and
// the future `cache status`, E9S3).
func KeyIDFromEnv(getenv func(string) string) (string, error) {
	raw, err := keyFromEnv(getenv)
	if err != nil {
		return "", err
	}
	return keyID(raw[:]), nil
}

// ClearKey deletes the cache file of the cache key in the environment
// (the --clear-cache action, WP E9S1). It reports whether a file was
// removed; without a cache key set it removes nothing and succeeds
// (ErrNoKey is not an error here — the message route decides what to
// tell the user), while a malformed key is a hard error. Since E9S3
// the removal runs under the store lock (the same locked path as
// diskStore.Clear and `cache clear`), so a concurrent Set cannot
// resurrect entries into the removed file (the E9S2 follow-up).
func ClearKey(ctx context.Context, getenv func(string) string) (bool, error) {
	id, err := KeyIDFromEnv(getenv)
	if err != nil {
		if errors.Is(err, ErrNoKey) {
			return false, nil
		}
		return false, err
	}
	dir, err := Dir(getenv)
	if err != nil {
		return false, err
	}
	return removeCacheFile(ctx, dir, id, 0)
}

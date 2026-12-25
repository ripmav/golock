package commands

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/cache"
	"github.com/ripmav/golock/internal/cli"
)

// testCacheKey is a valid 64-hex test cache key (256 bit).
var testCacheKey = strings.Repeat("33", 32)

// TestApplyCacheFlagsClearsCurrentKey covers the --clear-cache action:
// the cache file of the current cache key is removed and the status
// goes to stderr.
func TestApplyCacheFlagsClearsCurrentKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	getenv := func(name string) string {
		switch name {
		case cache.KeyEnvVar:
			return testCacheKey
		case "XDG_CONFIG_HOME":
			return dir
		}
		return ""
	}

	// Write a cache file through the store (same environment route).
	s, err := cache.Open(cache.Options{Mode: cache.ModeDisk, Getenv: getenv, Now: time.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Set(t.Context(), "k", "v", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}
	id, err := cache.KeyIDFromEnv(getenv)
	if err != nil {
		t.Fatalf("KeyIDFromEnv: %v", err)
	}
	path := filepath.Join(dir, "golock", "cache", id+".json")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("cache file not written: %v", err)
	}

	var errBuf bytes.Buffer
	if err := applyCacheFlags(&CacheFlags{ClearCache: true}, &errBuf, getenv); err != nil {
		t.Fatalf("applyCacheFlags: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("cache file still present after --clear-cache: %v", err)
	}
	if !strings.Contains(errBuf.String(), "cleared") {
		t.Errorf("stderr = %q, want a cleared status", errBuf.String())
	}
}

// TestApplyCacheFlagsNoKey warns and continues when no cache key is
// set (nothing scoped to clear; the full clear is E9S3's `cache clear`).
// Pins the exact warning: it must not morph into the "nothing to
// clear" message of the key-set-but-no-file case.
func TestApplyCacheFlagsNoKey(t *testing.T) {
	t.Parallel()
	var errBuf bytes.Buffer
	err := applyCacheFlags(&CacheFlags{ClearCache: true}, &errBuf, func(string) string { return "" })
	if err != nil {
		t.Fatalf("applyCacheFlags without key: %v", err)
	}
	want := "warning: --clear-cache: no cache key set (" + cache.KeyEnvVar + "); nothing cleared\n"
	if errBuf.String() != want {
		t.Errorf("stderr = %q, want %q", errBuf.String(), want)
	}
}

// TestApplyCacheFlagsKeySetNoFile pins the diagnostic split for the
// two "nothing removed" cases (bug review 1): ClearKey reports
// removed=false both when no key is set and when the key IS set but
// its cache file does not exist yet. With the key set and no cache
// file, --clear-cache must say there is nothing to clear (the file is
// absent) — it must NOT claim the key is unset. The message must
// never echo the key material.
func TestApplyCacheFlagsKeySetNoFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	getenv := func(name string) string {
		switch name {
		case cache.KeyEnvVar:
			return testCacheKey
		case "XDG_CONFIG_HOME":
			return dir
		}
		return ""
	}

	// Key set, cache file absent (nothing ever written).
	var errBuf bytes.Buffer
	if err := applyCacheFlags(&CacheFlags{ClearCache: true}, &errBuf, getenv); err != nil {
		t.Fatalf("applyCacheFlags with key set but no cache file: %v", err)
	}
	want := "cache: nothing to clear (no cache file for the current cache key)\n"
	if errBuf.String() != want {
		t.Errorf("stderr = %q, want %q", errBuf.String(), want)
	}
	if strings.Contains(errBuf.String(), "no cache key set") {
		t.Error("stderr wrongly claims the cache key is unset")
	}
	if strings.Contains(errBuf.String(), testCacheKey) {
		t.Error("stderr echoes the cache key material")
	}

	// A second run reports the same message (the file is still absent).
	errBuf.Reset()
	if err := applyCacheFlags(&CacheFlags{ClearCache: true}, &errBuf, getenv); err != nil {
		t.Fatalf("applyCacheFlags second run: %v", err)
	}
	if got := errBuf.String(); got != want {
		t.Errorf("second run stderr = %q, want %q", got, want)
	}
}

// TestApplyCacheFlagsInvalidKey fails loudly on a malformed cache key.
func TestApplyCacheFlagsInvalidKey(t *testing.T) {
	t.Parallel()
	var errBuf bytes.Buffer
	err := applyCacheFlags(&CacheFlags{ClearCache: true}, &errBuf, func(name string) string {
		if name == cache.KeyEnvVar {
			return "broken"
		}
		return ""
	})
	if !errors.Is(err, cache.ErrInvalidKey) {
		t.Errorf("applyCacheFlags error = %v, want ErrInvalidKey", err)
	}
}

// TestApplyCacheFlagsInactive checks the no-flag path: nothing happens.
func TestApplyCacheFlagsInactive(t *testing.T) {
	t.Parallel()
	var errBuf bytes.Buffer
	err := applyCacheFlags(&CacheFlags{}, &errBuf, func(string) string { return testCacheKey })
	if err != nil {
		t.Fatalf("applyCacheFlags inactive: %v", err)
	}
	if errBuf.Len() != 0 {
		t.Errorf("stderr = %q, want empty", errBuf.String())
	}
}

// TestLockCommandCacheFlags exercises the flag surface end-to-end via
// the cli skeleton: --clear-cache removes the current key's cache file
// (status on stderr, exit 0), --skip-cache parses and is inert for
// lock, and --clear-cache without a key warns instead of failing.
// Not parallel: the test manipulates the process environment.
func TestLockCommandCacheFlags(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv(cache.KeyEnvVar, testCacheKey)

	// Write a cache file through the production environment route.
	s, err := cache.Open(cache.Options{Mode: cache.ModeDisk, Now: time.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Set(t.Context(), "k", "v", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}
	id, err := cache.KeyIDFromEnv(nil)
	if err != nil {
		t.Fatalf("KeyIDFromEnv: %v", err)
	}
	path := filepath.Join(dir, "golock", "cache", id+".json")

	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLockCommand(&outBuf, &errBuf))

	// --clear-cache: clears the file, exit 0.
	errBuf.Reset()
	if code := cli.New(reg).Run([]string{"lock", "--clear-cache"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("lock --clear-cache exit = %d (stderr: %s)", code, errBuf.String())
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("cache file still present after lock --clear-cache: %v", err)
	}
	if !strings.Contains(errBuf.String(), "cleared") {
		t.Errorf("stderr = %q, want a cleared status", errBuf.String())
	}

	// --skip-cache: parses, inert for lock, exit 0.
	errBuf.Reset()
	if code := cli.New(reg).Run([]string{"lock", "--skip-cache"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("lock --skip-cache exit = %d (stderr: %s)", code, errBuf.String())
	}

	// --clear-cache without a key: warning, exit 0.
	t.Setenv(cache.KeyEnvVar, "")
	errBuf.Reset()
	if code := cli.New(reg).Run([]string{"lock", "--clear-cache"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("lock --clear-cache without key exit = %d (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "warning") {
		t.Errorf("stderr = %q, want a warning", errBuf.String())
	}
}

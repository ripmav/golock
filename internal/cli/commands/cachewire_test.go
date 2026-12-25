package commands

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cache"
	"github.com/ripmav/golock/internal/cli"
)

// The cache() resolver is wired into every resolve engine (E9S2):
// these tests drive the real CLI (kong skeleton) over a temp project
// with a cache() value and check the store side effects.

// setupCacheWireEnv points HOME/XDG_CONFIG_HOME at temp dirs, sets a
// valid GOLOCK_CACHE_KEY and creates a temp project whose .env.schema
// caches an exec value. It returns the project and XDG dirs.
func setupCacheWireEnv(t *testing.T) (projDir, xdgDir string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv(cache.KeyEnvVar, strings.Repeat("ef", 32))
	proj := t.TempDir()
	schema := "SECRET=cache($(echo hunter2),ttl=1h)\n"
	if err := os.WriteFile(filepath.Join(proj, ".env.schema"), []byte(schema), 0o600); err != nil {
		t.Fatalf("write .env.schema: %v", err)
	}
	return proj, xdg
}

// cacheFiles counts the cache files of the current cache key under an
// XDG config dir.
func cacheFiles(t *testing.T, xdgDir string) int {
	t.Helper()
	id, err := cache.KeyIDFromEnv(os.Getenv)
	if err != nil {
		t.Fatalf("key id: %v", err)
	}
	path := filepath.Join(xdgDir, "golock", "cache", id+".json")
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatalf("stat cache file: %v", err)
	}
	return 1
}

// runLoadCLI runs `golock load <projDir> [extra...]` and returns the
// exit code and the stdout.
func runLoadCLI(t *testing.T, projDir string, extra ...string) (int, string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&outBuf, &errBuf))
	args := append([]string{"load", projDir}, extra...)
	code := cli.New(reg).Run(args, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("load %v exit = %d, want 0 (stderr: %s)", extra, code, errBuf.String())
	}
	return code, outBuf.String()
}

// TestLoadCommandCacheResolverEndToEnd: a cache() value resolves
// through the wired store — the value is rendered and the cache file
// of the current cache key appears.
func TestLoadCommandCacheResolverEndToEnd(t *testing.T) {
	proj, xdg := setupCacheWireEnv(t)
	if cacheFiles(t, xdg) != 0 {
		t.Fatal("cache file exists before the first load")
	}
	_, out := runLoadCLI(t, proj)
	if !strings.Contains(out, "hunter2") {
		t.Errorf("stdout = %q, want the resolved value", out)
	}
	if cacheFiles(t, xdg) != 1 {
		t.Errorf("cache files after load = %d, want 1", cacheFiles(t, xdg))
	}
	// A second load hits the cache (same result, file still there).
	_, out2 := runLoadCLI(t, proj)
	if !strings.Contains(out2, "hunter2") {
		t.Errorf("second load stdout = %q, want the resolved value", out2)
	}
	if cacheFiles(t, xdg) != 1 {
		t.Errorf("cache files after second load = %d, want 1", cacheFiles(t, xdg))
	}
}

// TestLoadCommandSkipCacheBypassesStore: --skip-cache resolves the
// cache() value WITHOUT touching the store (no cache file), and the
// normal run afterwards still fills it.
func TestLoadCommandSkipCacheBypassesStore(t *testing.T) {
	proj, xdg := setupCacheWireEnv(t)
	_, out := runLoadCLI(t, proj, "--skip-cache")
	if !strings.Contains(out, "hunter2") {
		t.Errorf("stdout = %q, want the resolved value", out)
	}
	if cacheFiles(t, xdg) != 0 {
		t.Error("--skip-cache touched the cache store (cache file created)")
	}
	// Without the flag the store is used.
	runLoadCLI(t, proj)
	if cacheFiles(t, xdg) != 1 {
		t.Errorf("cache files after the normal run = %d, want 1", cacheFiles(t, xdg))
	}
}

// TestLoadCommandCacheWithoutKeyUsesMemory: without GOLOCK_CACHE_KEY
// the auto policy selects the memory store — cache() still resolves
// (in-process), no cache file is written and the command succeeds.
func TestLoadCommandCacheWithoutKeyUsesMemory(t *testing.T) {
	proj, xdg := setupCacheWireEnv(t)
	t.Setenv(cache.KeyEnvVar, "") // unset: the auto policy falls to memory.
	_, out := runLoadCLI(t, proj)
	if !strings.Contains(out, "hunter2") {
		t.Errorf("stdout = %q, want the resolved value", out)
	}
	// No cache key → no cache file anywhere under the cache dir.
	if entries, err := os.ReadDir(filepath.Join(xdg, "golock", "cache")); err == nil && len(entries) > 0 {
		t.Error("memory-mode cache() wrote cache files")
	}
}

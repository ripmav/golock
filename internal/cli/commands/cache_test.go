package commands

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/cache"
	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/lockdir"
)

// The cache command acceptance tests (WP E9S3): status output, clear
// scope (--yes without TTY, clear under the store lock, sweep) and the
// TTY browser. The command runs through the full CLI stack (registry +
// kong + command) with the cache redirected into a temp dir via
// $XDG_CONFIG_HOME and $GOLOCK_CACHE_KEY; the TTY/stdin dependencies
// are injected through cacheEnv.

// cacheTestKey is the valid 64-hex test cache key of these tests (the
// package's cacheflags_test.go defines testCacheKey; a distinct name
// keeps the two suites independent).
var cacheTestKey = strings.Repeat("44", 32)

// cacheTestEnv holds the temp environment of one test run: the XDG
// home, the resolved cache dir and the current key id.
type cacheTestEnv struct {
	xdg      string
	cacheDir string
	keyID    string
}

// setupCacheTest points the process environment at a fresh temp XDG
// home with the test cache key set; returns the resolved cache env.
func setupCacheTest(t *testing.T) cacheTestEnv {
	t.Helper()
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv(cache.KeyEnvVar, cacheTestKey)
	dir, err := cache.Dir(os.Getenv)
	if err != nil {
		t.Fatalf("cache.Dir: %v", err)
	}
	id, err := cache.KeyIDFromEnv(os.Getenv)
	if err != nil {
		t.Fatalf("cache.KeyIDFromEnv: %v", err)
	}
	return cacheTestEnv{xdg: xdg, cacheDir: dir, keyID: id}
}

// setupCacheTestNoKey points the process environment at a fresh temp
// XDG home WITHOUT a cache key.
func setupCacheTestNoKey(t *testing.T) cacheTestEnv {
	t.Helper()
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv(cache.KeyEnvVar, "")
	dir, err := cache.Dir(os.Getenv)
	if err != nil {
		t.Fatalf("cache.Dir: %v", err)
	}
	return cacheTestEnv{xdg: xdg, cacheDir: dir}
}

// seed writes the given entries (key -> value, TTL) into the current
// key's cache file through the disk store (the production route).
func (e cacheTestEnv) seed(t *testing.T, entries map[string]any, ttl time.Duration) {
	t.Helper()
	s, err := cache.Open(cache.Options{Mode: cache.ModeDisk})
	if err != nil {
		t.Fatalf("cache.Open: %v", err)
	}
	ctx := t.Context()
	for key, value := range entries {
		if err := s.Set(ctx, key, value, ttl); err != nil {
			t.Fatalf("cache Set %q: %v", key, err)
		}
	}
}

// expireEntry rewrites one entry's expires_at into the past (JSON
// surgery on the store's file — the deterministic way to get an
// expired entry without sleeping).
func (e cacheTestEnv) expireEntry(t *testing.T, key string) {
	t.Helper()
	path := filepath.Join(e.cacheDir, e.keyID+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read cache file: %v", err)
	}
	var file struct {
		Version int    `json:"version"`
		KeyID   string `json:"key_id"`
		Entries map[string]struct {
			K string `json:"k"`
			V string `json:"v"`
			C string `json:"c"`
			E string `json:"e"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("parse cache file: %v", err)
	}
	entry, ok := file.Entries[key]
	if !ok {
		t.Fatalf("entry %q not in the cache file", key)
	}
	entry.E = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	file.Entries[key] = entry
	out, err := json.Marshal(&file)
	if err != nil {
		t.Fatalf("marshal cache file: %v", err)
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o600); err != nil {
		t.Fatalf("write cache file: %v", err)
	}
}

// corruptCacheFile replaces the current key's cache file with garbage.
func (e cacheTestEnv) corruptCacheFile(t *testing.T) {
	t.Helper()
	path := filepath.Join(e.cacheDir, e.keyID+".json")
	if err := os.MkdirAll(e.cacheDir, 0o700); err != nil {
		t.Fatalf("mkdir cache dir: %v", err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write corrupt cache file: %v", err)
	}
}

// cacheFileExists reports whether the current key's cache file exists.
func (e cacheTestEnv) cacheFileExists(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(e.cacheDir, e.keyID+".json"))
	return err == nil
}

// runCacheCmd runs the cache command through the full CLI stack with
// the injected TTY/stdin environment; returns exit code, stdout and
// stderr. Not parallel: t.Setenv.
func runCacheCmd(t *testing.T, env cacheEnv, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newCacheCommand(&outBuf, &errBuf, env))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// ttyTrue is the injected TTY flag reporting a terminal.
func ttyTrue(io.Reader) bool { return true }

// ttyFalse is the injected TTY flag reporting no terminal.
func ttyFalse(io.Reader) bool { return false }

// --- acceptance: status output (location, size, entries) ---

func TestCacheStatusOutput(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{
		"resolve:auto:API_TOKEN:ab12cd34ef567890": "token-value",
		"resolve:key:SESSION":                     "session-value",
		"old-entry":                               "old-value",
	}, time.Hour)
	e.expireEntry(t, "old-entry")

	code, stdout, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "status")
	if code != 0 {
		t.Fatalf("cache status exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	for _, want := range []string{
		"location:  " + e.cacheDir,
		"key id:    " + e.keyID,
		"size:",
		"entries:   3 (1 expired)",
		"totals:    1 file(s),",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}
	// The report never carries the key material or the values.
	if strings.Contains(stdout+stderr, cacheTestKey) {
		t.Error("status echoes the cache key material")
	}
	if strings.Contains(stdout+stderr, "token-value") || strings.Contains(stdout+stderr, "session-value") {
		t.Error("status leaks cached values")
	}
}

func TestCacheStatusNoKey(t *testing.T) {
	e := setupCacheTestNoKey(t)
	// A cache file of another (hypothetical) key still counts for the
	// totals; the current key is unset.
	code, stdout, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "status")
	if code != 0 {
		t.Fatalf("cache status without key exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "location:  "+e.cacheDir) {
		t.Errorf("stdout missing the location:\n%s", stdout)
	}
	if !strings.Contains(stdout, "key id:    (none;") {
		t.Errorf("stdout missing the no-key note:\n%s", stdout)
	}
	if strings.Contains(stdout, cache.KeyEnvVar+"=") {
		t.Error("stdout echoes a key value")
	}
}

func TestCacheStatusCorruptFile(t *testing.T) {
	e := setupCacheTest(t)
	e.corruptCacheFile(t)
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "status")
	if code == 0 {
		t.Fatal("cache status on a corrupt cache file exited 0, want an error")
	}
	if !strings.Contains(stderr, "cache status") {
		t.Errorf("stderr = %q, want the status error route", stderr)
	}
}

// --- acceptance: clear scope (--yes mandatory without TTY) ---

func TestCacheClearRequiresYesWithoutTTY(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{"k1": "v1"}, time.Hour)

	// No TTY, no --yes: the clear is refused and nothing is removed.
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse, stdin: strings.NewReader("")}, "cache", "clear")
	if code == 0 {
		t.Fatal("cache clear without --yes and without a TTY exited 0, want a refusal")
	}
	if !strings.Contains(stderr, "--yes") {
		t.Errorf("stderr = %q, want the --yes requirement", stderr)
	}
	if !e.cacheFileExists(t) {
		t.Error("the refused clear removed the cache file")
	}
}

func TestCacheClearYes(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{"k1": "v1", "k2": "v2"}, time.Hour)

	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "clear", "--yes")
	if code != 0 {
		t.Fatalf("cache clear --yes exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "cleared the cache of key "+e.keyID) {
		t.Errorf("stderr = %q, want the cleared status", stderr)
	}
	if !strings.Contains(stderr, "2 entries") {
		t.Errorf("stderr = %q, want the entry count in the cleared status", stderr)
	}
	if e.cacheFileExists(t) {
		t.Error("the cache file survived cache clear --yes")
	}
	// A second clear has nothing to destroy: no --yes needed, exit 0.
	code, _, stderr = runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "clear")
	if code != 0 {
		t.Fatalf("second cache clear exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "nothing to clear") {
		t.Errorf("stderr = %q, want the nothing-to-clear note", stderr)
	}
}

func TestCacheClearTTYConfirmation(t *testing.T) {
	// A TTY without --yes confirms interactively: "y" clears, "n"
	// aborts without touching anything.
	for _, tc := range []struct {
		name     string
		answer   string
		wantDone bool
	}{
		{"confirm", "y\n", true},
		{"decline", "n\n", false},
		{"decline-empty", "\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := setupCacheTest(t)
			e.seed(t, map[string]any{"k1": "v1"}, time.Hour)
			code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyTrue, stdin: strings.NewReader(tc.answer)}, "cache", "clear")
			if code != 0 {
				t.Fatalf("cache clear exit = %d, want 0 (stderr: %s)", code, stderr)
			}
			gone := !e.cacheFileExists(t)
			if gone != tc.wantDone {
				t.Errorf("answer %q: file gone = %t, want %t (stderr: %s)", tc.answer, gone, tc.wantDone, stderr)
			}
			if !tc.wantDone && !strings.Contains(stderr, "aborted") {
				t.Errorf("stderr = %q, want the aborted note", stderr)
			}
		})
	}
}

func TestCacheClearYesSkipsPrompt(t *testing.T) {
	// With --yes the TTY confirmation is skipped even on a terminal.
	e := setupCacheTest(t)
	e.seed(t, map[string]any{"k1": "v1"}, time.Hour)
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyTrue, stdin: strings.NewReader("")}, "cache", "clear", "--yes")
	if code != 0 {
		t.Fatalf("cache clear --yes on a TTY exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if e.cacheFileExists(t) {
		t.Error("--yes on a TTY did not clear the cache")
	}
}

func TestCacheClearNoKey(t *testing.T) {
	setupCacheTestNoKey(t)
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "clear", "--yes")
	if code != 0 {
		t.Fatalf("cache clear without a key exit = %d, want 0 (warning route)", code)
	}
	if !strings.Contains(stderr, "no cache key set") {
		t.Errorf("stderr = %q, want the no-key warning", stderr)
	}
}

func TestCacheClearInvalidKey(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv(cache.KeyEnvVar, "broken")
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "clear", "--yes")
	if code == 0 {
		t.Fatal("cache clear with a malformed key exited 0, want an error")
	}
	if strings.Contains(stderr, "broken") {
		t.Error("the error echoes the malformed key material")
	}
}

// TestCacheClearDropsPluginFlag pins the --plugin decision (E9S3):
// golock has no plugin system (ADR 0003/D4), the varlock scope flag is
// dropped — kong rejects it as an unknown flag.
func TestCacheClearDropsPluginFlag(t *testing.T) {
	setupCacheTest(t)
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "clear", "--plugin", "op", "--yes")
	if code == 0 {
		t.Fatal("cache clear --plugin exited 0, want the unknown-flag error")
	}
	if !strings.Contains(stderr, "plugin") {
		t.Errorf("stderr = %q, want the unknown-flag mention", stderr)
	}
}

// --- acceptance: clear under the store lock + sweep ---

// TestCacheClearSweepsLitter: `cache clear` sweeps the crash litter
// (interrupted-write temp files, lockdir quarantine leftovers) and
// keeps cache files, live locks and look-alikes.
func TestCacheClearSweepsLitter(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{"k1": "v1"}, time.Hour)
	locks := filepath.Join(e.cacheDir, "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatalf("mkdir locks: %v", err)
	}
	tmpLitter := filepath.Join(e.cacheDir, ".golock-cache-42.tmp")
	staleLitter := filepath.Join(locks, "deadbeef.lock.stale-1234567890")
	keepLock := filepath.Join(locks, "cafe.lock")
	for _, p := range []string{staleLitter, keepLock} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
	}
	if err := os.WriteFile(tmpLitter, []byte("x"), 0o600); err != nil {
		t.Fatalf("write temp litter: %v", err)
	}
	// The sweep only removes temp litter older than its few-seconds
	// age threshold (a young temp is a concurrent writer's in-flight
	// write); age the litter so it counts as genuine crash debris.
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(tmpLitter, old, old); err != nil {
		t.Fatalf("age temp litter: %v", err)
	}

	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "clear", "--yes")
	if code != 0 {
		t.Fatalf("cache clear --yes exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "swept 2 leftover") {
		t.Errorf("stderr = %q, want the sweep report", stderr)
	}
	for _, p := range []string{tmpLitter, staleLitter} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("litter %s survived the sweep", p)
		}
	}
	if _, err := os.Stat(keepLock); err != nil {
		t.Errorf("the live lock directory was removed: %v", err)
	}
}

// TestCacheClearSweepsWithoutFile: the sweep runs even when there is
// no cache file to clear (the litter has no other removal route).
func TestCacheClearSweepsWithoutFile(t *testing.T) {
	e := setupCacheTestNoKey(t)
	if err := os.MkdirAll(e.cacheDir, 0o700); err != nil {
		t.Fatalf("mkdir cache dir: %v", err)
	}
	tmpLitter := filepath.Join(e.cacheDir, ".golock-cache-42.tmp")
	if err := os.WriteFile(tmpLitter, []byte("x"), 0o600); err != nil {
		t.Fatalf("write temp litter: %v", err)
	}
	// Age the litter past the sweep's few-seconds age threshold (a
	// young temp is a concurrent writer's in-flight write).
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(tmpLitter, old, old); err != nil {
		t.Fatalf("age temp litter: %v", err)
	}
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "clear", "--yes")
	if code != 0 {
		t.Fatalf("cache clear without a key exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "swept 1 leftover") {
		t.Errorf("stderr = %q, want the sweep report", stderr)
	}
	if _, err := os.Stat(tmpLitter); !os.IsNotExist(err) {
		t.Error("the temp litter survived the sweep")
	}
}

// TestCacheClearAbortKeepsLitter: a declined TTY confirmation aborts
// the whole command — no clear AND no sweep.
func TestCacheClearAbortKeepsLitter(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{"k1": "v1"}, time.Hour)
	tmpLitter := filepath.Join(e.cacheDir, ".golock-cache-42.tmp")
	if err := os.WriteFile(tmpLitter, []byte("x"), 0o600); err != nil {
		t.Fatalf("write temp litter: %v", err)
	}
	code, _, _ := runCacheCmd(t, cacheEnv{isTTY: ttyTrue, stdin: strings.NewReader("n\n")}, "cache", "clear")
	if code != 0 {
		t.Fatal("the declined clear exited non-zero, want a clean abort")
	}
	if !e.cacheFileExists(t) {
		t.Error("the declined clear removed the cache file")
	}
	if _, err := os.Stat(tmpLitter); err != nil {
		t.Error("the declined clear swept the litter")
	}
}

// --- acceptance: TTY behavior (browser in TTY, non-TTY tested) ---

func TestCacheBrowseNonTTY(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{"k1": "v1"}, time.Hour)
	code, stdout, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse, stdin: strings.NewReader("")}, "cache")
	if code == 0 {
		t.Fatal("the bare cache command without a TTY exited 0, want the browser refusal")
	}
	if !strings.Contains(stderr, "terminal") {
		t.Errorf("stderr = %q, want the terminal requirement", stderr)
	}
	if !strings.Contains(stderr, "status") || !strings.Contains(stderr, "clear") {
		t.Errorf("stderr = %q, want the pointer to the non-interactive subcommands", stderr)
	}
	// The refusal prints no entry list.
	if strings.Contains(stdout, "k1") {
		t.Errorf("stdout = %q, want no entry list on the refusal", stdout)
	}
}

func TestCacheBrowseDeletesEntry(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{
		"aaa-entry": "aaa-value",
		"zzz-entry": "zzz-value",
	}, cache.ForeverTTL)

	// TTY browser: delete entry 2 (sorted: aaa, zzz), then quit.
	code, stdout, stderr := runCacheCmd(t,
		cacheEnv{isTTY: ttyTrue, stdin: strings.NewReader("2\nq\n")},
		"cache", "browse")
	if code != 0 {
		t.Fatalf("cache browse exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "zzz-entry") || !strings.Contains(stdout, "deleted zzz-entry") {
		t.Errorf("stdout = %q, want the listing and the deletion report", stdout)
	}
	if !strings.Contains(stdout, "created:") || !strings.Contains(stdout, "expires: forever") {
		t.Errorf("stdout = %q, want the entry metadata columns", stdout)
	}
	// The remaining entry is re-listed after the deletion.
	if !strings.Contains(stdout, "aaa-entry") {
		t.Errorf("stdout = %q, want the re-listed remaining entry", stdout)
	}
	// Values are never shown (the cache can hold secret values).
	if strings.Contains(stdout+stderr, "zzz-value") || strings.Contains(stdout+stderr, "aaa-value") {
		t.Error("the browser leaked cached values")
	}
	// The deletion is persisted: one entry left in the file.
	entries, err := cache.ListEntries(e.cacheDir, e.keyID)
	if err != nil {
		t.Fatalf("ListEntries: %v", err)
	}
	if len(entries) != 1 || entries[0].Key != "aaa-entry" {
		t.Errorf("cache file after the browser = %+v, want only aaa-entry", entries)
	}
}

func TestCacheBrowseInvalidChoiceReprompts(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{"k1": "v1"}, time.Hour)
	// Out-of-range number and garbage re-prompt; q quits.
	code, _, stderr := runCacheCmd(t,
		cacheEnv{isTTY: ttyTrue, stdin: strings.NewReader("9\nxyz\nq\n")},
		"cache", "browse")
	if code != 0 {
		t.Fatalf("cache browse exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if n := strings.Count(stderr, "invalid choice"); n != 2 {
		t.Errorf("stderr has %d invalid-choice prompts, want 2:\n%s", n, stderr)
	}
	if !e.cacheFileExists(t) {
		t.Error("the invalid choices deleted an entry")
	}
}

func TestCacheBrowseDeletesLastEntry(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{"only": "v"}, time.Hour)
	code, stdout, _ := runCacheCmd(t,
		cacheEnv{isTTY: ttyTrue, stdin: strings.NewReader("1\n")},
		"cache", "browse")
	if code != 0 {
		t.Fatalf("cache browse exit = %d, want 0", code)
	}
	if !strings.Contains(stdout, "cache is empty") {
		t.Errorf("stdout = %q, want the empty-cache note after the last deletion", stdout)
	}
	if e.cacheFileExists(t) {
		t.Error("the cache file survived the last-entry deletion (the store removes empty files)")
	}
}

func TestCacheBrowseNoKey(t *testing.T) {
	setupCacheTestNoKey(t)
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyTrue, stdin: strings.NewReader("")}, "cache")
	if code != 0 {
		t.Fatalf("cache browse without a key exit = %d, want 0 (informational)", code)
	}
	if !strings.Contains(stderr, "no cache key set") {
		t.Errorf("stderr = %q, want the no-key note", stderr)
	}
}

func TestCacheBrowseEmpty(t *testing.T) {
	setupCacheTest(t)
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyTrue, stdin: strings.NewReader("")}, "cache", "browse")
	if code != 0 {
		t.Fatalf("cache browse on an empty cache exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "is empty") {
		t.Errorf("stderr = %q, want the empty-cache note", stderr)
	}
}

func TestCacheBrowseCorruptFile(t *testing.T) {
	e := setupCacheTest(t)
	e.corruptCacheFile(t)
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyTrue, stdin: strings.NewReader("")}, "cache", "browse")
	if code == 0 {
		t.Fatal("cache browse on a corrupt cache file exited 0, want an error")
	}
	if !strings.Contains(stderr, "cache") {
		t.Errorf("stderr = %q, want the cache error route", stderr)
	}
}

// TestCacheBareRunsBrowser pins the default-child wiring: `golock
// cache` without a subcommand runs the browser (TTY) — and refuses
// without a TTY.
func TestCacheBareRunsBrowser(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{"k1": "v1"}, time.Hour)
	// TTY: the bare command lists the entries (q quits).
	code, stdout, _ := runCacheCmd(t,
		cacheEnv{isTTY: ttyTrue, stdin: strings.NewReader("q\n")}, "cache")
	if code != 0 {
		t.Fatalf("bare cache exit = %d, want 0", code)
	}
	if !strings.Contains(stdout, "k1") {
		t.Errorf("stdout = %q, want the entry listing", stdout)
	}
	// Non-TTY: the browser refusal (see TestCacheBrowseNonTTY).
	code, _, stderr := runCacheCmd(t, cacheEnv{isTTY: ttyFalse, stdin: strings.NewReader("")}, "cache")
	if code == 0 || !strings.Contains(stderr, "terminal") {
		t.Errorf("bare cache without a TTY = (%d, %q), want the browser refusal", code, stderr)
	}
}

func TestCacheHelp(t *testing.T) {
	setupCacheTest(t)
	code, stdout, _ := runCacheCmd(t, cacheEnv{isTTY: ttyFalse}, "cache", "--help")
	if code != 0 {
		t.Fatalf("cache --help exit = %d, want 0", code)
	}
	for _, want := range []string{"status", "clear", "browse"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("help output missing %q:\n%s", want, stdout)
		}
	}
}

// TestCacheClearWaitsForStoreLock pins the E9S3 locking requirement
// end to end: `cache clear` goes through the disk store's Clear, which
// takes the E9S2 store lock — with the lock held by another process
// the clear WAITS instead of deleting underneath the live holder, and
// completes once the lock is released.
func TestCacheClearWaitsForStoreLock(t *testing.T) {
	e := setupCacheTest(t)
	e.seed(t, map[string]any{"k1": "v1"}, time.Hour)

	// Hold the store lock of the current key from "outside": a fresh
	// owner on this host reads as alive to the waiter.
	lock, err := lockdir.Acquire(t.Context(), lockdir.Options{
		Dir:     filepath.Join(e.cacheDir, "locks"),
		Name:    "store-" + e.keyID,
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("hold store lock: %v", err)
	}

	// Run the clear in the background (without t.* in the goroutine —
	// the test may end while it still runs in the failure paths).
	type clearResult struct {
		code   int
		stderr string
	}
	results := make(chan clearResult, 1)
	go func() {
		var outBuf, errBuf bytes.Buffer
		reg := cli.NewRegistry()
		reg.Register(newCacheCommand(&outBuf, &errBuf, cacheEnv{isTTY: ttyFalse}))
		code := cli.New(reg).Run([]string{"cache", "clear", "--yes"}, &outBuf, &errBuf)
		results <- clearResult{code: code, stderr: errBuf.String()}
	}()

	// While the lock is held, the clear must not complete and must
	// not delete anything.
	time.Sleep(300 * time.Millisecond)
	select {
	case r := <-results:
		t.Fatalf("the clear completed although the store lock is held (code %d, stderr %q)", r.code, r.stderr)
	default:
	}
	if !e.cacheFileExists(t) {
		t.Error("the waiting clear removed the cache file")
	}

	// Release the lock: the clear proceeds and completes.
	if err := lock.Release(); err != nil {
		t.Fatalf("release store lock: %v", err)
	}
	select {
	case r := <-results:
		if r.code != 0 {
			t.Errorf("the clear after the release exited %d, want 0 (stderr: %q)", r.code, r.stderr)
		}
		if !strings.Contains(r.stderr, "cleared the cache") {
			t.Errorf("stderr = %q, want the cleared status", r.stderr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the clear did not complete after the lock was released")
	}
	if e.cacheFileExists(t) {
		t.Error("the cache file survived the completed clear")
	}
}

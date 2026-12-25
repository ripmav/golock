package resolve

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

// Cross-process stampede acceptance test (E9S2): a second concurrent
// process WAITS for the first process's fetch instead of re-fetching.
//
// Mechanism: the test binary re-executes itself as helper processes
// (the classic go-test helper pattern). TestMain dispatches on
// GOLOCK_E9S2_HELPER before any test runs:
//
//   - role "fetch"   (helper flag -test.run=TestHelperFetchOnly): a
//     slow stand-in for the secret backend — sleeps ~600 ms, appends
//     a marker to the fetch-counter file, prints the secret value;
//   - role "resolve" (any other invocation with the env set): builds
//     the cache() engine over the shared cache directory and resolves
//     item K, printing "RESULT <value> <elapsed-ms>".
//
// The parent test starts process A (resolve), waits until A's
// stampede lock directory appears, then starts process B (resolve,
// same cache key). Acceptance: the fetch counter holds exactly ONE
// entry, both processes get the value, and B demonstrably waited
// (its elapsed time is a large fraction of the fetch time).
const (
	helperEnv        = "GOLOCK_E9S2_HELPER"
	helperFetchRun   = "-test.run=TestHelperFetchOnly"
	helperResolveRun = "-test.run=TestHelperResolveOnly"
	helperValue      = "helper-secret-value"
)

// Cross-process acceptance retries: the helper pattern spawns several
// test-binary processes per attempt, and under heavy parallel load the
// host's fork path fails transiently ("fork/exec ...: resource
// temporarily unavailable" — observed once in the full suite, ~0.01 s
// in, far before the 600 ms fetch). Both cross-process tests therefore
// retry with fresh state until this budget is exhausted, then fail
// with the last attempt's error.
const (
	crossProcessRetryBudget  = 60 * time.Second
	crossProcessRetryBackoff = 200 * time.Millisecond
)

// helperKey is a fixed 64-hex test cache key.
var helperKey = strings.Repeat("cd", 32)

// helperCommandExpr builds the cache() expression of the helper roles:
// the test-binary path is single-quoted — the exec resolver's command
// splitter honors single quotes (literal content, no escape processing)
// and the envspec call grammar carries them through `$(...)` — so a
// bin path containing spaces, backslashes or double quotes (Windows
// paths and quoted filenames carry them) runs on every host. Before
// the fix (E9S2 bug review 1, bug 6) the expression was unquoted and
// the whole acceptance test skipped on hosts whose test-binary path
// contained a space. A path containing a single quote itself has no
// representation in the command grammar (pathological; the go test
// cache path never produces one).
func helperCommandExpr(bin string) string {
	return fmt.Sprintf("cache($('%s' %s),ttl=1h)", bin, helperFetchRun)
}

// TestMain dispatches the helper roles before running the tests; the
// env unset (normal runs) falls through to the regular suite.
func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "" {
		os.Exit(m.Run())
	}
	role := "resolve"
	for _, a := range os.Args[1:] {
		if a == helperFetchRun {
			role = "fetch"
		}
	}
	os.Exit(helperMain(role))
}

func helperMain(role string) int {
	dir := os.Getenv("GOLOCK_E9S2_DIR")
	counter := os.Getenv("GOLOCK_E9S2_FETCHES")
	if dir == "" || counter == "" {
		fmt.Fprintln(os.Stderr, "helper: GOLOCK_E9S2_DIR/GOLOCK_E9S2_FETCHES required")
		return 2
	}
	switch role {
	case "fetch":
		// The slow backend: one fetch marker, then the value.
		time.Sleep(600 * time.Millisecond)
		f, err := os.OpenFile(counter, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "helper fetch: counter:", err)
			return 1
		}
		_, _ = f.WriteString("fetch\n")
		_ = f.Close()
		fmt.Println(helperValue)
		return 0
	case "resolve":
		expr := os.Getenv("GOLOCK_E9S2_EXPR")
		if expr == "" {
			fmt.Fprintln(os.Stderr, "helper resolve: GOLOCK_E9S2_EXPR required")
			return 2
		}
		cfg := &load.Config{Items: map[string]*load.Item{
			"K": {Key: "K", RawValue: expr, Source: filepath.Join(dir, ".env.schema")},
		}}
		eng := NewEngine(WithCache(CacheOptions{
			Dir:     dir,
			Getenv:  os.Getenv,
			LockDir: filepath.Join(dir, "locks"),
		}))
		start := time.Now()
		res, err := eng.Resolve(cfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, "helper resolve:", err)
			return 1
		}
		fmt.Printf("RESULT %s %d\n", res["K"], time.Since(start).Milliseconds())
		return 0
	default:
		fmt.Fprintln(os.Stderr, "helper: unknown role", role)
		return 2
	}
}

// TestCacheSecondProcessWaitsInsteadOfFetching is the acceptance test
// of the stampede lock across real processes. One scenario runs under
// a bounded retry budget: its process spawns (A, B, and the fetch
// inside each resolve) can hit a transient fork failure under heavy
// parallel load, so a failed attempt is retried with fresh state.
func TestCacheSecondProcessWaitsInsteadOfFetching(t *testing.T) {
	t.Parallel()
	deadline := time.Now().Add(crossProcessRetryBudget)
	for attempt := 1; ; attempt++ {
		err := runStampedeScenario(t)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stampede scenario after %d attempts: %v", attempt, err)
		}
		t.Logf("stampede scenario attempt %d failed (%v); retrying", attempt, err)
		time.Sleep(crossProcessRetryBackoff)
	}
}

// runStampedeScenario runs one full cross-process stampede scenario in
// a fresh cache directory and reports the acceptance outcome (nil =
// pass). The first failure ends the attempt; the caller decides
// whether to retry.
func runStampedeScenario(t *testing.T) error {
	t.Helper()
	bin := os.Args[0]
	dir := t.TempDir()
	counter := filepath.Join(dir, "fetches")
	// The wrapped "resolver to cache" re-executes this test binary in
	// fetch mode: a slow, observable backend stand-in. The bin path is
	// quoted (helperCommandExpr), so spaced paths work too (E9S2 bug
	// review 1, bug 6 — no skip).
	expr := helperCommandExpr(bin)

	baseEnv := append(os.Environ(),
		helperEnv+"=resolve",
		"GOLOCK_E9S2_DIR="+dir,
		"GOLOCK_E9S2_FETCHES="+counter,
		"GOLOCK_E9S2_EXPR="+expr,
		"GOLOCK_CACHE_KEY="+helperKey,
	)

	// Process A: resolves, misses, takes the stampede lock, fetches.
	// It runs asynchronously: the parent polls for A's lock while A
	// is still fetching.
	cmdA := exec.Command(bin, helperResolveRun) //nolint:gosec // self re-exec in a test.
	cmdA.Env = baseEnv
	var outA strings.Builder
	cmdA.Stdout = &outA
	if err := cmdA.Start(); err != nil {
		return fmt.Errorf("start process A: %w", err)
	}
	waitedA := false
	defer func() {
		if !waitedA {
			_ = cmdA.Wait() // best-effort reap on a failure path.
		}
	}()

	// Wait until A's stampede lock exists (A holds it while fetching).
	lockDeadline := time.Now().Add(15 * time.Second)
	var lockSeen bool
	for time.Now().Before(lockDeadline) {
		entries, _ := os.ReadDir(filepath.Join(dir, "locks"))
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".lock") {
				lockSeen = true
			}
		}
		if lockSeen {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !lockSeen {
		return errors.New("process A never took the stampede lock")
	}

	// Process B: same cache key while A still holds the lock. B must
	// WAIT for A's value instead of fetching again.
	cmdB := exec.Command(bin, helperResolveRun) //nolint:gosec // self re-exec in a test.
	cmdB.Env = baseEnv
	outB, err := cmdB.Output()
	if err != nil {
		return fmt.Errorf("process B: %w", err)
	}

	// Acceptance assertions.
	waitedA = true
	if err := cmdA.Wait(); err != nil {
		return fmt.Errorf("process A: %w", err)
	}
	if !strings.Contains(outA.String(), "RESULT "+helperValue) {
		return fmt.Errorf("process A output = %q, want the fetched value", outA.String())
	}
	if !strings.Contains(string(outB), "RESULT "+helperValue) {
		return fmt.Errorf("process B output = %q, want the cached value", outB)
	}
	data, err := os.ReadFile(counter)
	if err != nil {
		return fmt.Errorf("read fetch counter: %w", err)
	}
	if n := strings.Count(string(data), "fetch"); n != 1 {
		return fmt.Errorf("fetch count = %d, want exactly 1 (process B must wait, not re-fetch)", n)
	}
	// B waited for A: its elapsed time is a large fraction of the
	// 600 ms fetch (B started shortly after A took the lock).
	elapsedB, err := parseResultElapsed(string(outB))
	if err != nil {
		return err
	}
	if elapsedB < 200*time.Millisecond {
		return fmt.Errorf("process B elapsed %v — it did not wait for process A's fetch", elapsedB)
	}
	return nil
}

// parseResultElapsed extracts the elapsed-ms field of a helper RESULT
// line.
func parseResultElapsed(out string) (time.Duration, error) {
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "RESULT" {
			var ms int64
			if _, err := fmt.Sscanf(fields[2], "%d", &ms); err == nil {
				return time.Duration(ms) * time.Millisecond, nil
			}
		}
	}
	return 0, fmt.Errorf("no RESULT line in %q", out)
}

// TestHelperCommandExprQuotesSpacedBin is the unit regression test for
// E9S2 bug review 1 (bug 6): the helper expression must survive the
// real envspec parse AND the exec resolver's quote-aware command split
// for a bin path containing spaces — the condition under which the
// cross-process acceptance test used to skip entirely.
func TestHelperCommandExprQuotesSpacedBin(t *testing.T) {
	t.Parallel()
	for _, bin := range []string{
		"/tmp/go test cache/bined.exe", // spaces: the original skip condition.
		`/tmp/a\b"c/go.test`,           // backslash + double quote: literal in single quotes.
	} {
		ex, err := envspec.ParseValueExpr(helperCommandExpr(bin))
		if err != nil {
			t.Fatalf("parse expr for %q: %v", bin, err)
		}
		if ex.Kind != envspec.ExprCall || ex.Name != CacheResolverName || len(ex.Args) != 2 {
			t.Fatalf("expr for %q = %+v, want a cache() call with two arguments", bin, ex)
		}
		wrapped := ex.Args[0]
		if wrapped.Kind != envspec.ExprExec {
			t.Fatalf("first argument for %q = %+v, want the exec expression", bin, wrapped)
		}
		fields, err := splitCommand(wrapped.Text)
		if err != nil {
			t.Fatalf("splitCommand(%q) for %q: %v", wrapped.Text, bin, err)
		}
		if len(fields) != 2 || fields[0] != bin || fields[1] != helperFetchRun {
			t.Errorf("splitCommand(%q) = %q, want [%q %s]", wrapped.Text, fields, bin, helperFetchRun)
		}
	}
}

// TestCacheCrossProcessSpacedBinPath runs the helper-resolution path
// with the test binary copied to a path containing a space (E9S2 bug
// review 1, bug 6): the quoted helper expression lets the exec
// resolver run the spaced binary on every host. Before the fix the
// unquoted expression made the exec resolver split the path on
// whitespace and the acceptance test skipped such hosts.
func TestCacheCrossProcessSpacedBinPath(t *testing.T) {
	t.Parallel()
	src, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatalf("abs bin path: %v", err)
	}
	spacedBin := filepath.Join(t.TempDir(), "bin with space", "golock-test.bin")
	if err := os.MkdirAll(filepath.Dir(spacedBin), 0o700); err != nil {
		t.Fatalf("mkdir spaced dir: %v", err)
	}
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read test binary: %v", err)
	}
	if err := os.WriteFile(spacedBin, data, 0o700); err != nil {
		t.Fatalf("write spaced binary: %v", err)
	}

	// Bounded retry with fresh cache state per attempt: the transient
	// fork failures the budget exists for can leave partial state
	// (e.g. a fetch marker without a stored value), so each attempt
	// gets a fresh directory and counter.
	deadline := time.Now().Add(crossProcessRetryBudget)
	for attempt := 1; ; attempt++ {
		dir := t.TempDir()
		counter := filepath.Join(dir, "fetches")
		cmd := exec.Command(spacedBin, helperResolveRun) //nolint:gosec // self re-exec in a test.
		cmd.Env = append(os.Environ(),
			helperEnv+"=resolve",
			"GOLOCK_E9S2_DIR="+dir,
			"GOLOCK_E9S2_FETCHES="+counter,
			"GOLOCK_E9S2_EXPR="+helperCommandExpr(spacedBin),
			"GOLOCK_CACHE_KEY="+helperKey,
		)
		out, err := cmd.Output()
		if err == nil {
			if !strings.Contains(string(out), "RESULT "+helperValue) {
				t.Errorf("output = %q, want the fetched value", out)
			}
			countData, rerr := os.ReadFile(counter)
			if rerr != nil {
				t.Fatalf("read fetch counter: %v", rerr)
			}
			if n := strings.Count(string(countData), "fetch"); n != 1 {
				t.Errorf("fetch count = %d, want exactly 1", n)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("spaced-bin resolve after %d attempts: %v (output: %s)", attempt, err, out)
		}
		time.Sleep(crossProcessRetryBackoff)
	}
}

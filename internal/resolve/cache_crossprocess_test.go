package resolve

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// helperKey is a fixed 64-hex test cache key.
var helperKey = strings.Repeat("cd", 32)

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
// of the stampede lock across real processes.
func TestCacheSecondProcessWaitsInsteadOfFetching(t *testing.T) {
	t.Parallel()
	bin := os.Args[0]
	if strings.Contains(bin, " ") {
		t.Skip("test binary path contains a space (exec resolver splits on whitespace)")
	}
	dir := t.TempDir()
	counter := filepath.Join(dir, "fetches")
	// The wrapped "resolver to cache" re-executes this test binary in
	// fetch mode: a slow, observable backend stand-in.
	expr := fmt.Sprintf("cache($(%s %s),ttl=1h)", bin, helperFetchRun)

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
		t.Fatalf("start process A: %v", err)
	}
	waitedA := false
	defer func() {
		if !waitedA {
			_ = cmdA.Wait() // best-effort reap on a failure path.
		}
	}()

	// Wait until A's stampede lock exists (A holds it while fetching).
	deadline := time.Now().Add(15 * time.Second)
	var lockSeen bool
	for time.Now().Before(deadline) {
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
		t.Fatal("process A never took the stampede lock")
	}

	// Process B: same cache key while A still holds the lock. B must
	// WAIT for A's value instead of fetching again.
	cmdB := exec.Command(bin, helperResolveRun) //nolint:gosec // self re-exec in a test.
	cmdB.Env = baseEnv
	outB, err := cmdB.Output()
	if err != nil {
		t.Fatalf("process B: %v", err)
	}

	// Acceptance assertions.
	waitedA = true
	if err := cmdA.Wait(); err != nil {
		t.Fatalf("process A: %v", err)
	}
	if !strings.Contains(outA.String(), "RESULT "+helperValue) {
		t.Errorf("process A output = %q, want the fetched value", outA.String())
	}
	if !strings.Contains(string(outB), "RESULT "+helperValue) {
		t.Errorf("process B output = %q, want the cached value", outB)
	}
	data, err := os.ReadFile(counter)
	if err != nil {
		t.Fatalf("read fetch counter: %v", err)
	}
	if n := strings.Count(string(data), "fetch"); n != 1 {
		t.Errorf("fetch count = %d, want exactly 1 (process B must wait, not re-fetch)", n)
	}
	// B waited for A: its elapsed time is a large fraction of the
	// 600 ms fetch (B started shortly after A took the lock).
	elapsedB := parseResultElapsed(t, string(outB))
	if elapsedB < 200*time.Millisecond {
		t.Errorf("process B elapsed %v — it did not wait for process A's fetch", elapsedB)
	}
}

// parseResultElapsed extracts the elapsed-ms field of a helper RESULT
// line.
func parseResultElapsed(t *testing.T, out string) time.Duration {
	t.Helper()
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "RESULT" {
			var ms int64
			if _, err := fmt.Sscanf(fields[2], "%d", &ms); err == nil {
				return time.Duration(ms) * time.Millisecond
			}
		}
	}
	t.Fatalf("no RESULT line in %q", out)
	return 0
}

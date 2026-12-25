package commands

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ripmav/golock/internal/cache"
	"github.com/ripmav/golock/internal/cli"
)

// The cache command (WP E9S3) manages the disk cache over the E9S1
// store primitives and the E9S2 store lock:
//
//   - `cache status` reports the cache location, the size and entry
//     count of the current cache key and the directory totals;
//   - `cache clear` removes the cache file of the current cache key
//     UNDER THE STORE LOCK (a concurrent Set cannot resurrect cleared
//     entries) and sweeps crash litter (the E9S2 follow-up); --yes is
//     mandatory without a TTY, a TTY confirms interactively;
//   - `cache` without a subcommand opens the interactive browser
//     (TTY only): list the entries, delete single ones.
//
// Clean-room decisions (docs/tasks/E9S3.log.md): the varlock
// `--plugin` scope flag is DROPPED — golock has no plugin system
// (ADR 0003/D4) and cache entries are not plugin-scoped; the clear
// scope is the whole cache of the current cache key, per-entry
// deletion lives in the browser. Values are never decrypted or shown
// by any subcommand (the cache can hold resolved secret values —
// printing them is the reveal/printenv route).

// CacheArgs are the arguments of the cache command (WP E9S3). The
// subcommands are kong children; the default child (browse) makes a
// bare `golock cache` run the browser. The subcommand selection is
// detected via the kong AfterApply hook (it fires only for the nodes
// on the selected parse path).
type CacheArgs struct {
	// Status is the `cache status` subcommand.
	Status cacheStatusArgs `cmd:"" help:"Show the cache location, size and entry count."`
	// Clear is the `cache clear` subcommand.
	Clear cacheClearArgs `cmd:"" help:"Clear the cache of the current cache key (and sweep crash litter)."`
	// Browse is the interactive browser; the default child, so a bare
	// `golock cache` selects it.
	Browse cacheBrowseArgs `cmd:"" default:"1" help:"Interactively browse and delete cache entries (TTY)."`
}

// cacheStatusArgs are the arguments of `cache status` (no flags).
type cacheStatusArgs struct {
	selected bool
}

// AfterApply marks the subcommand as selected: kong calls the hook
// only for the nodes on the selected parse path.
func (a *cacheStatusArgs) AfterApply() error {
	a.selected = true
	return nil
}

// cacheClearArgs are the arguments of `cache clear`.
type cacheClearArgs struct {
	// Yes confirms the clear without prompting. Without a TTY it is
	// MANDATORY (the epic's acceptance rule); with a TTY it skips the
	// interactive confirmation.
	Yes      bool `name:"yes" help:"Confirm the clear without prompting (required without a terminal)."`
	selected bool
}

// AfterApply marks the subcommand as selected (kong hook).
func (a *cacheClearArgs) AfterApply() error {
	a.selected = true
	return nil
}

// cacheBrowseArgs are the arguments of the interactive browser (no
// flags).
type cacheBrowseArgs struct {
	selected bool
}

// AfterApply marks the subcommand as selected (kong hook); a bare
// `golock cache` selects this default child.
func (a *cacheBrowseArgs) AfterApply() error {
	a.selected = true
	return nil
}

// cacheEnv carries the injectable dependencies of the cache command
// (tests inject a pipe stdin and a fake TTY flag; the environment is
// read through getenv); zero values select the production defaults.
type cacheEnv struct {
	stdin  io.Reader
	isTTY  func(io.Reader) bool
	getenv func(string) string
}

// NewCacheCommand returns the cache command (WP E9S3): status, clear
// and the interactive browser over the disk cache of the current
// cache key (GOLOCK_CACHE_KEY).
func NewCacheCommand(stdout, stderr io.Writer) *cli.Command {
	return newCacheCommand(stdout, stderr, cacheEnv{})
}

func newCacheCommand(stdout, stderr io.Writer, env cacheEnv) *cli.Command {
	if env.stdin == nil {
		env.stdin = os.Stdin
	}
	if env.isTTY == nil {
		env.isTTY = isTTYReader
	}
	if env.getenv == nil {
		env.getenv = os.Getenv
	}
	return &cli.Command{
		Name: "cache",
		Help: "Manage the disk cache: status, clear or browse its entries.",
		Args: &CacheArgs{},
		Run: func(args any) error {
			ca := args.(*CacheArgs)
			switch {
			case ca.Status.selected:
				return runCacheStatus(stdout, env)
			case ca.Clear.selected:
				return runCacheClear(&ca.Clear, stderr, env)
			case ca.Browse.selected:
				return runCacheBrowse(stdout, stderr, env)
			default:
				// Unreachable with the kong default child; guarded so
				// a grammar change fails loudly instead of browsing.
				return errors.New("cache: no subcommand selected")
			}
		},
	}
}

// runCacheStatus prints the `cache status` report on stdout: the
// cache location, the current key's file (size, entries), and the
// directory totals (all cache keys). A corrupt current cache file is
// a hard error (`cache clear` fixes it); no cache key set is not an
// error — the report degrades to the directory totals.
func runCacheStatus(stdout io.Writer, env cacheEnv) error {
	stats, err := cache.CollectStats(env.getenv)
	if err != nil {
		return fmt.Errorf("cache status: %w", err)
	}
	printLine := func(label, value string) {
		_, _ = fmt.Fprintf(stdout, "%-10s %s\n", label+":", value)
	}
	printLine("location", stats.Dir)
	if stats.KeyID == "" {
		printLine("key id", "(none; set "+cache.KeyEnvVar+" for a persistent disk cache)")
	} else {
		printLine("key id", stats.KeyID)
		if stats.Exists {
			printLine("file", stats.File)
			printLine("size", fmt.Sprintf("%d bytes", stats.Size))
			if stats.Expired > 0 {
				printLine("entries", fmt.Sprintf("%d (%d expired)", stats.Entries, stats.Expired))
			} else {
				printLine("entries", strconv.Itoa(stats.Entries))
			}
		} else {
			printLine("file", stats.File+" (not created)")
			printLine("size", "0 bytes")
			printLine("entries", "0")
		}
	}
	printLine("totals", fmt.Sprintf("%d file(s), %d bytes", stats.Files, stats.Bytes))
	return nil
}

// runCacheClear removes the cache file of the current cache key under
// the store lock (the E9S2 store-lock path via the disk store's
// Clear), then sweeps crash litter. Confirmation rules (decision,
// docs/tasks/E9S3.log.md):
//
//   - --yes: clear without prompting (the only option without a TTY);
//   - TTY without --yes: interactive confirm (y/yes); a decline aborts
//     without touching anything;
//   - no TTY without --yes: an error (the epic's acceptance rule).
//
// Without a cache key or without a cache file there is nothing to
// destroy: no confirmation is needed, the command reports that and
// still sweeps the litter. The sweep runs on every non-aborted run —
// `cache clear` is the documented sweep point (E9S2 follow-up).
func runCacheClear(ca *cacheClearArgs, stderr io.Writer, env cacheEnv) error {
	ctx := context.Background() // one-shot CLI operation; bounded by the store-lock timeout.
	dir, err := cache.Dir(env.getenv)
	if err != nil {
		return fmt.Errorf("cache clear: %w", err)
	}
	keyID, keyErr := cache.KeyIDFromEnv(env.getenv)
	if keyErr != nil && !errors.Is(keyErr, cache.ErrNoKey) {
		return fmt.Errorf("cache clear: %w", keyErr)
	}
	if keyErr != nil {
		_, _ = fmt.Fprintln(stderr, "warning: no cache key set ("+cache.KeyEnvVar+"); nothing scoped to clear")
		return sweepLitter(stderr, dir)
	}
	path := filepath.Join(dir, keyID+".json")
	fi, serr := os.Stat(path)
	switch {
	case serr != nil && !errors.Is(serr, os.ErrNotExist):
		return fmt.Errorf("cache clear: stat cache file %s: %w", path, serr)
	case serr != nil:
		// Nothing to destroy: no confirmation needed.
		_, _ = fmt.Fprintln(stderr, "cache: nothing to clear (no cache file for the current cache key)")
		return sweepLitter(stderr, dir)
	}
	// Report detail (entry count, file size) BEFORE the removal; a
	// corrupt file still clears — the locked removal never reads it,
	// so a failed listing only drops the count.
	detail := ""
	if entries, lerr := cache.ListEntries(dir, keyID); lerr == nil {
		detail = fmt.Sprintf(" (%d entries, %d bytes)", len(entries), fi.Size())
	}
	if !ca.Yes {
		if !env.isTTY(env.stdin) {
			return errors.New("cache: clearing without a terminal requires --yes (pass --yes or run interactively)")
		}
		ok, cerr := confirmClear(env.stdin, stderr, "Clear the cache of key "+keyID+detail+"? [y/N]")
		if cerr != nil {
			return cerr
		}
		if !ok {
			_, _ = fmt.Fprintln(stderr, "cache: clear aborted (not confirmed)")
			return nil
		}
	}
	// The removal runs through the disk store's Clear: the E9S2 store
	// lock serializes it against concurrent Set/Delete/lazy-delete, so
	// a concurrent Set cannot resurrect cleared entries.
	store, err := cache.Open(cache.Options{
		Mode:   cache.ModeDisk,
		Dir:    dir,
		Getenv: env.getenv,
	})
	if err != nil {
		return fmt.Errorf("cache clear: %w", err)
	}
	if err := store.Clear(ctx); err != nil {
		return fmt.Errorf("cache clear: %w", err)
	}
	_, _ = fmt.Fprintf(stderr, "cache: cleared the cache of key %s%s\n", keyID, detail)
	return sweepLitter(stderr, dir)
}

// confirmClear asks the yes/no question on stderr and reads the answer
// from stdin: y/Y/yes (case-insensitive) confirms; anything else —
// including EOF without input — declines. EOF on a PARTIAL line acts
// on the typed text (e.g. "y"+Ctrl-D confirms, "n"+Ctrl-D declines):
// only an EOF on an EMPTY line declines. The prompt route follows
// the encrypt/prompt pattern (questions on stderr, input on stdin).
func confirmClear(stdin io.Reader, stderr io.Writer, question string) (bool, error) {
	_, _ = fmt.Fprintf(stderr, "%s ", question)
	line, readErr := bufio.NewReader(stdin).ReadString('\n')
	if readErr != nil && line == "" {
		return false, nil // EOF without any input: decline.
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

// sweepLitter runs the crash-litter sweep (cache.SweepLitter) and
// reports what it removed on stderr; a sweep failure is a hard error.
func sweepLitter(stderr io.Writer, dir string) error {
	removed, err := cache.SweepLitter(dir)
	if err != nil {
		return fmt.Errorf("cache clear: %w", err)
	}
	if len(removed) > 0 {
		_, _ = fmt.Fprintf(stderr, "cache: swept %d leftover file(s)\n", len(removed))
	}
	return nil
}

// runCacheBrowse runs the interactive browser: list the entries of the
// current cache key, delete single ones by number, quit with q. It is
// TTY-only (decision, docs/tasks/E9S3.log.md): without a terminal it
// fails with a pointer to the non-interactive subcommands — a plain
// list would duplicate `cache status`. Values are never decrypted or
// shown (metadata only: key, timestamps, encrypted size).
func runCacheBrowse(stdout, stderr io.Writer, env cacheEnv) error {
	if !env.isTTY(env.stdin) {
		return errors.New("cache: the interactive browser needs a terminal; use 'golock cache status' or 'golock cache clear'")
	}
	dir, err := cache.Dir(env.getenv)
	if err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	keyID, keyErr := cache.KeyIDFromEnv(env.getenv)
	if keyErr != nil {
		if errors.Is(keyErr, cache.ErrNoKey) {
			_, _ = fmt.Fprintf(stderr, "cache: no cache key set (%s); the disk cache is inactive, nothing to browse\n", cache.KeyEnvVar)
			return nil
		}
		return fmt.Errorf("cache: %w", keyErr)
	}
	store, err := cache.Open(cache.Options{
		Mode:   cache.ModeDisk,
		Dir:    dir,
		Getenv: env.getenv,
	})
	if err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	entries, err := cache.ListEntries(dir, keyID)
	if err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	if len(entries) == 0 {
		_, _ = fmt.Fprintf(stderr, "cache: the cache of key %s is empty\n", keyID)
		return nil
	}
	ctx := context.Background() // one-shot CLI operation; bounded by the store-lock timeout.
	reader := bufio.NewReader(env.stdin)
	for {
		listEntries(stdout, entries)
		choice, quit, cerr := promptChoice(reader, stderr, len(entries))
		if cerr != nil {
			return cerr
		}
		if quit {
			return nil
		}
		key := entries[choice-1].Key
		// The delete runs under the store lock (the disk store's
		// Delete), like every read-modify-write of the cache file.
		if derr := store.Delete(ctx, key); derr != nil {
			return fmt.Errorf("cache: delete entry %q: %w", key, derr)
		}
		_, _ = fmt.Fprintf(stdout, "deleted %s\n", key)
		entries, err = cache.ListEntries(dir, keyID)
		if err != nil {
			return fmt.Errorf("cache: %w", err)
		}
		if len(entries) == 0 {
			_, _ = fmt.Fprintln(stdout, "cache is empty")
			return nil
		}
	}
}

// listEntries prints the entry table of the browser: number, key,
// created, expiry (with an expired marker) and the encrypted value
// size. The tabwriter aligns the columns whatever the key lengths.
func listEntries(w io.Writer, entries []cache.EntryInfo) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	defer func() { _ = tw.Flush() }()
	now := time.Now()
	for i, e := range entries {
		_, _ = fmt.Fprintf(tw, "%d.\t%s\tcreated: %s\texpires: %s\t%s\n",
			i+1, e.Key, formatEntryTime(e.CreatedAt), formatEntryExpiry(e, now), formatEntrySize(e.ValueLen))
	}
}

// formatEntryTime renders a creation timestamp; the zero time (an
// unparseable timestamp) renders as "unknown".
func formatEntryTime(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

// formatEntryExpiry renders the expiry cell: "unknown" for an
// unparseable timestamp, "forever" for the ForeverTTL entries (the
// expiry minus the creation covers the full 100-year span), otherwise
// the timestamp with an "(expired)" marker once it is past.
func formatEntryExpiry(e cache.EntryInfo, now time.Time) string {
	if e.ExpiresAt.IsZero() {
		return "unknown"
	}
	if !e.CreatedAt.IsZero() && !e.ExpiresAt.Before(e.CreatedAt.Add(cache.ForeverTTL)) {
		return "forever"
	}
	if !now.Before(e.ExpiresAt) {
		return formatEntryTime(e.ExpiresAt) + " (expired)"
	}
	return formatEntryTime(e.ExpiresAt)
}

// formatEntrySize renders the encrypted value size; -1 (a value that
// is not valid base64 — a corrupt entry) renders as "?".
func formatEntrySize(n int) string {
	if n < 0 {
		return "?"
	}
	return strconv.Itoa(n) + " B"
}

// promptChoice reads one browser choice from the reader: a decimal
// number in [1, count] selects that entry for deletion; q, quit, an
// empty line or EOF quits (quit=true). Anything else re-prompts. EOF
// on a PARTIAL line acts on the typed text (e.g. "3"+Ctrl-D selects
// entry 3 for deletion); only an EOF on an EMPTY line quits.
func promptChoice(reader *bufio.Reader, stderr io.Writer, count int) (choice int, quit bool, err error) {
	for {
		_, _ = fmt.Fprintf(stderr, "entry number to delete (1-%d), q to quit: ", count)
		line, readErr := reader.ReadString('\n')
		if readErr != nil && line == "" {
			return 0, true, nil // EOF without input: quit.
		}
		answer := strings.ToLower(strings.TrimSpace(line))
		switch answer {
		case "", "q", "quit":
			return 0, true, nil
		}
		if n, convErr := strconv.Atoi(answer); convErr == nil && n >= 1 && n <= count {
			return n, false, nil
		}
		_, _ = fmt.Fprintln(stderr, "invalid choice")
	}
}

package commands

import (
	"fmt"
	"io"
	"os"

	"github.com/ripmav/golock/internal/cli"
)

// LockArgs are the flags of the lock command (the global cache flags
// of WP E9S1 only).
type LockArgs struct {
	// CacheFlags are the global cache flags (WP E9S1), accepted by
	// every command.
	CacheFlags
}

// NewLockCommand returns the lock command (WP E5S4): session
// invalidation. The file backend of E5S2/ADR 0005 is one-shot — there
// is no daemon and no key cache between commands, every invocation
// reads the key file fresh from disk — so on this backend lock has
// nothing to invalidate and is a documented no-op (exit 0, status on
// stderr). Real session semantics arrive with a caching backend or the
// hardware backends (backlog E14, ADR 0005); lock is the
// forward-compatible hook point for them.
func NewLockCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "lock",
		Help: "Invalidate the session (no-op on the one-shot file backend).",
		Args: &LockArgs{},
		Run: func(args any) error {
			la := args.(*LockArgs)
			if err := applyCacheFlags(&la.CacheFlags, stderr, os.Getenv); err != nil {
				return err
			}
			return runLock(stderr)
		},
	}
}

func runLock(stderr io.Writer) error {
	_, _ = fmt.Fprint(stderr,
		"lock: the golock file backend holds no session and no key cache — "+
			"every command reads the key file fresh (one-shot backend, ADR 0005); "+
			"there is nothing to invalidate\n")
	return nil
}

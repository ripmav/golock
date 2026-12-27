package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
)

// The lock command (WP E5S4, extended by E14S1) invalidates the
// biometric session cache of the encryption helper daemon: sessions
// live only in the daemon (varlock §3.4/§6.4: `lock` without a
// biometric backend is a message + exit 0), so lock probes the daemon
// socket rather than the backend detection — a missing daemon means
// nothing is cached anywhere, and the one-shot file backend never had a
// session.

// sessionInvalidator invalidates the helper daemon's biometric session
// cache (encryption.DaemonClient implements it over the documented IPC
// socket; tests inject hand-written fakes — the real daemon is never a
// test dependency, WP E14S1 acceptance 2).
type sessionInvalidator interface {
	InvalidateSession(ctx context.Context) error
}

// LockArgs are the flags of the lock command (the global cache flags
// of WP E9S1 only).
type LockArgs struct {
	// CacheFlags are the global cache flags (WP E9S1), accepted by
	// every command.
	CacheFlags
}

// lockEnv carries the injectable dependencies of the lock command; the
// zero value selects the production DaemonClient.
type lockEnv struct {
	invalidate sessionInvalidator
}

// NewLockCommand returns the lock command (WP E5S4, E14S1): it
// invalidates the helper daemon's biometric session cache when a daemon
// is running; without a daemon there is nothing to lock (the file
// backend is one-shot and holds no session) — a message + exit 0 per
// the documented §3.4 behavior.
func NewLockCommand(stdout, stderr io.Writer) *cli.Command {
	return newLockCommand(stdout, stderr, lockEnv{})
}

func newLockCommand(stdout, stderr io.Writer, env lockEnv) *cli.Command {
	return &cli.Command{
		Name: "lock",
		Help: "Invalidate the encryption helper's biometric session (nothing to do when no daemon runs).",
		Args: &LockArgs{},
		Run: func(args any) error {
			la := args.(*LockArgs)
			if err := applyCacheFlags(&la.CacheFlags, stderr, os.Getenv); err != nil {
				return err
			}
			return runLock(stderr, env)
		},
	}
}

func runLock(stderr io.Writer, env lockEnv) error {
	invalidator := env.invalidate
	if invalidator == nil {
		invalidator = &encryption.DaemonClient{}
	}
	// The command boundary has no context plumbing; the daemon client
	// enforces its own timeout.
	err := invalidator.InvalidateSession(context.Background())
	switch {
	case err == nil:
		_, _ = fmt.Fprintln(stderr,
			"lock: encryption session invalidated — biometric authentication will be required for the next decrypt")
		return nil
	case errors.Is(err, encryption.ErrNoHelperDaemon):
		// No daemon means no session cache anywhere: the file backend
		// is one-shot (every command reads the key file fresh) and the
		// hardware backend caches sessions only in the daemon.
		_, _ = fmt.Fprint(stderr,
			"lock: nothing to invalidate — no encryption helper daemon is running "+
				"(the golock file backend is one-shot and holds no session; hardware backends "+
				"keep biometric sessions only in the helper daemon)\n")
		return nil
	default:
		// A daemon that answers with an error (or an unreachable
		// platform transport) fails loudly — lock must never report
		// success while a session might still be alive.
		return fmt.Errorf("lock: %w", err)
	}
}

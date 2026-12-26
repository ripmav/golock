package commands

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/migrate"
)

// MigrateArgs are the flags of the migrate command (WP E13S1).
type MigrateArgs struct {
	// CacheFlags are the global cache flags (WP E9S1),
	// accepted by every command.
	CacheFlags
	// Dir is the varlock project directory; empty selects ".".
	Dir string `arg:"" optional:"" placeholder:"DIR" help:"varlock project directory (default: the current directory)."`
	// DryRun reports every planned change without writing anything.
	DryRun bool `name:"dry-run" help:"Report every planned change; write nothing."`
}

// migrateEnv carries the injectable dependencies of the migrate command
// (tests inject a fake varlock CLI decryptor and a temp key store);
// zero values select the production defaults.
type migrateEnv struct {
	decryptor func(dir string) migrate.Decryptor
	store     func() (*encryption.Store, error)
}

// NewMigrateCommand returns the migrate command (WP E13S1): convert a
// varlock project directory to the golock format in place; --dry-run
// previews every planned change and writes nothing.
func NewMigrateCommand(stdout, stderr io.Writer) *cli.Command {
	return newMigrateCommand(stdout, stderr, migrateEnv{})
}

func newMigrateCommand(stdout, stderr io.Writer, env migrateEnv) *cli.Command {
	if env.decryptor == nil {
		env.decryptor = func(dir string) migrate.Decryptor { return &migrate.CLIDecryptor{Dir: dir} }
	}
	if env.store == nil {
		env.store = encryption.NewStore
	}
	return &cli.Command{
		Name: "migrate",
		Help: "Convert a varlock project directory to the golock format (one-time; --dry-run previews).",
		Args: &MigrateArgs{},
		Run: func(args any) error {
			return runMigrate(args.(*MigrateArgs), stdout, stderr, env)
		},
	}
}

func runMigrate(ma *MigrateArgs, stdout, stderr io.Writer, env migrateEnv) error {
	if err := applyCacheFlags(&ma.CacheFlags, stderr, os.Getenv); err != nil {
		return err
	}
	dir := ma.Dir
	if dir == "" {
		dir = "."
	}
	store, err := env.store()
	if err != nil {
		// Not fatal: migrate marks the encrypted values for re-entry.
		_, _ = fmt.Fprintf(stderr, "warning: key store unavailable (%v); encrypted values will be marked for re-entry\n", err)
		store = nil
	}
	res, err := migrate.Run(context.Background(), migrate.Options{
		Dir:       dir,
		DryRun:    ma.DryRun,
		Decryptor: env.decryptor(dir),
		Store:     store,
		SkipCache: ma.SkipCache,
	})
	if err != nil {
		return err
	}
	for _, ch := range res.Changes {
		if ch.Key != "" {
			_, _ = fmt.Fprintf(stdout, "%s: %s: %s\n", ch.File, ch.Key, ch.Detail)
		} else {
			_, _ = fmt.Fprintf(stdout, "%s: %s\n", ch.File, ch.Detail)
		}
	}
	for _, w := range res.Warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	if res.DryRun {
		_, _ = fmt.Fprintf(stderr, "dry-run: %d change(s) planned in %d file(s); nothing written\n",
			len(res.Changes), len(res.Files))
		return nil
	}
	_, _ = fmt.Fprintf(stderr, "migrated %d file(s): %s\n", len(res.Files), summarizeChanges(res))
	_, _ = fmt.Fprintf(stderr, "run 'golock load %s' to verify\n", dir)
	return nil
}

// summarizeChanges counts the applied changes by action for the summary
// line.
func summarizeChanges(res *migrate.Result) string {
	counts := map[migrate.Action]int{}
	for _, ch := range res.Changes {
		counts[ch.Action]++
	}
	return fmt.Sprintf("%d re-encrypted, %d marked for re-entry, %d placeholder(s), %d rewrite(s)",
		counts[migrate.ActionReEncrypt], counts[migrate.ActionMark],
		counts[migrate.ActionPlaceholder], counts[migrate.ActionRenameRefs]+counts[migrate.ActionTripleQuote])
}

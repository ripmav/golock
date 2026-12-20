package commands

import (
	"fmt"
	"io"
	"os"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
)

// PrintenvArgs are the flags of the printenv command (WP E3S4).
type PrintenvArgs struct {
	// Path is the data-source path (--path): a directory (base
	// auto-load) or a single file. Empty selects the working
	// directory (same contract as run/load).
	Path string `name:"path" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// Env is the --env fallback for @currentEnv selection (E2S3).
	Env string `name:"env" placeholder:"ENV" help:"Current environment (fallback for @currentEnv)."`
	// Key is the config key whose resolved value is printed.
	Key string `arg:"" required:"" placeholder:"KEY" help:"Key whose resolved value is printed."`
}

// NewPrintenvCommand returns the printenv command (WP E3S4): it loads
// the env-spec config, resolves it and prints the resolved value of
// KEY to stdout. A key that is absent from the resolved config falls
// back to the process environment (printenv reports what the key
// actually resolves to); a key found nowhere is an error (stderr,
// exit 1 via the cli skeleton).
func NewPrintenvCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "printenv",
		Help: "Print the resolved value of a single key.",
		Args: &PrintenvArgs{},
		Run: func(args any) error {
			return runPrintenv(args.(*PrintenvArgs), stdout, stderr)
		},
	}
}

// runPrintenv is the printenv command implementation.
func runPrintenv(pa *PrintenvArgs, stdout, stderr io.Writer) error {
	path := pa.Path
	if path == "" {
		path = "."
	}
	cfg, err := load.Load(path, load.LoadOptions{Env: pa.Env})
	if err != nil {
		return err
	}
	for _, warning := range cfg.Warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	res, err := resolve.NewEngine().Resolve(cfg)
	if err != nil {
		return err
	}
	if value, ok := res[pa.Key]; ok {
		_, _ = fmt.Fprintln(stdout, value)
		return nil
	}
	// Fallback: the key is not a config item but may exist in the
	// process environment (resolve overrides config items from
	// process.env; a process.env-only key resolves to itself).
	if value, ok := os.LookupEnv(pa.Key); ok {
		_, _ = fmt.Fprintln(stdout, value)
		return nil
	}
	return fmt.Errorf("key %q not found", pa.Key)
}

// shortcut: --format variants (json/full) and multi-key output for
// printenv are deferred follow-ups (docs/tasks/E3S4.md out-of-scope
// list); E3S4 prints the plain resolved value of one key.

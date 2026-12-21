package commands

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ripmav/golock/internal/blobcrypto"
	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/freeze"
	"github.com/ripmav/golock/internal/resolve"
)

// The freeze command (WP E6S2) resolves the complete env graph once at
// build/deploy time and serializes it as the frozen env artifact
// (internal/freeze): a JSON graph, encrypted with the E6S1 blob
// envelope (key `_GOLOCK_ENV_KEY`) unless --allow-plaintext selects the
// keyless-schema route (with a warning). The file is written atomically
// (temp+rename, mode 0600); `--out -` switches to the blob transport
// (envelope on stdout, summary on stderr — serverless-friendly).

// FreezeArgs are the flags of the freeze command.
type FreezeArgs struct {
	// Path is the data-source path: a directory (base auto-load) or a
	// single file. Empty selects the working directory.
	Path string `arg:"" optional:"" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// Env is the --env fallback for @currentEnv selection (E2S3); a
	// @currentEnv decorator overrides it.
	Env string `name:"env" placeholder:"ENV" help:"Current environment (fallback for @currentEnv)."`
	// Out selects the output: a file path (default
	// <source>/.golock-frozen-env) or "-" for the blob transport
	// (envelope on stdout, summary on stderr).
	Out string `name:"out" placeholder:"PATH" help:"Output path ('-' = blob on stdout). Defaults to <source>/.golock-frozen-env."`
	// AllowPlaintext permits an unencrypted frozen file for keyless
	// schemas; without a blob key it downgrades the encryption-required
	// error to a plaintext write (with a warning).
	AllowPlaintext bool `name:"allow-plaintext" help:"Allow an unencrypted frozen file (keyless schemas; warns)."`
}

// freezeEnv carries the injectable dependencies of the freeze command
// (tests inject a fake environment lookup; the blob key comes from
// `_GOLOCK_ENV_KEY`). Zero values select the production defaults.
type freezeEnv struct {
	// getenv reads environment variables (blobcrypto.KeyEnvVar).
	getenv func(string) string
}

// NewFreezeCommand returns the freeze command (WP E6S2): load + resolve
// the env graph, validate the boot-key restrictions, and write the
// frozen artifact (encrypted by default; --allow-plaintext for keyless
// schemas; --out - for the stdout blob transport).
func NewFreezeCommand(stdout, stderr io.Writer) *cli.Command {
	return newFreezeCommand(stdout, stderr, freezeEnv{getenv: os.Getenv})
}

// newFreezeCommand builds the freeze command with the given
// dependencies (see freezeEnv).
func newFreezeCommand(stdout, stderr io.Writer, env freezeEnv) *cli.Command {
	if env.getenv == nil {
		env.getenv = os.Getenv
	}
	return &cli.Command{
		Name: "freeze",
		Help: "Resolve the env graph at build time and write the frozen env artifact.",
		Args: &FreezeArgs{},
		Run: func(args any) error {
			return runFreeze(args.(*FreezeArgs), stdout, stderr, env)
		},
	}
}

// runFreeze is the freeze command implementation.
func runFreeze(fa *FreezeArgs, stdout, stderr io.Writer, env freezeEnv) error {
	path := fa.Path
	if path == "" {
		path = "."
	}

	// Fail-fast on the key BEFORE any load/resolve side effect
	// (prompts, write-backs): encryption is required unless
	// --allow-plaintext selects the keyless route.
	key, keyErr := blobcrypto.KeyFromEnv(env.getenv)
	haveKey := keyErr == nil
	if !haveKey && !fa.AllowPlaintext {
		if errors.Is(keyErr, blobcrypto.ErrKeyUnset) {
			return fmt.Errorf(
				"freeze: encryption is required: set %s (64 hex characters, see the blobcrypto package doc) or pass --allow-plaintext for keyless schemas",
				blobcrypto.KeyEnvVar)
		}
		return fmt.Errorf("freeze: %w (pass --allow-plaintext to freeze without encryption)", keyErr)
	}

	res, err := freeze.Run(freeze.Options{
		Path:        path,
		Env:         fa.Env,
		Version:     cli.Version,
		ResolveOpts: []resolve.Option{newLockOption(stderr)},
	})
	if err != nil {
		// Resolve errors are already scrubbed by freeze.Run (§6.2);
		// load/inspect errors quote no resolved secrets.
		return err
	}
	for _, warning := range res.Warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}

	payload, err := freeze.Marshal(res.Doc)
	if err != nil {
		return err
	}

	// Encrypt when a key is present (--allow-plaintext then has no
	// effect: a valid key always wins over the plaintext route);
	// otherwise the plaintext route warns (secrets in clear text).
	out := payload
	encrypted := haveKey
	if haveKey {
		out, err = key.Encrypt(payload)
		if err != nil {
			return fmt.Errorf("freeze: encrypt: %w", err)
		}
	} else {
		_, _ = fmt.Fprintf(stderr, "warning: writing UNENCRYPTED frozen env (%s unset, --allow-plaintext): the file contains secrets in clear text\n", blobcrypto.KeyEnvVar)
	}

	outPath, err := freezeOutPath(fa, path)
	if err != nil {
		return err
	}
	if outPath == stdoutTarget {
		// Blob transport: the envelope goes to stdout (one line +
		// newline, pipe-safe); the summary goes to stderr.
		if _, err := stdout.Write(append(out, '\n')); err != nil {
			return fmt.Errorf("freeze: write blob to stdout: %w", err)
		}
	} else if err := freeze.WriteFile(outPath, out); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stderr, "%s\n", freezeSummary(res.Doc, outPath, encrypted))
	return nil
}

// stdoutTarget is the sentinel out path of the blob transport
// (`--out -`).
const stdoutTarget = "-"

// freezeOutPath resolves the output path: "-" selects the blob
// transport (stdoutTarget sentinel); an empty --out defaults to
// <source-dir>/.golock-frozen-env.
func freezeOutPath(fa *FreezeArgs, path string) (string, error) {
	if fa.Out != "" {
		return fa.Out, nil
	}
	dir := path
	if info, err := os.Stat(path); err == nil && !info.IsDir() {
		dir = filepath.Dir(path)
	}
	return filepath.Join(dir, freeze.DefaultFileName), nil
}

// freezeSummary renders the one-line stderr summary of a freeze.
func freezeSummary(doc *freeze.Document, outPath string, encrypted bool) string {
	mode := "plaintext"
	if encrypted {
		mode = "encrypted"
	}
	target := outPath
	if outPath == stdoutTarget {
		target = "stdout (blob transport)"
	}
	boots := 0
	for _, entry := range doc.Config {
		if entry.Boot != nil {
			boots++
		}
	}
	return fmt.Sprintf("frozen: %d items from %d source(s), %d boot key(s) -> %s (%s, format v%d)",
		len(doc.Config), len(doc.Sources), boots, target, mode, doc.BlobFormatVersion)
}

package commands

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/sensitivity"
)

// revealEnv carries the injectable dependencies of the reveal command
// (tests inject a store factory). Zero values select the production
// default.
type revealEnv struct {
	store func() (*encryption.Store, error)
}

// RevealArgs are the flags of the reveal command.
type RevealArgs struct {
	// CacheFlags are the global cache flags (WP E9S1),
	// accepted by every command.
	CacheFlags
	// Path is the data-source path: a directory (base auto-load) or a
	// single file. Empty selects the working directory.
	Path string `arg:"" optional:"" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// KeyID selects the key pair to decrypt with (--key); empty
	// selects the default key id (encryption.DefaultKeyID, D9).
	KeyID string `name:"key" placeholder:"KEY-ID" help:"Key id to decrypt with. Defaults to golock-default."`
}

// NewRevealCommand returns the reveal command (WP E5S4): it decrypts
// the SENSITIVE golock("local:…") values of a config and prints them
// as KEY=plaintext lines on stdout (the plaintext route — the
// conscious exception to redaction). Encrypted values of explicitly
// non-sensitive items make the command refuse (fail closed): reveal is
// the secret route, and an encrypted @public value is a
// misconfiguration. Plaintext values are ignored (they are not at
// rest; use load/printenv). Picker/Clipboard output is a deferred
// follow-up (no external dependencies; stdout-first, T1).
func NewRevealCommand(stdout, stderr io.Writer) *cli.Command {
	return newRevealCommand(stdout, stderr, revealEnv{})
}

func newRevealCommand(stdout, stderr io.Writer, env revealEnv) *cli.Command {
	if env.store == nil {
		env.store = encryption.NewStore
	}
	return &cli.Command{
		Name: "reveal",
		Help: "Decrypt and print the sensitive encrypted values of a config.",
		Args: &RevealArgs{},
		Run: func(args any) error {
			return runReveal(args.(*RevealArgs), stdout, stderr, env)
		},
	}
}

func runReveal(ra *RevealArgs, stdout, stderr io.Writer, env revealEnv) error {
	if err := applyCacheFlags(&ra.CacheFlags, stderr, os.Getenv); err != nil {
		return err
	}
	path := ra.Path
	if path == "" {
		path = "."
	}
	cfg, err := load.Load(path, load.LoadOptions{})
	if err != nil {
		return fmt.Errorf("reveal: %w", err)
	}
	for _, warning := range cfg.Warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}

	// Classify every encrypted value BEFORE anything is printed or
	// decrypted: non-sensitive encrypted values refuse the whole
	// command (fail closed — no partial plaintext on stdout).
	rep := sensitivity.Analyze(cfg, sensitivity.Model{})
	var encrypted []string // keys with a golock("local:…") value, sorted
	var refused []string
	for _, key := range sortedItemKeys(cfg.Items) {
		item := cfg.Items[key]
		if _, ok, gerr := golockLocalEnvelope(item.RawValue); gerr != nil {
			return fmt.Errorf("reveal: item %q: %w", key, gerr)
		} else if !ok {
			continue // plaintext value or prompt placeholder: not reveal's job
		}
		encrypted = append(encrypted, key)
		if rep.Results[key].Public {
			refused = append(refused, key)
		}
	}
	if len(refused) > 0 {
		return fmt.Errorf("reveal: refusing to reveal non-sensitive keys: %s (encrypted values must be sensitive; reveal is the secret route)",
			strings.Join(refused, ", "))
	}

	if len(encrypted) == 0 {
		_, _ = fmt.Fprintln(stderr, "no encrypted values found (plaintext values are not revealed; use load or printenv)")
		return nil
	}

	store, err := env.store()
	if err != nil {
		return fmt.Errorf("reveal: %w", err)
	}
	keyID := ra.KeyID
	if keyID == "" {
		keyID = encryption.DefaultKeyID
	}
	kp, err := store.Load(keyID)
	if err != nil {
		return fmt.Errorf("reveal: %w", err)
	}

	// stdout carries the plaintext route: one KEY=value line per
	// sensitive encrypted value, sorted by key.
	for _, key := range encrypted {
		envelope, _, _ := golockLocalEnvelope(cfg.Items[key].RawValue)
		plaintext, err := encryption.Decrypt(kp.Private, envelope)
		if err != nil {
			return fmt.Errorf("reveal: item %q: %w (wrong key? --key selects the key pair)", key, err)
		}
		_, _ = fmt.Fprintf(stdout, "%s=%s\n", key, plaintext)
	}
	_, _ = fmt.Fprintf(stderr, "revealed %d encrypted sensitive value(s) from %s (key %q)\n", len(encrypted), path, keyID)
	return nil
}

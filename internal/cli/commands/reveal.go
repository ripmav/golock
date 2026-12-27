package commands

import (
	"context"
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
// default; detectHelper nil keeps the command file-backend-only (the
// zero value must never trigger host detection in tests — E14S1).
type revealEnv struct {
	store        func() (*encryption.Store, error)
	detectHelper func() (encryption.HelperClient, string)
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
// conscious exception to redaction). Values are dispatched by their
// backend byte (E14S1): file-backend values use the key store, hardware-
// backend values the detected helper (a hardware value with no helper
// fails the whole command loudly before any plaintext is printed).
// Encrypted values of explicitly non-sensitive items make the command
// refuse (fail closed): reveal is the secret route, and an encrypted
// @public value is a misconfiguration. Plaintext values are ignored
// (they are not at rest; use load/printenv). Picker/Clipboard output
// is a deferred follow-up (no external dependencies; stdout-first, T1).
func NewRevealCommand(stdout, stderr io.Writer) *cli.Command {
	return newRevealCommand(stdout, stderr, revealEnv{detectHelper: encryption.DetectHelper})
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
	// command (fail closed — no partial plaintext on stdout), and the
	// backend dispatch requirements (E14S1) are checked in the same
	// pass.
	rep := sensitivity.Analyze(cfg, sensitivity.Model{})
	var encrypted []string // keys with a golock("local:…") value, sorted
	var refused []string
	backends := make(map[string]uint8, len(cfg.Items))
	hardwareKeys := 0
	for _, key := range sortedItemKeys(cfg.Items) {
		item := cfg.Items[key]
		envelope, ok, gerr := golockLocalEnvelope(item.RawValue)
		if gerr != nil {
			return fmt.Errorf("reveal: item %q: %w", key, gerr)
		}
		if !ok {
			continue // plaintext value or prompt placeholder: not reveal's job
		}
		encrypted = append(encrypted, key)
		backend, berr := encryption.BackendOf(envelope)
		if berr != nil {
			return fmt.Errorf("reveal: item %q: %w", key, berr)
		}
		backends[key] = backend
		if backend == encryption.BackendHardwareHelper {
			hardwareKeys++
		}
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

	// Fail-closed backend gates (E14S1) before any plaintext: --key is
	// a file-backend selector and cannot address hardware values; a
	// hardware value with no helper fails loudly (never a file-key
	// retry — a wrong-key decryption attempt).
	if ra.KeyID != "" && hardwareKeys > 0 {
		return fmt.Errorf("reveal: --key selects a file-backend key, but %d value(s) use the hardware backend "+
			"(helper key %q) — unset --key to decrypt everything", hardwareKeys, encryption.HelperDefaultKeyID)
	}
	var hw *encryption.HardwareBackend
	if hardwareKeys > 0 {
		if env.detectHelper == nil {
			return fmt.Errorf("reveal: %d hardware-backend value(s): %w", hardwareKeys, encryption.ErrNoHardwareBackend)
		}
		helper, _ := env.detectHelper()
		if helper == nil {
			return fmt.Errorf("reveal: %d hardware-backend value(s): %w", hardwareKeys, encryption.ErrNoHardwareBackend)
		}
		hw = encryption.NewHardwareBackend(helper)
	}
	var kp *encryption.KeyPair
	keyID := ""
	if len(encrypted) > hardwareKeys {
		store, err := env.store()
		if err != nil {
			return fmt.Errorf("reveal: %w", err)
		}
		keyID = ra.KeyID
		if keyID == "" {
			keyID = encryption.DefaultKeyID
		}
		kp, err = store.Load(keyID)
		if err != nil {
			return fmt.Errorf("reveal: %w", err)
		}
	}

	// stdout carries the plaintext route: one KEY=value line per
	// sensitive encrypted value, sorted by key.
	for _, key := range encrypted {
		envelope, _, _ := golockLocalEnvelope(cfg.Items[key].RawValue)
		var plaintext []byte
		var err error
		if backends[key] == encryption.BackendHardwareHelper {
			// The resolve engine has no context plumbing (the pre-E14S1
			// API); the helper client enforces its own per-call timeout.
			plaintext, err = hw.Decrypt(context.Background(), envelope)
		} else {
			plaintext, err = encryption.Decrypt(kp.Private, envelope)
			if err != nil {
				return fmt.Errorf("reveal: item %q: %w (wrong key? --key selects the key pair)", key, err)
			}
		}
		if err != nil {
			return fmt.Errorf("reveal: item %q: %w", key, err)
		}
		_, _ = fmt.Fprintf(stdout, "%s=%s\n", key, plaintext)
	}

	var status []string
	if keyID != "" {
		status = append(status, fmt.Sprintf("key %q", keyID))
	}
	if hardwareKeys > 0 {
		status = append(status, fmt.Sprintf("%d via the hardware backend", hardwareKeys))
	}
	_, _ = fmt.Fprintf(stderr, "revealed %d encrypted sensitive value(s) from %s", len(encrypted), path)
	if len(status) > 0 {
		_, _ = fmt.Fprintf(stderr, " (%s)", strings.Join(status, "; "))
	}
	_, _ = fmt.Fprintln(stderr)
	return nil
}

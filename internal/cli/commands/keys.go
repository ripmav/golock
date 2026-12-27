package commands

import (
	"fmt"
	"io"
	"os"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
)

// The key commands (WP E5S2) manage the key pairs of the file backend
// (ADR 0005): P-256 key pairs as JSON files (mode 0600) under the
// golock config directory ($XDG_CONFIG_HOME/golock, fallback
// ~/.config/golock — no varlock legacy paths, ADR 0002/D8).

// GenerateKeyArgs are the flags of the generate-key command.
type GenerateKeyArgs struct {
	// CacheFlags are the global cache flags (WP E9S1),
	// accepted by every command.
	CacheFlags
	// KeyID is the optional positional key id; empty selects the
	// default key id (encryption.DefaultKeyID, D9).
	KeyID string `arg:"" optional:"" placeholder:"KEY-ID" help:"Key id to create. Defaults to golock-default."`
	// Plain prints the private key (256-bit hex scalar) to stdout and
	// nothing else there, so scripts can capture it; the storage
	// summary goes to stderr instead.
	Plain bool `name:"plain" help:"Print the private key (hex) to stdout instead of the summary."`
}

// NewGenerateKeyCommand returns the generate-key command (WP E5S2):
// it generates a P-256 key pair and stores it in the key store. An
// existing key id is never overwritten (delete-key is explicit).
func NewGenerateKeyCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "generate-key",
		Help: "Generate a P-256 key pair and store it in the key store.",
		Args: &GenerateKeyArgs{},
		Run: func(args any) error {
			return runGenerateKey(args.(*GenerateKeyArgs), stdout, stderr)
		},
	}
}

func runGenerateKey(ga *GenerateKeyArgs, stdout, stderr io.Writer) error {
	if err := applyCacheFlags(&ga.CacheFlags, stderr, os.Getenv); err != nil {
		return err
	}
	keyID := ga.KeyID
	if keyID == "" {
		keyID = encryption.DefaultKeyID
	}
	store, err := encryption.NewStore()
	if err != nil {
		return fmt.Errorf("generate-key: %w", err)
	}
	kp, err := store.Generate(keyID)
	if err != nil {
		return fmt.Errorf("generate-key: %w", err)
	}
	if ga.Plain {
		// --plain: stdout carries only the private key hex (the
		// 256-bit P-256 scalar) for machine consumption; the
		// human/script status goes to stderr.
		_, _ = fmt.Fprintf(stdout, "%x\n", kp.Private.Bytes())
		_, _ = fmt.Fprintf(stderr, "generated key %q (P-256), stored at %s\nwarning: the private key was printed to stdout\n",
			kp.KeyID, mustStorePath(store, kp.KeyID))
		return nil
	}
	_, _ = fmt.Fprintf(stdout, "generated key %q (P-256)\n", kp.KeyID)
	_, _ = fmt.Fprintf(stdout, "stored at:      %s\n", mustStorePath(store, kp.KeyID))
	_, _ = fmt.Fprintf(stdout, "public key:     %x\n", kp.Public.Bytes())
	_, _ = fmt.Fprintln(stderr, "note: the private key is stored in the key file (mode 0600); use --plain to print it")
	return nil
}

// mustStorePath returns the key-file path of keyID; key ids were
// validated by Generate, so the path cannot fail here.
func mustStorePath(store *encryption.Store, keyID string) string {
	path, err := store.Path(keyID)
	if err != nil {
		return "(unknown)"
	}
	return path
}

// ListKeyArgs are the flags of the list-key command (the global cache
// flags of WP E9S1 only).
type ListKeyArgs struct {
	// CacheFlags are the global cache flags (WP E9S1), accepted by
	// every command.
	CacheFlags
}

// listKeyEnv carries the injectable dependencies of the list-key
// command; detectHelper nil keeps the status file-only (the zero value
// must never trigger host detection in tests — E14S1).
type listKeyEnv struct {
	detectHelper func() (encryption.HelperClient, string)
}

// NewListKeyCommand returns the list-key command (WP E5S2): it lists
// the stored key pairs (id, creation time, public key), sorted by id.
// A stderr status line reports the active encryption backend (E14S1):
// the listed keys are always file-backend keys — hardware keys live in
// the helper.
func NewListKeyCommand(stdout, stderr io.Writer) *cli.Command {
	return newListKeyCommand(stdout, stderr, listKeyEnv{detectHelper: encryption.DetectHelper})
}

func newListKeyCommand(stdout, stderr io.Writer, env listKeyEnv) *cli.Command {
	return &cli.Command{
		Name: "list-key",
		Help: "List the stored key pairs.",
		Args: &ListKeyArgs{},
		Run: func(args any) error {
			la := args.(*ListKeyArgs)
			if err := applyCacheFlags(&la.CacheFlags, stderr, os.Getenv); err != nil {
				return err
			}
			return runListKey(stdout, stderr, env)
		},
	}
}

func runListKey(stdout, stderr io.Writer, env listKeyEnv) error {
	if env.detectHelper != nil {
		if helper, helperPath := env.detectHelper(); helper != nil {
			where := helperPath
			if where == "" {
				where = "native helper"
			}
			_, _ = fmt.Fprintf(stderr,
				"encryption backend: hardware (%s) — helper keys live in the helper (key %q); the keys below are file-backend keys\n",
				where, encryption.HelperDefaultKeyID)
		} else {
			_, _ = fmt.Fprintln(stderr, "encryption backend: file (no native helper detected)")
		}
	}
	store, err := encryption.NewStore()
	if err != nil {
		return fmt.Errorf("list-key: %w", err)
	}
	infos, err := store.List()
	if err != nil {
		return fmt.Errorf("list-key: %w", err)
	}
	if len(infos) == 0 {
		_, _ = fmt.Fprintf(stdout, "no keys stored in %s\n", store.KeysDir())
		return nil
	}
	for _, info := range infos {
		_, _ = fmt.Fprintf(stdout, "%s  created %s  public %s\n",
			info.KeyID, info.CreatedAt.Format("2006-01-02T15:04:05Z"), info.PublicHex)
	}
	return nil
}

// DeleteKeyArgs are the flags of the delete-key command.
type DeleteKeyArgs struct {
	// CacheFlags are the global cache flags (WP E9S1),
	// accepted by every command.
	CacheFlags
	// KeyID is the optional positional key id; empty selects the
	// default key id (encryption.DefaultKeyID, D9).
	KeyID string `arg:"" optional:"" placeholder:"KEY-ID" help:"Key id to delete. Defaults to golock-default."`
}

// NewDeleteKeyCommand returns the delete-key command (WP E5S2): it
// removes the key file of a stored key pair. Deleting is never
// interactive and has no undo — the key file (and with it the ability
// to decrypt values encrypted for it) is gone.
func NewDeleteKeyCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "delete-key",
		Help: "Delete a stored key pair (no undo).",
		Args: &DeleteKeyArgs{},
		Run: func(args any) error {
			return runDeleteKey(args.(*DeleteKeyArgs), stdout, stderr)
		},
	}
}

func runDeleteKey(da *DeleteKeyArgs, stdout, stderr io.Writer) error {
	if err := applyCacheFlags(&da.CacheFlags, stderr, os.Getenv); err != nil {
		return err
	}
	keyID := da.KeyID
	if keyID == "" {
		keyID = encryption.DefaultKeyID
	}
	store, err := encryption.NewStore()
	if err != nil {
		return fmt.Errorf("delete-key: %w", err)
	}
	if err := store.Delete(keyID); err != nil {
		return fmt.Errorf("delete-key: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "deleted key %q\n", keyID)
	_, _ = fmt.Fprintln(stderr, "warning: values encrypted for this key can no longer be decrypted by golock")
	return nil
}

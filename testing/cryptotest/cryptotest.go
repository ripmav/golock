// Package cryptotest provides shared helpers for the CLI tests around
// the E5 encryption commands (WP E5S4): temp-dir key stores, encrypted
// golock() value fixtures, canned prompters and a small runner for the
// full CLI stack (registry + kong). Stdin/prompt injection happens at
// command construction (the commands carry injectable dependency
// structs), so the runner only drives registry + kong. It must stay
// free of imports of internal/cli/commands (the command tests import
// this package — an import cycle would result).
package cryptotest

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/resolve"
)

// StoreDir returns a fresh temp dir suitable for $XDG_CONFIG_HOME (the
// key store root is <dir>/golock). Call t.Setenv("XDG_CONFIG_HOME", …)
// in the test to redirect the store.
func StoreDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// StoreWithDefaultKey returns a key store rooted at <tmp>/golock (the
// layout $XDG_CONFIG_HOME/golock produces) with the default key pair
// generated (encryption.DefaultKeyID). Use UseStoreDir to let the
// production store factory (encryption.NewStore) resolve to it.
func StoreWithDefaultKey(t *testing.T) *encryption.Store {
	t.Helper()
	store := encryption.NewStoreAt(filepath.Join(t.TempDir(), "golock"))
	if _, err := store.Generate(encryption.DefaultKeyID); err != nil {
		t.Fatalf("cryptotest: generate default key: %v", err)
	}
	return store
}

// UseStoreDir redirects $XDG_CONFIG_HOME so that encryption.NewStore()
// (the production store factory used by the load/run wiring) resolves
// to store's directory (ConfigDir = $XDG_CONFIG_HOME/golock).
func UseStoreDir(t *testing.T, store *encryption.Store) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", filepath.Dir(store.Dir()))
}

// LockValue encrypts plaintext for keyID (empty selects the default
// key) with the store and returns the raw golock("local:<base64>")
// value text for env-spec files (the E5S3 storage encoding).
func LockValue(t *testing.T, store *encryption.Store, keyID, plaintext string) string {
	t.Helper()
	if keyID == "" {
		keyID = encryption.DefaultKeyID
	}
	kp, err := store.Load(keyID)
	if err != nil {
		t.Fatalf("cryptotest: load key %q: %v", keyID, err)
	}
	envelope, err := encryption.Encrypt(kp.Public, []byte(plaintext))
	if err != nil {
		t.Fatalf("cryptotest: encrypt: %v", err)
	}
	return resolve.GolockResolverName + `("` + resolve.LocalPrefix +
		base64.StdEncoding.EncodeToString(envelope) + `")`
}

// Prompter returns a resolve.PromptFunc that yields the given answers
// in order. Calls beyond the answers fail — a test must never hang or
// loop on an exhausted prompter.
func Prompter(answers ...string) resolve.PromptFunc {
	i := 0
	return func(prompt string) (string, error) {
		if i >= len(answers) {
			return "", fmt.Errorf("cryptotest: prompter exhausted (prompt %q)", prompt)
		}
		answer := answers[i]
		i++
		if answer == "" {
			return "", fmt.Errorf("%w: empty canned answer", resolve.ErrPromptCancelled)
		}
		return answer, nil
	}
}

// WriteFile writes content verbatim to dir/name (mode 0644) and
// returns the path.
func WriteFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("cryptotest: write %s: %v", path, err)
	}
	return path
}

// Run drives reg with the given args through the full CLI stack and
// returns exit code, stdout and stderr.
func Run(t *testing.T, reg *cli.Registry, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

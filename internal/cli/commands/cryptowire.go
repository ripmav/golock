package commands

import (
	"fmt"
	"io"
	"os"

	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/resolve"
)

// newLockOption wires the golock() resolver into the resolve engine of
// load/run (WP E5S4 — the CLI wiring E5S3 deferred): golock("local:…")
// values are decrypted at resolve time with the store's private key,
// and golock(<prompt>) placeholders run the prompt → encrypt →
// write-back flow (E5S3). Prompts go to stderr so machine-readable
// stdout stays clean.
//
// A key store that cannot be opened (e.g. no home directory) still
// registers the resolver but without a store: configs without golock()
// values are unaffected, and golock() values then fail with the clear
// "no key store configured" error instead of "unknown function".
func newLockOption(stderr io.Writer) resolve.Option {
	store, err := encryption.NewStore()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "warning: key store unavailable (%v); golock() values cannot be resolved\n", err)
	}
	return resolve.WithLock(resolve.LockOptions{
		Store:  store,
		Prompt: resolve.StdinPrompter(os.Stdin, stderr),
	})
}

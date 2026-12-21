package commands

import (
	"testing"

	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
)

// TestRedactSecretsImplicitGolock: a golock()-wrapped value has no
// @sensitive decorator yet is sensitive — E4S1 §6.1 defaults undecorated
// items to @sensitive=true — so redactSecrets masks its resolved
// plaintext and scrubs embedded occurrences. Undecorated plain values
// are sensitive identically; short values are fully masked (§6.2).
func TestRedactSecretsImplicitGolock(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{Items: map[string]*load.Item{
		"TOKEN": {Key: "TOKEN", RawValue: `golock("local:AAEC")`},
		"PLAIN": {Key: "PLAIN", RawValue: "open"},
	}}
	res := resolve.Result{
		"TOKEN": "s3cret",
		"PLAIN": "open",
		"LEAK":  "prefix s3cret suffix",
	}
	got := redactSecrets(cfg, res)
	if got["TOKEN"] != "▒▒▒▒▒▒" {
		t.Errorf("TOKEN = %q, want masked (golock() value; short → full mask)", got["TOKEN"])
	}
	if got["LEAK"] != "prefix ▒▒▒▒▒▒ suffix" {
		t.Errorf("LEAK = %q, want scrubbed embedded secret", got["LEAK"])
	}
	if got["PLAIN"] != "▒▒▒▒" {
		t.Errorf("PLAIN = %q, want masked (undecorated → sensitive, E4S1 default)", got["PLAIN"])
	}
}

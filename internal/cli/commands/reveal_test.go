package commands

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/testing/cryptotest"
)

// runRevealCmd runs the reveal command through the full CLI stack with
// an injected key store; returns exit code, stdout and stderr.
func runRevealCmd(t *testing.T, store *encryption.Store, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newRevealCommand(&outBuf, &errBuf, revealEnv{
		store: func() (*encryption.Store, error) { return store, nil },
	}))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestRevealSensitiveValues(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env",
		"# header\n"+
			"# @public\nPUBLIC_VAR=plain-public\n"+
			"API_KEY="+cryptotest.LockValue(t, store, "", "s3cret-value")+"\n"+
			"# @sensitive\nDB_PW="+cryptotest.LockValue(t, store, "", "hunter2-pw")+"\n"+
			"PLAIN=just-plain\n")

	code, stdout, stderr := runRevealCmd(t, store, "reveal", dir)
	if code != 0 {
		t.Fatalf("reveal exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	// stdout: the plaintext route, one KEY=value line per sensitive
	// encrypted value, sorted by key.
	want := "API_KEY=s3cret-value\nDB_PW=hunter2-pw\n"
	if stdout != want {
		t.Errorf("stdout = %q, want %q", stdout, want)
	}
	// Plaintext and non-encrypted values are not part of the reveal
	// output; the status goes to stderr.
	for _, leak := range []string{"plain-public", "just-plain", "PUBLIC_VAR", "PLAIN"} {
		if strings.Contains(stdout, leak) || strings.Contains(stderr, leak) {
			t.Errorf("reveal leaked %q (stdout: %q, stderr: %q)", leak, stdout, stderr)
		}
	}
	if !strings.Contains(stderr, "revealed 2") {
		t.Errorf("stderr = %q, want the revealed-count status", stderr)
	}
}

func TestRevealRefusesNonSensitive(t *testing.T) {
	// Acceptance criterion (E5S4): reveal refuses non-sensitive keys.
	// An encrypted @public value is a misconfiguration: the command
	// fails closed (no partial plaintext on stdout).
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env",
		"API_KEY="+cryptotest.LockValue(t, store, "", "s3cret-value")+"\n"+
			"# @public\nPUBLIC_SECRET="+cryptotest.LockValue(t, store, "", "leaky-value")+"\n")

	code, stdout, stderr := runRevealCmd(t, store, "reveal", dir)
	if code == 0 {
		t.Fatal("reveal with an encrypted @public value exited 0, want refusal")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no plaintext on the refusal (fail closed)", stdout)
	}
	if !strings.Contains(stderr, "PUBLIC_SECRET") || !strings.Contains(stderr, "refusing") {
		t.Errorf("stderr = %q, want a refusal naming the non-sensitive key", stderr)
	}
	if strings.Contains(stdout+stderr, "leaky-value") {
		t.Errorf("refusal leaked the plaintext: %q / %q", stdout, stderr)
	}
}

func TestRevealRefusesNonSensitiveOnly(t *testing.T) {
	// Even a single non-sensitive encrypted value refuses the whole
	// reveal — sensitive ones stay encrypted until the file is fixed.
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env",
		"# @sensitive=false\nOPTION="+cryptotest.LockValue(t, store, "", "open-value")+"\n")

	code, stdout, _ := runRevealCmd(t, store, "reveal", dir)
	if code == 0 {
		t.Fatal("reveal of a @sensitive=false encrypted value exited 0, want refusal")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no plaintext on the refusal", stdout)
	}
}

func TestRevealNoEncryptedValues(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env", "PLAIN=just-plain\n")

	code, stdout, stderr := runRevealCmd(t, store, "reveal", dir)
	if code != 0 {
		t.Fatalf("reveal exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no output without encrypted values", stdout)
	}
	if !strings.Contains(stderr, "no encrypted values") {
		t.Errorf("stderr = %q, want the no-encrypted-values hint", stderr)
	}
}

func TestRevealWrongKeyFails(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	if _, err := store.Generate("k2"); err != nil {
		t.Fatalf("generate k2: %v", err)
	}
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env", "API_KEY="+cryptotest.LockValue(t, store, "k2", "k2-value")+"\n")

	// Without --key the default key cannot open a k2 value.
	code, stdout, stderr := runRevealCmd(t, store, "reveal", dir)
	if code == 0 {
		t.Fatal("reveal with the wrong key exited 0, want failure")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no plaintext on the key mismatch", stdout)
	}
	if !strings.Contains(stderr, "--key") {
		t.Errorf("stderr = %q, want the --key hint", stderr)
	}

	// With --key k2 the value reveals.
	code, stdout, _ = runRevealCmd(t, store, "reveal", "--key", "k2", dir)
	if code != 0 {
		t.Fatalf("reveal --key k2 exit = %d, want 0", code)
	}
	if stdout != "API_KEY=k2-value\n" {
		t.Errorf("stdout = %q, want %q", stdout, "API_KEY=k2-value\n")
	}
}

func TestRevealMissingKeyFails(t *testing.T) {
	store := encryption.NewStoreAt(cryptotest.StoreDir(t)) // no keys
	dir := t.TempDir()
	// The fixture value is encrypted for a (throwaway) default key;
	// reveal runs against the keyless store.
	fixture := cryptotest.LockValue(t, cryptotest.StoreWithDefaultKey(t), "", "value")
	cryptotest.WriteFile(t, dir, ".env", "API_KEY="+fixture+"\n")

	code, stdout, stderr := runRevealCmd(t, store, "reveal", dir)
	if code == 0 {
		t.Fatal("reveal without a stored key exited 0, want failure")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no plaintext when the key is missing", stdout)
	}
	if !strings.Contains(stderr, encryption.DefaultKeyID) {
		t.Errorf("stderr = %q, want it to mention the missing default key", stderr)
	}
}

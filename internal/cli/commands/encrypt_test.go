package commands

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/testing/cryptotest"
)

// encryptTestEnv builds the injectable dependency set of the encrypt
// command around a pre-generated key store (tests redirect the key
// store without touching $HOME).
func encryptTestEnv(t *testing.T, store *encryption.Store, stdin io.Reader) encryptEnv {
	t.Helper()
	return encryptEnv{
		stdin: stdin,
		store: func() (*encryption.Store, error) { return store, nil },
	}
}

// runEncryptCmd runs the encrypt command through the full CLI stack
// with the given environment; returns exit code, stdout and stderr.
func runEncryptCmd(t *testing.T, env encryptEnv, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newEncryptCommand(&outBuf, &errBuf, env))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// decryptStdout decodes the base64 ciphertext on stdout and decrypts
// it with the store's key pair (the round-trip contract).
func decryptStdout(t *testing.T, store *encryption.Store, keyID, stdout string) string {
	t.Helper()
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	if len(lines) != 1 || lines[0] == "" {
		t.Fatalf("stdout = %q, want exactly one ciphertext line", stdout)
	}
	envelope, err := base64.StdEncoding.DecodeString(lines[0])
	if err != nil {
		t.Fatalf("stdout is not valid base64 ciphertext: %v (%q)", err, stdout)
	}
	if len(envelope) < 4 || string(envelope[:4]) != "GLEN" {
		t.Errorf("ciphertext is not a GLEN envelope: %q", lines[0])
	}
	kp, err := store.Load(keyID)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	plaintext, err := encryption.Decrypt(kp.Private, envelope)
	if err != nil {
		t.Fatalf("decrypt round-trip: %v", err)
	}
	return string(plaintext)
}

func TestEncryptStdinCiphertextOnStdoutOnly(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	env := encryptTestEnv(t, store, strings.NewReader("s3cret-value\n"))

	code, stdout, stderr := runEncryptCmd(t, env, "encrypt")
	if code != 0 {
		t.Fatalf("encrypt exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	// stdout carries ONLY the ciphertext; the status goes to stderr.
	if strings.Contains(stdout, "encrypted") {
		t.Errorf("stdout carries status text: %q", stdout)
	}
	if !strings.Contains(stderr, "encrypted") || !strings.Contains(stderr, encryption.DefaultKeyID) {
		t.Errorf("stderr = %q, want the status line with the key id", stderr)
	}
	if got := decryptStdout(t, store, encryption.DefaultKeyID, stdout); got != "s3cret-value" {
		t.Errorf("round-trip = %q, want %q (one trailing newline stripped)", got, "s3cret-value")
	}
}

func TestEncryptPromptOnTTY(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	env := encryptTestEnv(t, store, strings.NewReader(""))
	env.isTTY = func(io.Reader) bool { return true }
	env.prompt = cryptotest.Prompter("prompted-value")

	code, stdout, _ := runEncryptCmd(t, env, "encrypt")
	if code != 0 {
		t.Fatalf("encrypt exit = %d, want 0", code)
	}
	if got := decryptStdout(t, store, encryption.DefaultKeyID, stdout); got != "prompted-value" {
		t.Errorf("round-trip = %q, want %q", got, "prompted-value")
	}
}

func TestEncryptPromptCancelled(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	env := encryptTestEnv(t, store, strings.NewReader(""))
	env.isTTY = func(io.Reader) bool { return true }
	env.prompt = cryptotest.Prompter("") // empty answer → ErrPromptCancelled

	code, stdout, stderr := runEncryptCmd(t, env, "encrypt")
	if code == 0 {
		t.Fatal("encrypt with a cancelled prompt exited 0, want failure")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no ciphertext after cancellation", stdout)
	}
	if !strings.Contains(stderr, "prompt cancelled") {
		t.Errorf("stderr = %q, want a prompt-cancelled message", stderr)
	}
}

func TestEncryptEmptyStdinNonTTYFails(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	env := encryptTestEnv(t, store, strings.NewReader(""))

	code, _, stderr := runEncryptCmd(t, env, "encrypt")
	if code == 0 {
		t.Fatal("encrypt with empty non-TTY stdin exited 0, want failure")
	}
	if !strings.Contains(stderr, "no input on stdin") {
		t.Errorf("stderr = %q, want the no-input hint", stderr)
	}
}

func TestEncryptKeyAndFileConflict(t *testing.T) {
	// Acceptance criterion (E5S4): --key and --file together → error.
	store := cryptotest.StoreWithDefaultKey(t)
	env := encryptTestEnv(t, store, strings.NewReader("value\n"))

	code, stdout, stderr := runEncryptCmd(t, env, "encrypt", "--key", "some-key", "--file", ".env")
	if code == 0 {
		t.Fatal("encrypt --key --file exited 0, want failure (conflict)")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no ciphertext on the conflict error", stdout)
	}
	if !strings.Contains(stderr, "--key") || !strings.Contains(stderr, "--file") {
		t.Errorf("stderr = %q, want it to name both conflicting flags", stderr)
	}
}

func TestEncryptMissingKeyFails(t *testing.T) {
	store := encryption.NewStoreAt(cryptotest.StoreDir(t)) // no keys generated
	env := encryptTestEnv(t, store, strings.NewReader("value\n"))

	code, stdout, stderr := runEncryptCmd(t, env, "encrypt")
	if code == 0 {
		t.Fatal("encrypt without a stored key exited 0, want failure")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no ciphertext when the key is missing", stdout)
	}
	if !strings.Contains(stderr, encryption.DefaultKeyID) {
		t.Errorf("stderr = %q, want it to mention the missing default key", stderr)
	}
}

func TestEncryptCustomKeyRoundTrip(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	if _, err := store.Generate("k2"); err != nil {
		t.Fatalf("generate k2: %v", err)
	}
	env := encryptTestEnv(t, store, strings.NewReader("k2-value\n"))

	code, stdout, _ := runEncryptCmd(t, env, "encrypt", "--key", "k2")
	if code != 0 {
		t.Fatalf("encrypt --key k2 exit = %d, want 0", code)
	}
	if got := decryptStdout(t, store, "k2", stdout); got != "k2-value" {
		t.Errorf("round-trip with k2 = %q, want %q", got, "k2-value")
	}
	// The value is NOT decryptable with the default key.
	kp, err := store.Load(encryption.DefaultKeyID)
	if err != nil {
		t.Fatalf("load default key: %v", err)
	}
	envelope, err := base64.StdEncoding.DecodeString(strings.TrimRight(stdout, "\n"))
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}
	if _, err := encryption.Decrypt(kp.Private, envelope); err == nil {
		t.Error("default key decrypted a value encrypted for k2")
	}
}

// encryptBatchFixture is the --file batch input: a sensitive secret, a
// @public value (must stay), an already-encrypted value (idempotency),
// an expression value (must stay), a multi-line value (must stay), an
// empty value, a trailing post-comment and an export-prefixed item.
// It returns the fixture text and the exact already-encrypted value
// line (encryption is randomized, so the assertion must reuse the
// fixture's own value).
func encryptBatchFixture(t *testing.T, store *encryption.Store) (content, already string) {
	t.Helper()
	already = "ALREADY=" + cryptotest.LockValue(t, store, "", "already-here")
	content = "# header comment\n" +
		"# @public\nPUBLIC_VAR=public-value\n" +
		"SECRET_VAR=hunter2-secret\n" +
		already + "\n" +
		"EXPR_VAR=$OTHER\n" +
		"MULTI={\n  a=1,\n}\n" +
		"EMPTY=\n" +
		"TRAILING=keepme   # post comment\n" +
		"export EXPORTED=exp-value\n"
	return content, already
}

func TestEncryptFileBatch(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	fixture, already := encryptBatchFixture(t, store)
	path := cryptotest.WriteFile(t, dir, ".env", fixture)
	env := encryptTestEnv(t, store, strings.NewReader(""))

	code, stdout, stderr := runEncryptCmd(t, env, "encrypt", "--file", path)
	if code != 0 {
		t.Fatalf("encrypt --file exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no output in --file mode (status goes to stderr)", stdout)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file after batch: %v", err)
	}
	got := string(data)

	// Structure is preserved.
	if !strings.Contains(got, "# header comment\n") {
		t.Errorf("header comment lost:\n%s", got)
	}
	// Sensitive secrets are encrypted (round-trip via the store).
	for key, want := range map[string]string{
		"SECRET_VAR": "hunter2-secret",
		"TRAILING":   "keepme", // post-comment variant: the plaintext was keepme
		"EXPORTED":   "exp-value",
	} {
		line := valueLine(t, got, key)
		envelope, ok, err := golockLocalEnvelope(line)
		if err != nil || !ok {
			t.Errorf("key %q not encrypted after batch: %q", key, line)
			continue
		}
		kp, err := store.Load(encryption.DefaultKeyID)
		if err != nil {
			t.Fatalf("load key: %v", err)
		}
		plaintext, err := encryption.Decrypt(kp.Private, envelope)
		if err != nil || string(plaintext) != want {
			t.Errorf("key %q round-trip = %q (%v), want %q", key, plaintext, err, want)
		}
	}
	// The export prefix and the post-comment survive the rewrite.
	if !strings.Contains(got, "export EXPORTED=golock(") {
		t.Errorf("export prefix lost:\n%s", got)
	}
	if !strings.Contains(got, "# post comment") {
		t.Errorf("post comment lost:\n%s", got)
	}
	// Non-sensitive, expression, multi-line, empty and already-encrypted
	// values are untouched.
	for _, keep := range []string{
		"PUBLIC_VAR=public-value\n",
		"EXPR_VAR=$OTHER\n",
		"EMPTY=\n",
		"# @public\n",
	} {
		if !strings.Contains(got, keep) {
			t.Errorf("line %q changed unexpectedly:\n%s", keep, got)
		}
	}
	if !strings.Contains(got, "MULTI={\n  a=1,\n}\n") {
		t.Errorf("multi-line value changed:\n%s", got)
	}
	// The already-encrypted value is byte-identical (idempotency).
	if !strings.Contains(got, already+"\n") {
		t.Errorf("already-encrypted value was rewritten:\n%s", got)
	}
	// Status/warnings on stderr: 3 encrypted, 4 skipped (public,
	// expression, multi-line, empty).
	if !strings.Contains(stderr, "encrypted 3 value(s)") || !strings.Contains(stderr, "4 skipped") {
		t.Errorf("stderr = %q, want the 3-encrypted/4-skipped summary", stderr)
	}

	// Idempotent re-run: nothing to encrypt, file byte-identical.
	code, _, stderr = runEncryptCmd(t, env, "encrypt", "--file", path)
	if code != 0 {
		t.Fatalf("second encrypt --file exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "nothing to encrypt") {
		t.Errorf("stderr = %q, want the nothing-to-encrypt message", stderr)
	}
	again, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file after re-run: %v", err)
	}
	if !bytes.Equal(again, data) {
		t.Error("re-run modified the file (batch is not idempotent)")
	}
}

func TestEncryptFileBatchSkipsPublicOnlyFile(t *testing.T) {
	// A file whose only values are @public: nothing to encrypt, and
	// the file stays byte-identical.
	store := cryptotest.StoreWithDefaultKey(t)
	dir := t.TempDir()
	content := "# @public\nPUBLIC_VAR=public-value\n"
	path := cryptotest.WriteFile(t, dir, ".env", content)
	env := encryptTestEnv(t, store, strings.NewReader(""))

	code, _, stderr := runEncryptCmd(t, env, "encrypt", "--file", path)
	if code != 0 {
		t.Fatalf("encrypt --file exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "nothing to encrypt") {
		t.Errorf("stderr = %q, want the nothing-to-encrypt message", stderr)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if string(data) != content {
		t.Errorf("file changed although nothing was encryptable:\n%s", data)
	}
}

func TestEncryptFileDirectoryRejected(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	env := encryptTestEnv(t, store, strings.NewReader(""))

	code, _, stderr := runEncryptCmd(t, env, "encrypt", "--file", t.TempDir())
	if code == 0 {
		t.Fatal("encrypt --file <dir> exited 0, want failure")
	}
	if !strings.Contains(stderr, "directory") {
		t.Errorf("stderr = %q, want the directory hint", stderr)
	}
}

func TestEncryptFileMissingKeyFails(t *testing.T) {
	store := encryption.NewStoreAt(cryptotest.StoreDir(t)) // no keys
	dir := t.TempDir()
	path := cryptotest.WriteFile(t, dir, ".env", "SECRET_VAR=hunter2-secret\n")
	env := encryptTestEnv(t, store, strings.NewReader(""))

	code, _, stderr := runEncryptCmd(t, env, "encrypt", "--file", path)
	if code == 0 {
		t.Fatal("encrypt --file without a stored key exited 0, want failure")
	}
	if !strings.Contains(stderr, encryption.DefaultKeyID) {
		t.Errorf("stderr = %q, want it to mention the missing default key", stderr)
	}
	// The file is untouched (fail before any edit).
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if string(data) != "SECRET_VAR=hunter2-secret\n" {
		t.Errorf("file changed although the key was missing:\n%s", data)
	}
}

// valueLine returns the raw value of KEY in the env-spec text (the
// text after "KEY=", tolerating the export prefix and a trailing
// post-comment — the fixtures keep values otherwise comment-free).
func valueLine(t *testing.T, text, key string) string {
	t.Helper()
	for line := range strings.SplitSeq(text, "\n") {
		s := strings.TrimSuffix(line, " # post comment")
		s = strings.TrimPrefix(s, "export ")
		if after, ok := strings.CutPrefix(s, key+"="); ok {
			return after
		}
	}
	t.Fatalf("key %q not found in:\n%s", key, text)
	return ""
}

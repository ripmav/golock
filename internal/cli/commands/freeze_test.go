package commands

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/blobcrypto"
	"github.com/ripmav/golock/internal/cache"
	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/freeze"
	"github.com/ripmav/golock/testing/cryptotest"
)

// testBlobKey is a deterministic valid blob key (64 hex characters)
// for the freeze command tests; it is not a secret.
const testBlobKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// runFreezeCmd runs the freeze command through the full CLI stack with
// an injected environment (the blob key lookup); returns exit code,
// stdout and stderr.
func runFreezeCmd(t *testing.T, keyEnv string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newFreezeCommand(&outBuf, &errBuf, freezeEnv{
		getenv: func(name string) string {
			if name == blobcrypto.KeyEnvVar {
				return keyEnv
			}
			return ""
		},
	}))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// writeFreezeSource writes a minimal .env into dir and returns dir.
func writeFreezeSource(t *testing.T, dir, content string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0o644); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	return dir
}

// decodeFrozenFile decrypts (or parses as plaintext) the frozen file at
// path and returns the parsed document.
func decodeFrozenFile(t *testing.T, path, keyHex string) freeze.Document {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read frozen file: %v", err)
	}
	payload := raw
	if strings.HasPrefix(string(raw), "golock:blob:") {
		key, err := blobcrypto.ParseKey(keyHex)
		if err != nil {
			t.Fatalf("parse key: %v", err)
		}
		payload, err = key.Decrypt(raw)
		if err != nil {
			t.Fatalf("decrypt frozen file: %v", err)
		}
	}
	var doc freeze.Document
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatalf("unmarshal frozen document: %v", err)
	}
	return doc
}

func TestFreezeEncryptedFileMode0600(t *testing.T) {
	dir := writeFreezeSource(t, t.TempDir(), "APP_NAME=golock\nPORT=8080\n")
	// Pin the environment: no stray GOLOCK_ENV/DEPLOY flags.
	t.Setenv("GOLOCK_ENV", "")

	code, stdout, stderr := runFreezeCmd(t, testBlobKey, "freeze", dir)
	if code != 0 {
		t.Fatalf("freeze exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (file route)", stdout)
	}

	path := filepath.Join(dir, freeze.DefaultFileName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat frozen file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("frozen file mode = %v, want 0600", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(raw), "golock:blob:v1:") {
		t.Errorf("frozen file is not a blob envelope: %q", truncate(string(raw), 60))
	}
	doc := decodeFrozenFile(t, path, testBlobKey)
	if !doc.Frozen || doc.BlobFormatVersion != freeze.BlobFormatVersion {
		t.Errorf("document markers wrong: frozen=%v version=%d", doc.Frozen, doc.BlobFormatVersion)
	}
	if doc.Config["APP_NAME"].Value != "golock" || doc.Config["PORT"].Value != "8080" {
		t.Errorf("config values wrong: %+v", doc.Config)
	}
	if !doc.Config["APP_NAME"].IsSensitive {
		t.Error("APP_NAME isSensitive = false, want true")
	}
	// Summary on stderr.
	if !strings.Contains(stderr, "frozen:") || !strings.Contains(stderr, "encrypted") {
		t.Errorf("stderr = %q, want the freeze summary", stderr)
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

func TestFreezeFailFastWithoutKey(t *testing.T) {
	dir := writeFreezeSource(t, t.TempDir(), "APP_NAME=golock\n")
	t.Setenv("GOLOCK_ENV", "")

	// Empty key env → ErrKeyUnset → fail-fast BEFORE anything is
	// written (and without load/resolve side effects).
	code, stdout, stderr := runFreezeCmd(t, "", "freeze", dir)
	if code == 0 {
		t.Fatalf("freeze exit = 0, want failure (stdout: %q)", stdout)
	}
	if !strings.Contains(stderr, blobcrypto.KeyEnvVar) || !strings.Contains(stderr, "--allow-plaintext") {
		t.Errorf("stderr = %q, want the key/allow-plaintext hint", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, freeze.DefaultFileName)); !os.IsNotExist(err) {
		t.Errorf("frozen file created despite missing key: %v", err)
	}
}

func TestFreezeInvalidKeyFailsFast(t *testing.T) {
	dir := writeFreezeSource(t, t.TempDir(), "APP_NAME=golock\n")
	t.Setenv("GOLOCK_ENV", "")

	code, _, stderr := runFreezeCmd(t, "not-a-key", "freeze", dir)
	if code == 0 {
		t.Fatal("freeze exit = 0, want failure for an invalid key")
	}
	if !strings.Contains(stderr, "--allow-plaintext") {
		t.Errorf("stderr = %q, want the --allow-plaintext hint", stderr)
	}
}

func TestFreezeAllowPlaintext(t *testing.T) {
	dir := writeFreezeSource(t, t.TempDir(), "APP_NAME=golock\n")
	t.Setenv("GOLOCK_ENV", "")

	code, _, stderr := runFreezeCmd(t, "", "freeze", dir, "--allow-plaintext")
	if code != 0 {
		t.Fatalf("freeze exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "UNENCRYPTED") {
		t.Errorf("stderr = %q, want the plaintext warning", stderr)
	}
	path := filepath.Join(dir, freeze.DefaultFileName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat frozen file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("plaintext frozen file mode = %v, want 0600", info.Mode().Perm())
	}
	doc := decodeFrozenFile(t, path, "")
	if doc.Config["APP_NAME"].Value != "golock" {
		t.Errorf("config values wrong: %+v", doc.Config)
	}
	if !strings.Contains(stderr, "plaintext") {
		t.Errorf("stderr = %q, want the plaintext summary", stderr)
	}
}

func TestFreezeKeyWinsOverAllowPlaintext(t *testing.T) {
	dir := writeFreezeSource(t, t.TempDir(), "APP_NAME=golock\n")
	t.Setenv("GOLOCK_ENV", "")

	code, _, stderr := runFreezeCmd(t, testBlobKey, "freeze", dir, "--allow-plaintext")
	if code != 0 {
		t.Fatalf("freeze exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, freeze.DefaultFileName))
	if !strings.HasPrefix(string(raw), "golock:blob:v1:") {
		t.Errorf("a valid key must encrypt even with --allow-plaintext: %q", truncate(string(raw), 60))
	}
	if strings.Contains(stderr, "UNENCRYPTED") {
		t.Errorf("stderr = %q, want no plaintext warning", stderr)
	}
}

func TestFreezeOutStdoutBlobTransport(t *testing.T) {
	dir := writeFreezeSource(t, t.TempDir(), "APP_NAME=golock\n")
	t.Setenv("GOLOCK_ENV", "")

	code, stdout, stderr := runFreezeCmd(t, testBlobKey, "freeze", dir, "--out", "-")
	if code != 0 {
		t.Fatalf("freeze exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	line := strings.TrimRight(stdout, "\n")
	if !strings.HasPrefix(line, "golock:blob:v1:") {
		t.Fatalf("stdout is not a blob envelope line: %q", truncate(line, 60))
	}
	if strings.Contains(strings.TrimRight(stdout, "\n"), "\n") {
		t.Errorf("stdout carries more than one line: %q", stdout)
	}
	// The envelope decrypts to the frozen document.
	key, _ := blobcrypto.ParseKey(testBlobKey)
	payload, err := key.Decrypt([]byte(line))
	if err != nil {
		t.Fatalf("decrypt stdout envelope: %v", err)
	}
	var doc freeze.Document
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatalf("unmarshal stdout document: %v", err)
	}
	if doc.Config["APP_NAME"].Value != "golock" {
		t.Errorf("config values wrong: %+v", doc.Config)
	}
	// Summary on stderr, naming the blob transport; no file written.
	if !strings.Contains(stderr, "frozen:") || !strings.Contains(stderr, "stdout") {
		t.Errorf("stderr = %q, want the summary with the transport target", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, freeze.DefaultFileName)); !os.IsNotExist(err) {
		t.Errorf("frozen file written despite --out -: %v", err)
	}
}

func TestFreezeBootViolationSchemaError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env.schema"), []byte(
		"# @dynamic=boot\nSECRET_BOOT=\n\n# @public\nDERIVED=x${SECRET_BOOT}y\n"), 0o644); err != nil {
		t.Fatalf("write schema: %v", err)
	}
	t.Setenv("GOLOCK_ENV", "")

	code, _, stderr := runFreezeCmd(t, testBlobKey, "freeze", dir)
	if code == 0 {
		t.Fatalf("freeze exit = 0, want schema error (stderr: %s)", stderr)
	}
	if !strings.Contains(stderr, "boot key") || !strings.Contains(stderr, "SECRET_BOOT") {
		t.Errorf("stderr = %q, want the boot-key schema error", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, freeze.DefaultFileName)); !os.IsNotExist(err) {
		t.Errorf("frozen file written despite schema error: %v", err)
	}
}

func TestFreezeAtomicityOldFilePreservedOnError(t *testing.T) {
	dir := writeFreezeSource(t, t.TempDir(), "APP_NAME=golock\n")
	t.Setenv("GOLOCK_ENV", "")
	path := filepath.Join(dir, freeze.DefaultFileName)

	// A pre-existing frozen file (old content, old mode).
	if err := os.WriteFile(path, []byte("OLD-CONTENT"), 0o600); err != nil {
		t.Fatalf("seed frozen file: %v", err)
	}

	// Break the graph: an unknown reference fails resolution → the
	// old file must stay untouched (atomic temp+rename contract).
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte("APP_NAME=${NO_SUCH_KEY_XYZ}\n"), 0o644); err != nil {
		t.Fatalf("break .env: %v", err)
	}
	code, _, stderr := runFreezeCmd(t, testBlobKey, "freeze", dir)
	if code == 0 {
		t.Fatalf("freeze exit = 0, want resolve error (stderr: %s)", stderr)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "OLD-CONTENT" {
		t.Errorf("frozen file = %q, want the old content preserved", data)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

func TestFreezeDefaultPathForFileSource(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "custom.env")
	if err := os.WriteFile(src, []byte("APP_NAME=filesource\n"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	t.Setenv("GOLOCK_ENV", "")

	code, _, stderr := runFreezeCmd(t, testBlobKey, "freeze", src)
	if code != 0 {
		t.Fatalf("freeze exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	path := filepath.Join(dir, freeze.DefaultFileName)
	doc := decodeFrozenFile(t, path, testBlobKey)
	if doc.Config["APP_NAME"].Value != "filesource" {
		t.Errorf("config values wrong: %+v", doc.Config)
	}
	if doc.BasePath != filepath.ToSlash(dir) {
		t.Errorf("basePath = %q, want %q", doc.BasePath, filepath.ToSlash(dir))
	}
}

func TestFreezeGolockValuesDecrypted(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	cryptotest.UseStoreDir(t, store)
	dir := writeFreezeSource(t, t.TempDir(),
		"# @public\nTOKEN="+cryptotest.LockValue(t, store, "", "s3cret-frozen")+"\n")
	t.Setenv("GOLOCK_ENV", "")

	code, _, stderr := runFreezeCmd(t, testBlobKey, "freeze", dir)
	if code != 0 {
		t.Fatalf("freeze exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	doc := decodeFrozenFile(t, filepath.Join(dir, freeze.DefaultFileName), testBlobKey)
	// The golock() value is resolved at freeze time: the runtime needs
	// no credentials (the core E6S2 promise).
	if got := doc.Config["TOKEN"].Value; got != "s3cret-frozen" {
		t.Errorf("TOKEN = %q, want s3cret-frozen (decrypted at freeze)", got)
	}
}

// TestFreezeCacheResolverSchema is the regression test for E9S2 bug
// review 1 (bug 2): the freeze engine must carry the cache() resolver
// wiring like every other resolve engine (D-7) — before the fix the
// whole freeze run failed on any cache() schema with `resolver "cache"
// is not registered`. Runs without a cache key (memory store, no
// files) and with --skip-cache (disabled store).
func TestFreezeCacheResolverSchema(t *testing.T) {
	t.Setenv(cache.KeyEnvVar, "") // unset: the auto policy falls to memory.
	for _, tc := range []struct {
		name  string
		extra []string
	}{
		{"plain", nil},
		{"skip-cache", []string{"--skip-cache"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeFreezeSource(t, t.TempDir(), "SECRET=cache($(echo frozen-cached),ttl=1h)\n")
			t.Setenv("GOLOCK_ENV", "")

			args := append([]string{"freeze"}, tc.extra...)
			args = append(args, dir)
			code, _, stderr := runFreezeCmd(t, testBlobKey, args...)
			if code != 0 {
				t.Fatalf("freeze exit = %d, want 0 (stderr: %s)", code, stderr)
			}
			if strings.Contains(stderr, "not registered") {
				t.Errorf("stderr = %q, want no resolver-not-registered error", stderr)
			}
			doc := decodeFrozenFile(t, filepath.Join(dir, freeze.DefaultFileName), testBlobKey)
			if got := doc.Config["SECRET"].Value; got != "frozen-cached" {
				t.Errorf("SECRET = %q, want frozen-cached", got)
			}
		})
	}
}

// truncate renders s with at most n characters for error messages.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

package commands

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/blobcrypto"
	"github.com/ripmav/golock/internal/freeze"
)

// The __GOLOCK_ENV blob transport tests (WP E6S4): reuse without
// re-resolution on an identical graph, re-resolution on drift, hard
// structural errors and the freeze-side transport rules. The
// environment is injected (frozenEnv); nothing touches the process
// env except the controlled t.TempDir sources.

// brokenRefFixture resolves with an error IF (and only if) the run
// command actually resolves the data source: the reference has no
// target, so any re-resolution fails. Reuse of a matching blob must
// never touch it.
const brokenRefFixture = "BROKEN=${NO_SUCH_ITEM}\n"

// injectedBlobEnvelope encrypts doc with the test key and returns the
// __GOLOCK_ENV blob value.
func injectedBlobEnvelope(t *testing.T, doc *freeze.Document) string {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal document: %v", err)
	}
	key, err := blobcrypto.ParseKey(frozenTestEnvKey)
	if err != nil {
		t.Fatalf("parse blob key: %v", err)
	}
	envelope, err := key.Encrypt(data)
	if err != nil {
		t.Fatalf("encrypt document: %v", err)
	}
	return string(envelope)
}

// recordedBlobDoc builds a frozen document that records dir/.env with
// its CURRENT content hash and the given config entries.
func recordedBlobDoc(t *testing.T, dir string, config map[string]*freeze.ConfigEntry) *freeze.Document {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatalf("read .env: %v", err)
	}
	sum := sha256.Sum256(data)
	return &freeze.Document{
		BlobFormatVersion: freeze.BlobFormatVersion,
		BasePath:          filepath.ToSlash(dir),
		Sources: []freeze.SourceRecord{{
			Path:        ".env",
			ContentHash: "sha256:" + hex.EncodeToString(sum[:]),
		}},
		Config: config,
		Frozen: true,
	}
}

// injectedRunEnv builds the frozenEnv for an active blob transport
// with the given blob value.
func injectedRunEnv(blob string, extra map[string]string) frozenEnv {
	vars := map[string]string{UseInjectedEnvVar: "1"}
	if blob != "" {
		vars[InjectedEnvBlobVar] = blob
	}
	maps.Copy(vars, extra)
	return injectedFrozenEnv(keyEnv(vars), nil)
}

// TestRunInjectedEnvReuseWithoutResolution is the E6S4 acceptance
// case: a nested run with an injected blob and an IDENTICAL data
// source reuses the recorded values — the data source is never
// resolved (the fixture would fail resolution if it were).
func TestRunInjectedEnvReuseWithoutResolution(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(brokenRefFixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	doc := recordedBlobDoc(t, dir, map[string]*freeze.ConfigEntry{
		"INJECTED": {Value: "from-blob"},
	})
	env := injectedRunEnv(injectedBlobEnvelope(t, doc), nil)
	code, stdout, stderr := runRunFrozen(t, env, append([]string{"run", "--path", dir, "--"}, sh(`printf '%s' "$INJECTED"`)...)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (re-resolution must not happen; stderr: %s)", code, stderr)
	}
	if stdout != "from-blob" {
		t.Errorf("child saw %q, want the blob value %q", stdout, "from-blob")
	}
	if strings.Contains(stderr, "drifted") {
		t.Errorf("identical graph warned as drifted: %s", stderr)
	}
}

// TestRunInjectedEnvDriftReResolves pins the drift direction: a
// changed source file re-resolves through the normal pipeline (new
// values win over the blob) — and a broken source surfaces its
// resolution error instead of the stale blob.
func TestRunInjectedEnvDriftReResolves(t *testing.T) {
	t.Run("changed content re-resolves to the new values", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("# @public\nAPP_NAME=old\n"), 0o644); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		doc := recordedBlobDoc(t, dir, map[string]*freeze.ConfigEntry{
			"APP_NAME": {Value: "blob-value"},
		})
		blob := injectedBlobEnvelope(t, doc)
		// Drift: the source changes after the freeze.
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("# @public\nAPP_NAME=new\n"), 0o644); err != nil {
			t.Fatalf("mutate fixture: %v", err)
		}
		env := injectedRunEnv(blob, nil)
		code, stdout, stderr := runRunFrozen(t, env, append([]string{"run", "--path", dir, "--"}, sh(`printf '%s' "$APP_NAME"`)...)...)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if stdout != "new" {
			t.Errorf("child saw %q, want the freshly resolved value %q (not the blob value)", stdout, "new")
		}
		if !strings.Contains(stderr, "drifted") || !strings.Contains(stderr, "re-resolving") {
			t.Errorf("stderr lacks the drift warning: %s", stderr)
		}
	})

	t.Run("drift surfaces the resolution error", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(brokenRefFixture), 0o644); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		doc := recordedBlobDoc(t, dir, map[string]*freeze.ConfigEntry{
			"INJECTED": {Value: "from-blob"},
		})
		blob := injectedBlobEnvelope(t, doc)
		// Drift into a source that cannot resolve.
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("# @public\nAPP_NAME=changed\nBROKEN=${NO_SUCH_ITEM}\n"), 0o644); err != nil {
			t.Fatalf("mutate fixture: %v", err)
		}
		env := injectedRunEnv(blob, nil)
		code, stdout, _ := runRunFrozen(t, env, append([]string{"run", "--path", dir, "--"}, sh(`printf '%s' "$INJECTED"`)...)...)
		if code == 0 {
			t.Errorf("exit code = 0, want the resolution error after drift (stdout: %q)", stdout)
		}
	})

	t.Run("new file appears is drift", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("# @public\nAPP_NAME=old\n"), 0o644); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		doc := recordedBlobDoc(t, dir, map[string]*freeze.ConfigEntry{
			"APP_NAME": {Value: "blob-value"},
		})
		blob := injectedBlobEnvelope(t, doc)
		if err := os.WriteFile(filepath.Join(dir, ".env.local"), []byte("# @public\nAPP_NAME=late\n"), 0o644); err != nil {
			t.Fatalf("write late file: %v", err)
		}
		env := injectedRunEnv(blob, nil)
		code, stdout, stderr := runRunFrozen(t, env, append([]string{"run", "--path", dir, "--"}, sh(`printf '%s' "$APP_NAME"`)...)...)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if stdout != "late" {
			t.Errorf("child saw %q, want the re-resolved value %q", stdout, "late")
		}
		if !strings.Contains(stderr, "drifted") {
			t.Errorf("stderr lacks the drift warning: %s", stderr)
		}
	})
}

// TestRunInjectedEnvHardErrors pins the fail-closed policy for
// STRUCTURAL blob problems (the E6S3 frozen-file policy applies to the
// blob transport); content drift is deliberately NOT among them.
func TestRunInjectedEnvHardErrors(t *testing.T) {
	tests := []struct {
		name    string
		env     frozenEnv
		wantSub string
	}{
		{
			name:    "activation without blob",
			env:     injectedRunEnv("", nil),
			wantSub: InjectedEnvBlobVar,
		},
		{
			name:    "plaintext blob is rejected",
			env:     injectedRunEnv(`{"blobFormatVersion":1,"frozen":true}`, nil),
			wantSub: "encrypted",
		},
		{
			name: "wrong key fails hard",
			env: injectedRunEnv(
				func() string {
					key, _ := blobcrypto.ParseKey("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
					data, _ := json.Marshal(&freeze.Document{BlobFormatVersion: 1, Frozen: true})
					out, err := key.Encrypt(data)
					if err != nil {
						panic(err)
					}
					return string(out)
				}(), nil),
			wantSub: "decryption failed",
		},
		{
			name:    "_GOLOCK_FILTER is rejected",
			env:     injectedRunEnv("golock:blob:v1:AAAA", map[string]string{LoadFilterEnvVar: "A"}),
			wantSub: LoadFilterEnvVar,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("APP_NAME=v\n"), 0o644); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			code, _, stderr := runRunFrozen(t, tt.env, append([]string{"run", "--path", dir, "--"}, sh("true")...)...)
			if code == 0 {
				t.Fatalf("exit code = 0, want a hard error (stderr: %s)", stderr)
			}
			if !strings.Contains(stderr, tt.wantSub) {
				t.Errorf("stderr = %q, want it to mention %q", stderr, tt.wantSub)
			}
		})
	}
}

// TestRunInjectedEnvInactiveForms pins the activation semantics: only
// "1"/"true" (case-insensitive) activate; any other value leaves the
// normal resolution in place even when a blob is present.
func TestRunInjectedEnvInactiveForms(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("# @public\nAPP_NAME=from-disk\n"), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	doc := recordedBlobDoc(t, dir, map[string]*freeze.ConfigEntry{
		"APP_NAME": {Value: "from-blob"},
	})
	blob := injectedBlobEnvelope(t, doc)
	for _, value := range []string{"", "0", "false", "yes"} {
		t.Run("value "+value, func(t *testing.T) {
			env := injectedRunEnv(blob, map[string]string{UseInjectedEnvVar: value})
			code, stdout, _ := runRunFrozen(t, env, append([]string{"run", "--path", dir, "--"}, sh(`printf '%s' "$APP_NAME"`)...)...)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0", code)
			}
			if stdout != "from-disk" {
				t.Errorf("child saw %q, want normal resolution (%q) for the inactive value %q", stdout, "from-disk", value)
			}
		})
	}
	t.Run("'true' activates case-insensitively", func(t *testing.T) {
		env := injectedRunEnv(blob, map[string]string{UseInjectedEnvVar: "TRUE"})
		code, stdout, _ := runRunFrozen(t, env, append([]string{"run", "--path", dir, "--"}, sh(`printf '%s' "$APP_NAME"`)...)...)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if stdout != "from-blob" {
			t.Errorf("child saw %q, want the blob value %q", stdout, "from-blob")
		}
	})
}

// TestRunInjectedEnvBootOverride checks that boot keys keep their
// E6S3 semantics on the blob route: the process-lookup value
// overrides the recorded default (the lookup is injected).
func TestRunInjectedEnvBootOverride(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("APP_NAME=v\n"), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	doc := recordedBlobDoc(t, dir, map[string]*freeze.ConfigEntry{
		"BOOT_PORT": {Value: "8080", Boot: &freeze.BootSpec{Type: "port"}},
	})
	blob := injectedBlobEnvelope(t, doc)
	env := injectedFrozenEnv(keyEnv(map[string]string{
		UseInjectedEnvVar:  "1",
		InjectedEnvBlobVar: blob,
	}), map[string]string{"BOOT_PORT": "9090"})
	code, stdout, stderr := runRunFrozen(t, env, append([]string{"run", "--path", dir, "--"}, sh(`printf '%s' "$BOOT_PORT"`)...)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "9090" {
		t.Errorf("child saw %q, want the boot override %q", stdout, "9090")
	}
}

// TestRunInjectedEnvRedactsSensitiveBlobValues checks the E4S2/E4S3
// output route on the blob transport: a recorded sensitive value is
// masked in the piped child stdout.
func TestRunInjectedEnvRedactsSensitiveBlobValues(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("APP_NAME=v\n"), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	doc := recordedBlobDoc(t, dir, map[string]*freeze.ConfigEntry{
		"INJ_SECRET": {Value: "hunter2secret", IsSensitive: true},
	})
	env := injectedRunEnv(injectedBlobEnvelope(t, doc), nil)
	code, stdout, stderr := runRunFrozen(t, env, append([]string{"run", "--path", dir, "--"}, sh(`printf '%s' "$INJ_SECRET"`)...)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if strings.Contains(stdout, "hunter2secret") {
		t.Errorf("stdout leaks the sensitive blob value: %q", stdout)
	}
	if stdout == "" {
		t.Errorf("stdout is empty, want the masked value")
	}
}

// TestFreezeBlobTransportRequiresKey pins the E6S4 decision: the
// blob transport (--out -) is always encrypted — --allow-plaintext
// does not extend to it.
func TestFreezeBlobTransportRequiresKey(t *testing.T) {
	dir := writeFreezeSource(t, t.TempDir(), "APP_NAME=golock\n")
	code, stdout, stderr := runFreezeCmd(t, "", "freeze", dir, "--out", "-", "--allow-plaintext")
	if code == 0 {
		t.Fatalf("exit code = 0, want the missing-key error (stdout: %q)", stdout)
	}
	if !strings.Contains(stderr, blobcrypto.KeyEnvVar) || !strings.Contains(stderr, "always encrypted") {
		t.Errorf("stderr = %q, want the blob-transport key requirement", stderr)
	}
}

// TestFreezeBlobTransportSizeLimits pins the §7.1 limits on the blob
// transport (E6S4 clean-room decision): a single value over 4 KB and
// an envelope over 128 KB both fail; the file route is not capped.
func TestFreezeBlobTransportSizeLimits(t *testing.T) {
	t.Run("value over 4KB fails the blob transport", func(t *testing.T) {
		big := strings.Repeat("x", freeze.MaxValueBytes+1)
		dir := writeFreezeSource(t, t.TempDir(), "APP_NAME="+big+"\n")
		code, _, stderr := runFreezeCmd(t, testBlobKey, "freeze", dir, "--out", "-")
		if code == 0 {
			t.Fatalf("exit code = 0, want the value-limit error")
		}
		if !strings.Contains(stderr, "APP_NAME") || !strings.Contains(stderr, "limit") {
			t.Errorf("stderr = %q, want the value-limit error naming the key", stderr)
		}
		if strings.Contains(stderr, big) {
			t.Errorf("stderr quotes the oversized value")
		}
	})

	t.Run("envelope over 128KB fails the blob transport", func(t *testing.T) {
		// 40 values of ~3.5KB each: every value is under the 4KB cap,
		// but the encrypted envelope passes 128KB.
		var sb strings.Builder
		for i := range 40 {
			key := "BIG_" + string(rune('A'+i/26)) + string(rune('A'+i%26))
			sb.WriteString(key + "=" + strings.Repeat("y", 3500) + "\n")
		}
		dir := writeFreezeSource(t, t.TempDir(), sb.String())
		code, _, stderr := runFreezeCmd(t, testBlobKey, "freeze", dir, "--out", "-")
		if code == 0 {
			t.Fatalf("exit code = 0, want the envelope-limit error")
		}
		if !strings.Contains(stderr, "limit") {
			t.Errorf("stderr = %q, want the envelope-limit error", stderr)
		}
	})

	t.Run("the file route is not size-capped", func(t *testing.T) {
		big := strings.Repeat("x", freeze.MaxValueBytes+1)
		dir := writeFreezeSource(t, t.TempDir(), "APP_NAME="+big+"\n")
		code, _, stderr := runFreezeCmd(t, testBlobKey, "freeze", dir)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
	})
}

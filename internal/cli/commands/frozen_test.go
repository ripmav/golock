package commands

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/blobcrypto"
	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/freeze"
	"github.com/ripmav/golock/internal/plugin"
)

// The frozen loading tests (WP E6S3) exercise load/run through the
// full CLI stack with an injected environment (frozenEnv): activation
// forms, hard errors (never a runtime fallback), the resolution-flag
// rejections, boot-key overrides/validation and the frozen-wins-over-
// runtime-env contract. The frozen artifacts are built directly as
// freeze.Documents (plus one E6S2→E6S3 round trip through the freeze
// command); all files live in t.TempDir.

// frozenTestEnvKey is the deterministic blob key of these tests (64
// hex characters, testBlobKey); it is not a secret.
const frozenTestEnvKey = testBlobKey

// frozenCLIDoc builds the frozen document fixture: a plain key, a
// sensitive key, a boot key (port, recorded default "8080") and an
// empty-valued key.
func frozenCLIDoc() *freeze.Document {
	return &freeze.Document{
		BlobFormatVersion: freeze.BlobFormatVersion,
		GolockVersion:     "dev",
		BasePath:          ".",
		Config: map[string]*freeze.ConfigEntry{
			"FROZEN_PLAIN":  {Value: "plain-value"},
			"FROZEN_SECRET": {Value: "s3cret-token", IsSensitive: true},
			"FROZEN_EMPTY":  {Value: ""},
			"FROZEN_BOOT_PORT": {
				Value: "8080",
				Boot:  &freeze.BootSpec{Type: "port"},
			},
		},
		Frozen: true,
	}
}

// writeFrozenArtifact writes doc as the frozen file at dir/name:
// encrypted with the test key when keyHex is set, plaintext otherwise.
func writeFrozenArtifact(t *testing.T, dir, name string, doc *freeze.Document, keyHex string) string {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal frozen document: %v", err)
	}
	if keyHex != "" {
		key, err := blobcrypto.ParseKey(keyHex)
		if err != nil {
			t.Fatalf("parse blob key: %v", err)
		}
		if data, err = key.Encrypt(data); err != nil {
			t.Fatalf("encrypt frozen document: %v", err)
		}
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write frozen artifact: %v", err)
	}
	return path
}

// injectedFrozenEnv builds a frozenEnv from env/lookup maps (tests
// inject their own environment; nothing touches the process env).
func injectedFrozenEnv(envVars, lookups map[string]string) frozenEnv {
	return frozenEnv{
		getenv: func(name string) string { return envVars[name] },
		lookup: func(name string) (string, bool) {
			v, ok := lookups[name]
			return v, ok
		},
	}
}

// keyEnv returns an env-var map carrying the blob key (plus extras).
func keyEnv(extra map[string]string) map[string]string {
	out := map[string]string{blobcrypto.KeyEnvVar: frozenTestEnvKey}
	maps.Copy(out, extra)
	return out
}

// runLoadFrozen runs the load command through the full CLI stack with
// the injected environment.
func runLoadFrozen(t *testing.T, env frozenEnv, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newLoadCommand(&outBuf, &errBuf, env, plugin.NewRegistry()))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// runRunFrozen runs the run command through the full CLI stack with
// the injected environment.
func runRunFrozen(t *testing.T, env frozenEnv, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newRunCommand(&outBuf, &errBuf, func(io.Writer) bool { return false }, env))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// TestLoadFrozenActivationForms pins the E6S3 activation semantics
// for the path-carrying forms: --frozen=PATH, the space form
// --frozen PATH and the _GOLOCK_USE_FROZEN_ENV path value (the bare
// flag / "1"/"true" default-path forms need a controlled working
// directory — see TestLoadFrozenDefaultPath).
func TestLoadFrozenActivationForms(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	frozen := writeFrozenArtifact(t, dir, "custom.frozen", frozenCLIDoc(), frozenTestEnvKey)
	// A second artifact the env var points at in the flag-wins case:
	// the output must come from the flag's file, not this one.
	other := writeFrozenArtifact(t, dir, "other.frozen", otherFrozenDoc(), frozenTestEnvKey)
	wantPlain := "FROZEN_PLAIN=plain-value\n"

	tests := []struct {
		name string
		env  frozenEnv
		args []string
	}{
		{
			name: "--frozen=PATH",
			env:  injectedFrozenEnv(keyEnv(nil), nil),
			args: []string{"load", "--frozen=" + frozen},
		},
		{
			name: "--frozen PATH (space form)",
			env:  injectedFrozenEnv(keyEnv(nil), nil),
			args: []string{"load", "--frozen", frozen},
		},
		{
			name: "_GOLOCK_USE_FROZEN_ENV=<path>",
			env:  injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: frozen}), nil),
			args: []string{"load"},
		},
		{
			name: "the flag wins over the env var",
			env:  injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: other}), nil),
			args: []string{"load", "--frozen=" + frozen},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, stdout, stderr := runLoadFrozen(t, tt.env, tt.args...)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
			}
			if !strings.Contains(stdout, wantPlain) {
				t.Errorf("stdout lacks %q:\n%s", wantPlain, stdout)
			}
			if strings.Contains(stdout+stderr, "UNENCRYPTED") {
				t.Errorf("encrypted artifact warned as plaintext: %s", stderr)
			}
			if strings.Contains(stdout, "other-value") {
				t.Errorf("stdout used the env-var path instead of the flag path:\n%s", stdout)
			}
		})
	}
}

// otherFrozenDoc is the second artifact of
// TestLoadFrozenActivationForms (flag-wins precedence check): the env
// var points at it, the flag must win.
func otherFrozenDoc() *freeze.Document {
	doc := frozenCLIDoc()
	doc.Config["FROZEN_PLAIN"] = &freeze.ConfigEntry{Value: "other-value"}
	return doc
}

// TestLoadFrozenDefaultPath pins the bare --frozen flag and the
// "1"/"true"/path _GOLOCK_USE_FROZEN_ENV forms against the default
// file name (.golock-frozen-env) in the working directory, plus the
// never-forms ("0"/"false"/empty/unset fall back to a normal load).
func TestLoadFrozenDefaultPath(t *testing.T) {
	// Not parallel: t.Chdir (and the working directory it implies).
	dir := t.TempDir()
	writeFrozenArtifact(t, dir, freeze.DefaultFileName, frozenCLIDoc(), frozenTestEnvKey)
	// A normal .env alongside: the never-forms must load THIS, proving
	// frozen mode was really off (not just empty output).
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("NORMAL_KEY=normal-value\n"), 0o644); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	wantFrozen := "FROZEN_PLAIN=plain-value\n"
	wantNormal := "NORMAL_KEY=normal-value\n"

	t.Run("bare --frozen uses the default file", func(t *testing.T) {
		t.Chdir(dir)
		code, stdout, stderr := runLoadFrozen(t, injectedFrozenEnv(keyEnv(nil), nil), "load", "--frozen")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, wantFrozen) {
			t.Errorf("stdout lacks %q:\n%s", wantFrozen, stdout)
		}
	})
	for _, value := range []string{"1", "true", "TRUE"} {
		t.Run("_GOLOCK_USE_FROZEN_ENV="+value+" uses the default file", func(t *testing.T) {
			t.Chdir(dir)
			env := injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: value}), nil)
			code, stdout, stderr := runLoadFrozen(t, env, "load")
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
			}
			if !strings.Contains(stdout, wantFrozen) {
				t.Errorf("stdout lacks %q:\n%s", wantFrozen, stdout)
			}
		})
	}
	for _, value := range []string{"0", "false", "FALSE", ""} {
		t.Run("_GOLOCK_USE_FROZEN_ENV="+value+" never activates", func(t *testing.T) {
			t.Chdir(dir)
			env := injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: value}), nil)
			code, stdout, stderr := runLoadFrozen(t, env, "load")
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
			}
			if stdout != wantNormal {
				t.Errorf("stdout = %q, want the normal load %q", stdout, wantNormal)
			}
		})
	}
	t.Run("unset never activates", func(t *testing.T) {
		t.Chdir(dir)
		code, stdout, stderr := runLoadFrozen(t, injectedFrozenEnv(nil, nil), "load")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if stdout != wantNormal {
			t.Errorf("stdout = %q, want the normal load %q", stdout, wantNormal)
		}
	})
	t.Run("the flag wins over the env var", func(t *testing.T) {
		t.Chdir(dir)
		// Env says "0" (never); the bare --frozen flag still wins.
		env := injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: "0"}), nil)
		code, stdout, stderr := runLoadFrozen(t, env, "load", "--frozen")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, wantFrozen) {
			t.Errorf("stdout lacks %q:\n%s", wantFrozen, stdout)
		}
	})
}

// TestLoadFrozenHardErrors pins §7.1: a requested frozen file that is
// missing, wrongly encrypted, corrupt or format-incompatible is a hard
// error — load must NOT fall back to runtime resolution (the fixture
// directory carries a loadable .env that must stay unused).
func TestLoadFrozenHardErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("NORMAL_KEY=normal-value\n"), 0o644); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	wrongKey := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	encrypted := writeFrozenArtifact(t, dir, "encrypted.frozen", frozenCLIDoc(), frozenTestEnvKey)
	plaintext := writeFrozenArtifact(t, dir, "plaintext.frozen", frozenCLIDoc(), "")
	badJSON := filepath.Join(dir, "bad.frozen")
	if err := os.WriteFile(badJSON, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write bad frozen file: %v", err)
	}
	unfrozen := filepath.Join(dir, "unfrozen.frozen")
	if err := os.WriteFile(unfrozen, []byte(`{"blobFormatVersion":1,"config":{}}`), 0o600); err != nil {
		t.Fatalf("write unfrozen file: %v", err)
	}
	wrongVersion := filepath.Join(dir, "version.frozen")
	if err := os.WriteFile(wrongVersion, []byte(`{"blobFormatVersion":99,"frozen":true,"config":{}}`), 0o600); err != nil {
		t.Fatalf("write wrong-version file: %v", err)
	}

	tests := []struct {
		name    string
		path    string
		keyEnv  string // "" → no blob key injected
		wantErr string
	}{
		{name: "missing file", path: filepath.Join(dir, "nope.frozen"), keyEnv: frozenTestEnvKey, wantErr: "nope.frozen"},
		{name: "wrong key", path: encrypted, keyEnv: wrongKey, wantErr: "decryption failed"},
		{name: "encrypted without key", path: encrypted, keyEnv: "", wantErr: blobcrypto.KeyEnvVar},
		{name: "malformed JSON", path: badJSON, keyEnv: frozenTestEnvKey, wantErr: "parse document"},
		{name: "frozen marker missing", path: unfrozen, keyEnv: frozenTestEnvKey, wantErr: "not a frozen document"},
		{name: "unsupported format version", path: wrongVersion, keyEnv: frozenTestEnvKey, wantErr: "unsupported document format version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			extra := map[string]string{UseFrozenEnvVar: tt.path}
			if tt.keyEnv != "" {
				extra[blobcrypto.KeyEnvVar] = tt.keyEnv
			}
			env := injectedFrozenEnv(extra, nil)
			code, stdout, stderr := runLoadFrozen(t, env, "load")
			if code == 0 {
				t.Fatalf("exit code = 0, want a hard error (stdout: %q)", stdout)
			}
			if !strings.Contains(stderr, tt.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantErr)
			}
			if strings.Contains(stdout, "NORMAL_KEY") {
				t.Errorf("runtime fallback detected: stdout = %q", stdout)
			}
		})
	}
	t.Run("plaintext artifact loads with a warning", func(t *testing.T) {
		t.Parallel()
		env := injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: plaintext}), nil)
		code, stdout, stderr := runLoadFrozen(t, env, "load")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stderr, "UNENCRYPTED") {
			t.Errorf("stderr = %q, want the plaintext warning", stderr)
		}
		if !strings.Contains(stdout, "FROZEN_PLAIN=plain-value") {
			t.Errorf("stdout = %q, want the frozen values", stdout)
		}
	})
}

// TestLoadFrozenRejectsResolutionFlags pins the §7.1 rejections: with
// frozen loading the data source, --filter, --env and a set
// _GOLOCK_FILTER are errors (no runtime resolution).
func TestLoadFrozenRejectsResolutionFlags(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	frozen := writeFrozenArtifact(t, dir, "custom.frozen", frozenCLIDoc(), frozenTestEnvKey)
	source := t.TempDir()
	if err := os.WriteFile(filepath.Join(source, ".env"), []byte("NORMAL_KEY=normal-value\n"), 0o644); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	tests := []struct {
		name    string
		env     frozenEnv
		args    []string
		wantErr string
	}{
		{
			name:    "positional PATH rejected (load)",
			env:     injectedFrozenEnv(keyEnv(nil), nil),
			args:    []string{"load", source, "--frozen"},
			wantErr: "data source",
		},
		{
			name:    "--filter rejected",
			env:     injectedFrozenEnv(keyEnv(nil), nil),
			args:    []string{"load", "--frozen=" + frozen, "--filter", "FROZEN_*"},
			wantErr: "--filter",
		},
		{
			name:    "--env rejected",
			env:     injectedFrozenEnv(keyEnv(nil), nil),
			args:    []string{"load", "--frozen=" + frozen, "--env", "dev"},
			wantErr: "--env",
		},
		{
			name:    "_GOLOCK_FILTER rejected (load)",
			env:     injectedFrozenEnv(keyEnv(map[string]string{LoadFilterEnvVar: "FROZEN_*"}), nil),
			args:    []string{"load", "--frozen=" + frozen},
			wantErr: LoadFilterEnvVar,
		},
		{
			name:    "empty _GOLOCK_FILTER is not set",
			env:     injectedFrozenEnv(keyEnv(map[string]string{LoadFilterEnvVar: ""}), nil),
			args:    []string{"load", "--frozen=" + frozen},
			wantErr: "", // no rejection; the load succeeds
		},
		{
			name:    "--path rejected (run)",
			env:     injectedFrozenEnv(keyEnv(nil), nil),
			args:    []string{"run", "--frozen", "--path", source, "--", "true"},
			wantErr: "--path",
		},
		{
			name:    "--env rejected (run)",
			env:     injectedFrozenEnv(keyEnv(nil), nil),
			args:    []string{"run", "--frozen", "--env", "dev", "--", "true"},
			wantErr: "--env",
		},
		{
			name:    "_GOLOCK_FILTER rejected (run)",
			env:     injectedFrozenEnv(keyEnv(map[string]string{LoadFilterEnvVar: "FROZEN_*"}), nil),
			args:    []string{"run", "--frozen=" + frozen, "--", "true"},
			wantErr: LoadFilterEnvVar,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var code int
			var stdout, stderr string
			if tt.args[0] == "run" {
				code, stdout, stderr = runRunFrozen(t, tt.env, tt.args...)
			} else {
				code, stdout, stderr = runLoadFrozen(t, tt.env, tt.args...)
			}
			if tt.wantErr == "" {
				if code != 0 {
					t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
				}
				if !strings.Contains(stdout, "FROZEN_PLAIN=plain-value") {
					t.Errorf("stdout = %q, want the frozen values", stdout)
				}
				return
			}
			if code == 0 {
				t.Fatalf("exit code = 0, want an error (stdout: %q)", stdout)
			}
			if !strings.Contains(stderr, tt.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantErr)
			}
		})
	}
}

// TestLoadFrozenBootOverride pins the boot-key contract (freeze.Apply
// via the CLI): the process env value (set, even when empty) overrides
// the recorded default; @required and the type are validated against
// the freeze metadata; validation errors scrub §6.2 secrets.
func TestLoadFrozenBootOverride(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	doc := &freeze.Document{
		BlobFormatVersion: freeze.BlobFormatVersion,
		BasePath:          ".",
		Config: map[string]*freeze.ConfigEntry{
			"BOOT_PORT": {Value: "8080", Boot: &freeze.BootSpec{Type: "port"}},
			"BOOT_TOKEN": {
				Value: "",
				Boot:  &freeze.BootSpec{Type: "string", Required: true},
			},
			"BOOT_ENUM": {
				Value:       "member1",
				IsSensitive: true,
				Boot: &freeze.BootSpec{
					Type:     "enum",
					TypeArgs: []string{"member1", "member2"},
				},
			},
		},
		Frozen: true,
	}
	frozen := writeFrozenArtifact(t, dir, "boot.frozen", doc, frozenTestEnvKey)
	envFor := func(lookups map[string]string) frozenEnv {
		return injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: frozen}), lookups)
	}

	t.Run("the env value overrides the default", func(t *testing.T) {
		t.Parallel()
		code, stdout, stderr := runLoadFrozen(t, envFor(map[string]string{
			"BOOT_PORT":  "3000",
			"BOOT_TOKEN": "bt-value",
		}), "load")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		for _, want := range []string{"BOOT_PORT=3000\n", "BOOT_TOKEN=bt-value\n"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout lacks %q:\n%s", want, stdout)
			}
		}
	})
	t.Run("unset keeps the recorded defaults", func(t *testing.T) {
		t.Parallel()
		// BOOT_TOKEN is required with an empty default → hard error;
		// use a non-required document for the default check.
		defaults := &freeze.Document{
			BlobFormatVersion: freeze.BlobFormatVersion,
			BasePath:          ".",
			Config: map[string]*freeze.ConfigEntry{
				"BOOT_PORT": {Value: "8080", Boot: &freeze.BootSpec{Type: "port"}},
			},
			Frozen: true,
		}
		path := writeFrozenArtifact(t, dir, "defaults.frozen", defaults, frozenTestEnvKey)
		env := injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: path}), nil)
		code, stdout, stderr := runLoadFrozen(t, env, "load")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "BOOT_PORT=8080\n") {
			t.Errorf("stdout = %q, want the recorded default 8080", stdout)
		}
	})
	t.Run("required boot key needs a value", func(t *testing.T) {
		t.Parallel()
		code, stdout, stderr := runLoadFrozen(t, envFor(map[string]string{"BOOT_PORT": "3000"}), "load")
		if code == 0 {
			t.Fatalf("exit code = 0, want the @required error (stdout: %q)", stdout)
		}
		if !strings.Contains(stderr, "BOOT_TOKEN") || !strings.Contains(stderr, "@required") {
			t.Errorf("stderr = %q, want the BOOT_TOKEN @required error", stderr)
		}
	})
	t.Run("required boot key rejects the empty env value", func(t *testing.T) {
		t.Parallel()
		code, stdout, stderr := runLoadFrozen(t, envFor(map[string]string{
			"BOOT_PORT":  "3000",
			"BOOT_TOKEN": "",
			"BOOT_ENUM":  "member1",
		}), "load")
		if code == 0 {
			t.Fatalf("exit code = 0, want the @required error (stdout: %q)", stdout)
		}
		if !strings.Contains(stderr, "@required") {
			t.Errorf("stderr = %q, want the @required error", stderr)
		}
	})
	t.Run("the type is validated against the freeze metadata", func(t *testing.T) {
		t.Parallel()
		code, stdout, stderr := runLoadFrozen(t, envFor(map[string]string{
			"BOOT_PORT":  "99999",
			"BOOT_TOKEN": "bt",
			"BOOT_ENUM":  "member1",
		}), "load")
		if code == 0 {
			t.Fatalf("exit code = 0, want the port validation error (stdout: %q)", stdout)
		}
		if !strings.Contains(stderr, "BOOT_PORT") || !strings.Contains(stderr, "port") {
			t.Errorf("stderr = %q, want the BOOT_PORT port validation error", stderr)
		}
	})
	t.Run("validation errors scrub sensitive values", func(t *testing.T) {
		t.Parallel()
		// BOOT_ENUM is sensitive; the invalid env value must not reach
		// stderr verbatim (§6.2 scrubbing via the synthetic config).
		code, stdout, stderr := runLoadFrozen(t, envFor(map[string]string{
			"BOOT_PORT":  "3000",
			"BOOT_TOKEN": "bt",
			"BOOT_ENUM":  "leak-me",
		}), "load")
		if code == 0 {
			t.Fatalf("exit code = 0, want the enum validation error (stdout: %q)", stdout)
		}
		if strings.Contains(stderr, "leak-me") {
			t.Errorf("stderr leaks the sensitive value: %q", stderr)
		}
		if !strings.Contains(stderr, "***") {
			t.Errorf("stderr = %q, want the *** scrubbing placeholder", stderr)
		}
	})
}

// TestLoadFrozenWinsOverRuntimeEnv pins the core frozen contract: the
// recorded values win — the process environment (even a lookup that
// reports the key as set) never overrides them for non-boot keys.
func TestLoadFrozenWinsOverRuntimeEnv(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	frozen := writeFrozenArtifact(t, dir, "wins.frozen", frozenCLIDoc(), frozenTestEnvKey)
	// The injected lookup pretends every key is set in the ambient
	// environment; frozen must still win for the non-boot keys.
	env := injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: frozen}), map[string]string{
		"FROZEN_PLAIN":  "ambient-value",
		"FROZEN_SECRET": "ambient-secret",
		"FROZEN_EMPTY":  "ambient-empty",
	})
	code, stdout, stderr := runLoadFrozen(t, env, "load")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	for _, unwanted := range []string{"ambient-value", "ambient-secret", "ambient-empty"} {
		if strings.Contains(stdout, unwanted) {
			t.Errorf("stdout leaks the runtime env value %q:\n%s", unwanted, stdout)
		}
	}
	for _, want := range []string{"FROZEN_PLAIN=plain-value\n", "FROZEN_SECRET=s3cret-token\n", "FROZEN_EMPTY=\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
}

// TestLoadFrozenAgentRedaction pins the --agent route on the frozen
// path: the recorded isSensitive flags drive the §6.2 mask through
// the synthetic config (E4S1 model reproduced from the document).
func TestLoadFrozenAgentRedaction(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	frozen := writeFrozenArtifact(t, dir, "agent.frozen", frozenCLIDoc(), frozenTestEnvKey)
	env := injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: frozen}), nil)
	code, stdout, stderr := runLoadFrozen(t, env, "load", "--frozen="+frozen, "--agent")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if strings.Contains(stdout, "s3cret-token") {
		t.Errorf("stdout leaks the sensitive value:\n%s", stdout)
	}
	if !strings.Contains(stdout, "s3\u2592") {
		t.Errorf("stdout lacks the §6.2 mask of the sensitive value:\n%s", stdout)
	}
	if !strings.Contains(stdout, "plain-value") {
		t.Errorf("stdout lacks the plain value:\n%s", stdout)
	}
}

// TestRunFrozenChild pins the run command on the frozen path: the
// child environment carries the frozen values (frozen wins, keys
// cleared), __GOLOCK_RUN=1, boot overrides apply, sensitive child
// output is stream-redacted and the exit code propagates.
func TestRunFrozenChild(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	frozen := writeFrozenArtifact(t, dir, "run.frozen", frozenCLIDoc(), frozenTestEnvKey)
	envFor := func(lookups map[string]string) frozenEnv {
		return injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: frozen}), lookups)
	}

	t.Run("frozen values are injected", func(t *testing.T) {
		t.Parallel()
		code, stdout, stderr := runRunFrozen(t, envFor(map[string]string{"FROZEN_BOOT_PORT": "3000"}),
			append([]string{"run", "--frozen=" + frozen, "--"}, sh(`echo "$FROZEN_PLAIN|$FROZEN_BOOT_PORT|$__GOLOCK_RUN"`)...)...)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if stdout != "plain-value|3000|1\n" {
			t.Errorf("stdout = %q, want the frozen values + boot override + run marker", stdout)
		}
	})
	t.Run("sensitive child output is stream-redacted", func(t *testing.T) {
		t.Parallel()
		code, stdout, stderr := runRunFrozen(t, envFor(map[string]string{"FROZEN_BOOT_PORT": "8080"}),
			append([]string{"run", "--frozen=" + frozen, "--"}, sh(`echo "$FROZEN_SECRET"`)...)...)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if strings.Contains(stdout, "s3cret-token") {
			t.Errorf("stdout leaks the secret:\n%s", stdout)
		}
		if !strings.Contains(stdout, "\u2592") {
			t.Errorf("stdout lacks the §6.2 stream mask:\n%s", stdout)
		}
	})
	t.Run("the exit code propagates", func(t *testing.T) {
		t.Parallel()
		code, _, _ := runRunFrozen(t, envFor(nil), append([]string{"run", "--frozen=" + frozen, "--"}, sh(`exit 3`)...)...)
		if code != 3 {
			t.Errorf("exit code = %d, want 3", code)
		}
	})
	t.Run("--redact still works with frozen", func(t *testing.T) {
		t.Parallel()
		code, stdout, stderr := runRunFrozen(t, envFor(map[string]string{"FROZEN_BOOT_PORT": "8080"}),
			append([]string{"run", "--frozen=" + frozen, "--redact", "off", "--"}, sh(`echo "$FROZEN_SECRET"`)...)...)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if stdout != "s3cret-token\n" {
			t.Errorf("stdout = %q, want the raw secret (--redact off)", stdout)
		}
	})
}

// TestRunFrozenBareFlagSeparator is the parse guard for the bare
// --frozen flag in run: it must not eat the "--" separator token (the
// space form only consumes plain tokens). Not parallel: the bare flag
// reads the default file name from the working directory (t.Chdir).
func TestRunFrozenBareFlagSeparator(t *testing.T) {
	dir := t.TempDir()
	writeFrozenArtifact(t, dir, freeze.DefaultFileName, frozenCLIDoc(), frozenTestEnvKey)
	t.Chdir(dir)
	env := injectedFrozenEnv(keyEnv(nil), nil)
	code, stdout, stderr := runRunFrozen(t, env,
		append([]string{"run", "--frozen", "--"}, sh(`echo "$FROZEN_PLAIN"`)...)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "plain-value\n" {
		t.Errorf("stdout = %q, want plain-value", stdout)
	}
}

// TestRunFrozenChildEnvCleared pins the child-environment contract on
// the real process environment: ambient keys of the frozen config are
// cleared (the frozen value wins, even the empty one), unrelated
// ambient keys pass through. Not parallel: t.Setenv.
func TestRunFrozenChildEnvCleared(t *testing.T) {
	t.Setenv("E6S3_FROZEN_KEY", "ambient-value")
	t.Setenv("E6S3_FROZEN_EMPTY", "ambient-empty")
	dir := t.TempDir()
	doc := &freeze.Document{
		BlobFormatVersion: freeze.BlobFormatVersion,
		BasePath:          ".",
		Config: map[string]*freeze.ConfigEntry{
			"E6S3_FROZEN_KEY":   {Value: "frozen-value"},
			"E6S3_FROZEN_EMPTY": {Value: ""},
		},
		Frozen: true,
	}
	frozen := writeFrozenArtifact(t, dir, "cleared.frozen", doc, "")
	// The plaintext artifact warns; the injected env stays explicit so
	// the ambient _GOLOCK_* vars cannot interfere.
	env := injectedFrozenEnv(map[string]string{}, nil)
	code, stdout, stderr := runRunFrozen(t, env,
		append([]string{"run", "--frozen=" + frozen, "--"}, sh(`test -n "$PATH" && echo "$E6S3_FROZEN_KEY|$E6S3_FROZEN_EMPTY"`)...)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "frozen-value|\n" {
		t.Errorf("stdout = %q, want the frozen value to win and the empty key to stay cleared", stdout)
	}
	if !strings.Contains(stderr, "UNENCRYPTED") {
		t.Errorf("stderr = %q, want the plaintext warning", stderr)
	}
}

// TestFrozenRoundTripWithFreeze is the end-to-end guard: an artifact
// produced by the E6S2 freeze command loads through the E6S3 frozen
// path (encrypted route, boot key recorded at freeze time, override at
// runtime). It pins the E6S2→E6S3 handoff (the JSON wire format and
// the boot metadata contract).
func TestFrozenRoundTripWithFreeze(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// A schema with a boot key: @dynamic=boot + @type + @required.
	// BOOT_PORT carries @public: a sensitive boot key would be
	// stream-redacted in the child output (correct, but the test
	// pins the value flow).
	schema := "# golock E6S3 round-trip fixture\n" +
		"# @public\n" +
		"APP_NAME=golock\n" +
		"# @public\n# @dynamic=boot\n# @type=port\n# @required\nBOOT_PORT=\n"
	writeFreezeSource(t, dir, schema)
	out := filepath.Join(dir, "rt.frozen")

	// Freeze (E6S2) with the injected key.
	var freezeOut, freezeErr bytes.Buffer
	freg := cli.NewRegistry()
	freg.Register(newFreezeCommand(&freezeOut, &freezeErr, freezeEnv{
		getenv: func(name string) string {
			if name == blobcrypto.KeyEnvVar {
				return frozenTestEnvKey
			}
			return ""
		},
	}))
	code := cli.New(freg).Run([]string{"freeze", dir, "--out", out}, &freezeOut, &freezeErr)
	if code != 0 {
		t.Fatalf("freeze exit code = %d, want 0 (stderr: %s)", code, freezeErr.String())
	}

	// The frozen file records the boot key with its metadata.
	doc := decodeFrozenFile(t, out, frozenTestEnvKey)
	boot := doc.Config["BOOT_PORT"]
	if boot == nil || boot.Boot == nil || boot.Boot.Type != "port" || !boot.Boot.Required {
		t.Fatalf("frozen boot metadata wrong: %+v", boot)
	}

	// Load (E6S3): BOOT_PORT is required and unset in the injected
	// lookup → hard error; with the override → the value flows through.
	envFor := func(lookups map[string]string) frozenEnv {
		return injectedFrozenEnv(keyEnv(map[string]string{UseFrozenEnvVar: out}), lookups)
	}
	code, _, stderr := runLoadFrozen(t, envFor(nil), "load")
	if code == 0 || !strings.Contains(stderr, "@required") {
		t.Fatalf("load without the boot value: code = %d, stderr = %q, want the @required error", code, stderr)
	}
	code, stdout, stderr := runLoadFrozen(t, envFor(map[string]string{"BOOT_PORT": "9090"}), "load")
	if code != 0 {
		t.Fatalf("load exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	for _, want := range []string{"APP_NAME=golock\n", "BOOT_PORT=9090\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}

	// Run (E6S3): the child sees the boot override.
	code, stdout, stderr = runRunFrozen(t, envFor(map[string]string{"BOOT_PORT": "9090"}),
		append([]string{"run", "--frozen=" + out, "--"}, sh(`echo "$BOOT_PORT|$APP_NAME"`)...)...)
	if code != 0 {
		t.Fatalf("run exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "9090|golock\n" {
		t.Errorf("stdout = %q, want 9090|golock", stdout)
	}
}

package commands

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/plugins/keepass"
)

// The E10S3 keepass pipeline tests (WP E10S3 decision 11): the plugin
// through the REAL load/resolve path — envspec → activate → resolve —
// with a fake keepassxc-cli fixture on PATH (the fake-CLI pattern of
// passwire_test.go / bitwardenwire_test.go / onepasswordwire_test.go /
// protonpasswire_test.go: argv + stdin recording, exit-code knobs, no
// real KeePassXC, no real keepassxc-cli, no network). The fixture
// pins the keepassxc-cli surface verified against the public docs
// (docs/plugins/keepass.md): `show --attributes <field> [--key-file
// <path>] [--no-password] <database> <entry>` with the database
// password read from stdin (never argv). Every test here is serial:
// the fake keepassxc-cli fixture puts itself on PATH via t.Setenv.

const (
	// kcWireDBPassword is 19 bytes: with 190 filler bytes it straddles
	// the 200-byte clip boundary (the redact-before-clip test).
	kcWireDBPassword = "s3cr3t-wire-db-pass"
	// kcWireDBSecret is the default entry fixture secret.
	kcWireDBSecret = "s3cr3t-wire-db"
	// kcWireKeySecret ends with a newline: the value contract must
	// carry it byte-exact (show prints the value plus one newline;
	// the plugin trims exactly one — the secret's own trailing
	// newline survives).
	kcWireKeySecret = "s3cr3t-wire-key-\n"
	// kcWireKeyFileContent is the fixture key file's content: a
	// recognizable string that must never surface in any output
	// channel (the plugin never reads the key file — the CLI loads it
	// from the path).
	kcWireKeyFileContent = "s3cr3t-wire-keyfile-content"
)

func newKeePassRegistry(t *testing.T) *plugin.Registry {
	t.Helper()
	r := plugin.NewRegistry()
	if err := keepass.Register(r); err != nil {
		t.Fatalf("keepass.Register: %v", err)
	}
	return r
}

// kcSchema builds the schema source: the plugin declaration, the init
// decorator with the given arguments and the given items.
func kcSchema(initArgs, items string) string {
	return "# @plugin(keepass)\n# @initKeepass(" + initArgs + ")\n\n" + items
}

// kcEntries is the fake keepassxc-cli's fixture manifest: entry path →
// field → value.
func kcEntries() map[string]map[string]string {
	return map[string]map[string]string{
		"Email/Google/google@example.com": {
			"password": kcWireDBSecret,
			"username": "wire-user-google",
		},
		"Email/Facebook/facebook@example.com": {
			"password": "s3cr3t-wire-cache",
		},
		"Queue/jobs": {
			"password": "s3cr3t-wire-queue",
		},
		"Secrets/api-key": {
			"key": kcWireKeySecret,
		},
		"Email/work email": {
			"password": "s3cr3t-wire-spaced",
		},
		"Work/placeholder": {
			"password": "must-not-appear",
		},
	}
}

// kcEntryValues returns the fixture's entry values (the resolved
// secrets); kcCredentials returns the credential values (the key file
// contents and the database password).
func kcEntryValues() []string {
	var out []string
	for _, fields := range kcEntries() {
		for _, v := range fields {
			out = append(out, v)
		}
	}
	return out
}

func kcCredentials(dbPassword string) []string {
	out := []string{kcWireKeyFileContent}
	if dbPassword != "" {
		out = append(out, dbPassword)
	}
	return out
}

// assertNoKeePassLeaks asserts the secret-hygiene contract on the load
// output (assertNoSecrets, the scan-test helper): the credentials (the
// database password, the key file contents) must not surface in ANY
// output channel, and the resolved entry values must not surface in the
// error channel — stdout carries them via the value contract (that is
// load's job; the predecessor wire tests pin the same split).
func assertNoKeePassLeaks(t *testing.T, dbPassword, stdout, stderr string) {
	t.Helper()
	assertNoSecrets(t, kcCredentials(dbPassword), stdout, stderr)
	assertNoSecrets(t, kcEntryValues(), stderr)
}

// --- acceptance: the three-way auth matrix ------------------------------------

// TestKeePassWirePasswordOnlyAuth: password-only auth through the CLI —
// the password rides the stdin mechanism (one line per invocation), no
// --key-file and no --no-password in argv.
func TestKeePassWirePasswordOnlyAuth(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"+
				"REDIS=keepass(Email/Facebook/facebook@example.com/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"EMAIL=" + kcWireDBSecret, "REDIS=s3cr3t-wire-cache"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	db := filepath.Join(fx.root, "db.kdbx")
	want := []string{
		"show\t--attributes\tpassword\t" + db + "\tEmail/Google/google@example.com",
		"show\t--attributes\tpassword\t" + db + "\tEmail/Facebook/facebook@example.com",
	}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
	wantStdin := []string{"stdin:" + kcWireDBPassword, "stdin:" + kcWireDBPassword}
	if got := fx.stdinrec(t); !slices.Equal(got, wantStdin) {
		t.Errorf("stdinrec = %q, want %q (the password rides stdin per invocation)", got, wantStdin)
	}
	assertNoKeePassLeaks(t, kcWireDBPassword, stdout, stderr)
}

// TestKeePassWireKeyfileOnlyAuth: keyfile-only auth through the CLI —
// --key-file carries the path (a path is not the secret), --no-password
// deactivates the password key (the CLI's composite key hashes every
// key it holds — an extra password key would corrupt the auth), and
// stdin is never read.
func TestKeePassWireKeyfileOnlyAuth(t *testing.T) {
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	t.Setenv("KC_KEYFILE", filepath.Join(fx.root, "keyfile.key"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, keyfile=$KC_KEYFILE",
			"EMAIL=keepass(Email/Google/google@example.com/username)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL=wire-user-google") {
		t.Errorf("stdout = %q, want the resolved value", stdout)
	}
	db := filepath.Join(fx.root, "db.kdbx")
	keyfile := filepath.Join(fx.root, "keyfile.key")
	want := []string{"show\t--attributes\tusername\t--key-file\t" + keyfile + "\t--no-password\t" + db + "\tEmail/Google/google@example.com"}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
	if got := fx.stdinrec(t); !slices.Equal(got, []string{"stdin:-"}) {
		t.Errorf("stdinrec = %q, want [stdin:-] (no password read with --no-password)", got)
	}
	// The key file path rides argv (it is not the secret); its CONTENTS
	// never surface (the plugin never reads the key file).
	assertNoKeePassLeaks(t, "", stdout, stderr)
	for _, line := range fx.invocations(t) {
		if strings.Contains(line, kcWireKeyFileContent) {
			t.Errorf("argv record = %q, must not carry the key file contents", line)
		}
	}
}

// TestKeePassWirePasswordAndKeyfileAuth: password+keyfile auth through
// the CLI — both keys ride their documented carriers (stdin + --key-
// file), no --no-password.
func TestKeePassWirePasswordAndKeyfileAuth(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	t.Setenv("KC_KEYFILE", filepath.Join(fx.root, "keyfile.key"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD, keyfile=$KC_KEYFILE",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+kcWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	db := filepath.Join(fx.root, "db.kdbx")
	keyfile := filepath.Join(fx.root, "keyfile.key")
	want := []string{"show\t--attributes\tpassword\t--key-file\t" + keyfile + "\t" + db + "\tEmail/Google/google@example.com"}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
	if got := fx.stdinrec(t); !slices.Equal(got, []string{"stdin:" + kcWireDBPassword}) {
		t.Errorf("stdinrec = %q, want the password via stdin", got)
	}
	assertNoKeePassLeaks(t, kcWireDBPassword, stdout, stderr)
}

// --- acceptance: bounded bulk ----------------------------------------------------

// TestKeePassWireBulkBounded: D repeats A's reference — the cached
// invocation serves it without a second spawn. N unique references =
// N invocations, duplicates deduped (decision 8 — the pass decision-7 /
// 1password Option B shape).
func TestKeePassWireBulkBounded(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"A=keepass(Email/Google/google@example.com/password)\n"+
				"B=keepass(Email/Facebook/facebook@example.com/password)\n"+
				"C=keepass(Queue/jobs/password)\n"+
				"D=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"A=" + kcWireDBSecret, "B=s3cr3t-wire-cache", "C=s3cr3t-wire-queue", "D=" + kcWireDBSecret} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	db := filepath.Join(fx.root, "db.kdbx")
	want := []string{
		"show\t--attributes\tpassword\t" + db + "\tEmail/Google/google@example.com",
		"show\t--attributes\tpassword\t" + db + "\tEmail/Facebook/facebook@example.com",
		"show\t--attributes\tpassword\t" + db + "\tQueue/jobs",
	}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (one invocation per distinct reference)", got, want)
	}
	// The password rides stdin on every invocation — no re-prompting.
	wantStdin := []string{"stdin:" + kcWireDBPassword, "stdin:" + kcWireDBPassword, "stdin:" + kcWireDBPassword}
	if got := fx.stdinrec(t); !slices.Equal(got, wantStdin) {
		t.Errorf("stdinrec = %q, want %q", got, wantStdin)
	}
}

// TestKeePassWireSameEntryDifferentFields: the cache unit is the
// reference (entry path + field) — two fields of one entry are two
// invocations, each serving its own field value (keepassxc-cli's show
// is per-attribute; a multi-line field value would corrupt a combined
// line-split read).
func TestKeePassWireSameEntryDifferentFields(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"A=keepass(Email/Google/google@example.com/password)\n"+
				"B=keepass(Email/Google/google@example.com/username)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "A="+kcWireDBSecret) || !strings.Contains(stdout, "B=wire-user-google") {
		t.Errorf("stdout = %q, want both field values", stdout)
	}
	db := filepath.Join(fx.root, "db.kdbx")
	want := []string{
		"show\t--attributes\tpassword\t" + db + "\tEmail/Google/google@example.com",
		"show\t--attributes\tusername\t" + db + "\tEmail/Google/google@example.com",
	}
	// The engine resolves in sorted key order (A before B).
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (one invocation per field)", got, want)
	}
}

// TestKeePassWireExactValueKeepsTrailingNewline: show prints the field
// value plus one newline; the plugin trims exactly one — a secret's own
// trailing newline survives into the value contract (the quoted+escaped
// env render; a trimmed render would lose it).
func TestKeePassWireExactValueKeepsTrailingNewline(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD", "KEY=keepass(Secrets/api-key/key)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, `KEY="s3cr3t-wire-key-\n"`) {
		t.Errorf("stdout = %q, want the quoted+escaped byte-exact value", stdout)
	}
	if strings.Contains(stdout, "KEY=s3cr3t-wire-key-\n") {
		t.Errorf("stdout = %q, must not carry the trimmed (newline-lost) render", stdout)
	}
}

// TestKeePassWireEmptyPassword: an empty database password is a
// legitimate KeePassXC configuration — it rides stdin as an empty line
// (not rejected like an empty key file path).
func TestKeePassWireEmptyPassword(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", "")
	fx := newFakeKeePassXC(t, kcEntries(), "")
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+kcWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	if got := fx.stdinrec(t); !slices.Equal(got, []string{"stdin:"}) {
		t.Errorf("stdinrec = %q, want the empty password line", got)
	}
}

// --- acceptance: password delivery ----------------------------------------------

// TestKeePassWirePasswordViaStdinNeverArgv: the $ITEM handoff resolved
// (the instance received the password value) and the password reached
// the CLI through its stdin mechanism — never argv (world-visible in
// the process list), fixture-asserted.
func TestKeePassWirePasswordViaStdinNeverArgv(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	schema := kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
		"EMAIL=keepass(Email/Google/google@example.com/password)\n")
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": schema,
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if got := fx.invocations(t); len(got) == 0 {
		t.Fatal("invocations: got none, want the show call")
	}
	for _, line := range fx.invocations(t) {
		if strings.Contains(line, kcWireDBPassword) {
			t.Errorf("argv record = %q, must not carry the database password", line)
		}
	}
	if got := fx.stdinrec(t); !slices.Equal(got, []string{"stdin:" + kcWireDBPassword}) {
		t.Errorf("stdinrec = %q, want the password via stdin", got)
	}
	// The schema holds the reference, not the literal; no output
	// channel carries the password.
	if !strings.Contains(schema, "$KC_DB_PASSWORD") || strings.Contains(schema, kcWireDBPassword) {
		t.Errorf("schema = %q, want the $KC_DB_PASSWORD reference and no literal", schema)
	}
	assertNoKeePassLeaks(t, kcWireDBPassword, stdout, stderr)
}

// --- acceptance: parse errors + CLI failures ---------------------------------------

func TestKeePassWireParseErrors(t *testing.T) {
	tests := []struct {
		name    string
		ref     string
		wantErr []string
	}{
		{name: "missing field part", ref: "EmailGoogle", wantErr: []string{"missing the field part"}},
		{name: "empty field (trailing slash)", ref: "Email/Google/google@example.com/", wantErr: []string{"empty component"}},
		{name: "empty entry path (leading slash)", ref: "/password", wantErr: []string{"empty component"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
			fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
			t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
			code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
				".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD", "EMAIL=keepass("+tt.ref+")\n"),
			})
			if code == 0 {
				t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
			}
			for _, want := range append(tt.wantErr, tt.ref, "EMAIL") {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr = %q, want it to contain %q", stderr, want)
				}
			}
			if got := fx.invocations(t); len(got) != 0 {
				t.Errorf("invocations = %q, want none (the parse error precedes any exec)", got)
			}
		})
	}
}

// TestKeePassWireUnknownEntry: a missing entry surfaces as a located
// error naming the reference (decision 9) — the CLI diagnostic (clipped)
// and the item key, never a secret.
func TestKeePassWireUnknownEntry(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(No/Such/entry/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"Could not find entry with path No/Such/entry", "No/Such/entry/password", "EMAIL", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	assertNoKeePassLeaks(t, kcWireDBPassword, stdout, stderr)
}

// TestKeePassWireUnknownAttribute: a missing field on an existing entry
// surfaces as a located error naming the reference (the CLI's unknown-
// attribute diagnostic).
func TestKeePassWireUnknownAttribute(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/nosuchfield)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"unknown attribute nosuchfield", "Email/Google/google@example.com/nosuchfield", "EMAIL", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	assertNoKeePassLeaks(t, kcWireDBPassword, stdout, stderr)
}

// TestKeePassWireWrongPassword: a wrong database password surfaces as a
// located error naming the reference — the CLI diagnostic (clipped),
// never the secret, never the password.
func TestKeePassWireWrongPassword(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", "wrong-pass-wire")
	fx := newFakeKeePassXC(t, kcEntries(), "the-right-password")
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"key derivation failed", "Email/Google/google@example.com/password", "EMAIL", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if strings.Contains(stderr, "wrong-pass-wire") || strings.Contains(stdout, "wrong-pass-wire") {
		t.Errorf("output = %q / %q, must not carry the database password", stdout, stderr)
	}
	assertNoKeePassLeaks(t, "the-right-password", stdout, stderr)
}

// TestKeePassWireMissingKeyfile: a missing key file surfaces as a
// located error naming the reference and the path (the path is not the
// secret) — never the key file contents.
func TestKeePassWireMissingKeyfile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.key")
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	t.Setenv("KC_KEYFILE", missing)
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, keyfile=$KC_KEYFILE",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"Failed to load key file", missing, "Email/Google/google@example.com/password", "EMAIL", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if strings.Contains(stderr, kcWireKeyFileContent) || strings.Contains(stdout, kcWireKeyFileContent) {
		t.Errorf("output = %q / %q, must not carry the key file contents", stdout, stderr)
	}
}

// TestKeePassWireMissingDatabase: a missing database file surfaces as a
// located error naming the reference and the path.
func TestKeePassWireMissingDatabase(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "missing.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"Failed to open database file", "not found", "Email/Google/google@example.com/password", "EMAIL", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	assertNoKeePassLeaks(t, kcWireDBPassword, stdout, stderr)
}

// TestKeePassWireStdoutDiscardedOnFailure: a failing invocation that
// emitted partial stdout — every error branch of runKeepassXC discards
// the command's stdout; it must never surface in any output channel.
func TestKeePassWireStdoutDiscardedOnFailure(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", "wrong-pass-wire")
	const partial = "partial-stdout-must-not-surface"
	fx := newFakeKeePassXC(t, kcEntries(), "the-right-password")
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	fx.setKnob(t, "stdout_partial", partial)
	fx.setKnob(t, "auth_msg", "authentication failed")
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"authentication failed", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	for _, leak := range []string{partial, kcWireDBSecret} {
		if strings.Contains(stdout, leak) || strings.Contains(stderr, leak) {
			t.Errorf("output = %q / %q, must not carry %q (stdout is discarded on failure)", stdout, stderr, leak)
		}
	}
}

// TestKeePassWirePasswordRedactedFromFailures: even when the CLI's own
// stderr echoes the database password, the error channel stays clean —
// the plugin redacts every password occurrence from the clipped
// diagnostics (the password travels via stdin; it must never surface).
func TestKeePassWirePasswordRedactedFromFailures(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", "wrong-pass-wire-xyz")
	fx := newFakeKeePassXC(t, kcEntries(), "the-right-password")
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	fx.setKnob(t, "auth_msg", "authentication failed for password wrong-pass-wire-xyz")
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "authentication failed") {
		t.Errorf("stderr = %q, want the CLI diagnostic to survive", stderr)
	}
	if !strings.Contains(stderr, "[redacted]") {
		t.Errorf("stderr = %q, want the password occurrence redacted", stderr)
	}
	if strings.Contains(stderr, "wrong-pass-wire-xyz") || strings.Contains(stdout, "wrong-pass-wire-xyz") {
		t.Errorf("output = %q / %q, must not carry the database password", stdout, stderr)
	}
}

// TestKeePassWirePasswordRedactedAcrossClipBoundary: a password
// straddling the 200-byte clip boundary must still be fully redacted —
// redaction runs BEFORE clipping, so the cut cannot leave a password
// prefix in the error channel (a clip-then-redact order leaks the
// pre-cut prefix: the full-password match no longer finds the split
// password).
func TestKeePassWirePasswordRedactedAcrossClipBoundary(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), "a-different-right-password")
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	// Geometry: the CLI's stderr carries the password prompt (fixed
	// format + the db path) and a newline before the auth diagnostic;
	// the filler puts the 19-byte password at byte 190 — it straddles
	// the 200-byte cut and the pre-cut fraction is its first 10 bytes.
	db := filepath.Join(fx.root, "db.kdbx")
	promptBytes := len("Enter password to unlock ") + len(db) + len(": ") + 1
	fillerLen := 200 - promptBytes - 10
	if fillerLen <= 0 {
		t.Fatalf("clip-boundary geometry does not hold (prompt is %d bytes)", promptBytes)
	}
	fx.setKnob(t, "auth_msg", strings.Repeat("x", fillerLen)+kcWireDBPassword+" trailing diagnostics")
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "[redacted]") {
		t.Errorf("stderr = %q, want the password redacted across the clip boundary", stderr)
	}
	cutPrefix := kcWireDBPassword[:200-(promptBytes+fillerLen)]
	for _, leak := range []string{kcWireDBPassword, cutPrefix} {
		if strings.Contains(stderr, leak) || strings.Contains(stdout, leak) {
			t.Errorf("output = %q / %q, must not carry the database password (or its clip-boundary prefix %q)", stdout, stderr, leak)
		}
	}
}

// --- acceptance: selected-but-unavailable ------------------------------------------

func TestKeePassWireMissingCLI(t *testing.T) {
	// An empty PATH dir hides any system keepassxc-cli: LookPath fails
	// at resolve time (decision 9 — not at load).
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	t.Setenv("PATH", t.TempDir())
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"keepassxc-cli", "not found on PATH", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
}

// --- acceptance: declaration errors ------------------------------------------------

// TestKeePassWireMissingDBArg: the init decorator without db= —
// rejected at declaration (the validator), loudly, naming the
// argument; no keepassxc-cli invocation happens.
func TestKeePassWireMissingDBArg(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"initKeepass", "db", "required"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none (the declaration fails before any exec)", got)
	}
}

// TestKeePassWireMissingCredentialArg: the init decorator without
// password= and keyfile= — rejected at declaration (the auth matrix
// needs at least one credential), loudly; no invocation happens.
func TestKeePassWireMissingCredentialArg(t *testing.T) {
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"initKeepass", "credential", "password", "keyfile"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none (the declaration fails before any exec)", got)
	}
}

// TestKeePassWireLiteralCredentialRejected: an inline literal password=
// (or keyfile=) is rejected at declaration (the sensitive-argument
// policy); no invocation happens.
func TestKeePassWireLiteralCredentialRejected(t *testing.T) {
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=kdbx_literal_rejected",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "sensitive") {
		t.Errorf("stderr = %q, want the sensitive-argument rejection", stderr)
	}
	if strings.Contains(stderr, "kdbx_literal_rejected") {
		t.Errorf("stderr = %q, must not echo the rejected literal", stderr)
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none", got)
	}
}

// TestKeePassWireLiteralKeyfileRejected: an inline literal keyfile= is
// rejected at declaration (the same sensitive-argument policy).
func TestKeePassWireLiteralKeyfileRejected(t *testing.T) {
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, keyfile=/keys/wire.key",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "sensitive") {
		t.Errorf("stderr = %q, want the sensitive-argument rejection", stderr)
	}
	if strings.Contains(stderr, "/keys/wire.key") {
		t.Errorf("stderr = %q, must not echo the rejected literal", stderr)
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none", got)
	}
}

// TestKeePassWireForEnvCredentialRejected: password=forEnv(...) is
// rejected at declaration — the gated value is "true", never a
// database credential.
func TestKeePassWireForEnvCredentialRejected(t *testing.T) {
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=forEnv(dev)",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "not supported") {
		t.Errorf("stderr = %q, want the forEnv rejection", stderr)
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none", got)
	}
}

// --- acceptance: empty resolutions ------------------------------------------------

// TestKeePassWireEmptyDB: db=$ITEM resolving to an empty value — a loud
// located error at resolve time, no invocation.
func TestKeePassWireEmptyDB(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	t.Setenv("KC_DB", "")
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"empty value", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none (the db check precedes any exec)", got)
	}
}

// TestKeePassWireEmptyKeyfile: keyfile=$ITEM resolving to an empty
// value — a loud located error at resolve time (an empty key file path
// would make the CLI skip the key file silently), no invocation.
func TestKeePassWireEmptyKeyfile(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(t.TempDir(), "db.kdbx"))
	t.Setenv("KC_KEYFILE", "")
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD, keyfile=$KC_KEYFILE",
			"EMAIL=keepass(Email/Google/google@example.com/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"empty value", "keyfile", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none (the keyfile check precedes any exec)", got)
	}
}

// --- instance selection -------------------------------------------------------------

func TestKeePassWireInstanceSelection(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	t.Setenv("KC_KEYFILE", filepath.Join(fx.root, "keyfile.key"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": "# @plugin(keepass)\n" +
			"# @initKeepass(id=dev, db=$KC_DB, password=$KC_DB_PASSWORD)\n" +
			"# @initKeepass(id=prod, db=$KC_DB, password=$KC_DB_PASSWORD, keyfile=$KC_KEYFILE)\n" +
			"\n" +
			"DEV=keepass(Email/Google/google@example.com/password, id=dev)\n" +
			"PROD=keepass(Email/Google/google@example.com/password, id=prod)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"DEV=" + kcWireDBSecret, "PROD=" + kcWireDBSecret} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	// Instance-scoped caches: the SAME reference under two instances is
	// two invocations; dev authenticates with the password alone, prod
	// additionally with the key file.
	keyfile := filepath.Join(fx.root, "keyfile.key")
	db := filepath.Join(fx.root, "db.kdbx")
	ref := "Email/Google/google@example.com"
	got := fx.invocations(t)
	if len(got) != 2 {
		t.Fatalf("invocations = %q, want two (instance-scoped caches)", got)
	}
	devLine, prodLine := got[0], got[1]
	if !strings.Contains(devLine, "show\t--attributes\tpassword\t"+db+"\t"+ref) ||
		strings.Contains(devLine, "--key-file") {
		t.Errorf("dev invocation = %q, want the password-only form", devLine)
	}
	if !strings.Contains(prodLine, "--key-file\t"+keyfile) ||
		!strings.Contains(prodLine, db+"\t"+ref) {
		t.Errorf("prod invocation = %q, want the password+keyfile form", prodLine)
	}
	wantStdin := []string{"stdin:" + kcWireDBPassword, "stdin:" + kcWireDBPassword}
	if got := fx.stdinrec(t); !slices.Equal(got, wantStdin) {
		t.Errorf("stdinrec = %q, want %q", got, wantStdin)
	}
}

// --- CLI single argv ---------------------------------------------------------------

// TestKeePassWireSingleArgv: an entry name containing whitespace
// (KeePassXC entry titles support spaces) arrives as ONE argv entry (a
// shell-interpolated call would split it).
func TestKeePassWireSingleArgv(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	code, stdout, stderr := runPassWireLoad(t, newKeePassRegistry(t), map[string]string{
		".env.schema": kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD",
			"REF_S=Email/work email/password\n"+
				"EMAIL=keepass($REF_S)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL=s3cr3t-wire-spaced") {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	db := filepath.Join(fx.root, "db.kdbx")
	want := []string{"show\t--attributes\tpassword\t" + db + "\tEmail/work email"}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (the entry path is one argv entry)", got, want)
	}
}

// --- the compiled-in registry -----------------------------------------------------------

// TestKeePassWireBuiltinRegistry exercises the production path: the
// real builtinPlugins registry (NewLoadCommand, no injection) — the
// plugin's ONE registration line in newBuiltinPlugins.
func TestKeePassWireBuiltinRegistry(t *testing.T) {
	t.Setenv("KC_DB_PASSWORD", kcWireDBPassword)
	fx := newFakeKeePassXC(t, kcEntries(), kcWireDBPassword)
	t.Setenv("KC_DB", filepath.Join(fx.root, "db.kdbx"))
	dir := t.TempDir()
	schema := kcSchema("db=$KC_DB, password=$KC_DB_PASSWORD", "EMAIL=keepass(Email/Google/google@example.com/password)\n")
	if err := os.WriteFile(filepath.Join(dir, ".env.schema"), []byte(schema), 0o644); err != nil {
		t.Fatalf("write schema: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&outBuf, &errBuf))
	code := cli.New(reg).Run([]string{"load", dir}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "EMAIL="+kcWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret via builtinPlugins", outBuf.String())
	}
	if strings.Contains(errBuf.String(), kcWireDBSecret) {
		t.Errorf("stderr = %q, must not carry the resolved secret", errBuf.String())
	}
}

// --- the fake keepassxc-cli fixture -------------------------------------------------------------

// fakeKeePassXC is a fake keepassxc-cli fixture: a shell script that
// records every invocation (argv — tab-separated — and the password
// line read from stdin) and serves `show --attributes <field>` from
// one-file-per-(entry, field) fixtures. keepassxc-cli has no auth env
// mechanism (verified against its public sources), so the fixture
// records no env: the password's carrier is stdin.
type fakeKeePassXC struct{ root string }

// fakeKeePassXCScript is the fixture script; @ROOT@ is replaced with
// the fixture root at generation time. The auth order mirrors the real
// CLI's unlockDatabase: database existence, then the password line from
// stdin (the real CLI's prompt mechanism; --no-password skips it),
// then the key file existence, then the password check (the real CLI
// fails a wrong password at db->open). Knobs: auth_msg (custom auth-
// failure diagnostic on stderr), stdout_partial (partial stdout before
// any failure — the stdout-discard-on-error regression mode).
const fakeKeePassXCScript = `#!/bin/sh
# Fake keepassxc-cli (test fixture): records every invocation (argv —
# tab-separated — and the password line read from stdin, one line per
# invocation that reads it) and serves "show --attributes <field>
# <database> <entry>" from one-file-per-(entry, field) fixtures under
# @ROOT@/entries (line 1: the entry path; line 2: the field; line 3:
# the base64 of the value).
root="@ROOT@"
{
	first=1
	for a in "$@"; do
		[ "$first" -eq 1 ] || printf '\t'
		printf '%s' "$a"
		first=0
	done
	printf '\n'
} >> "$root/record"
if [ "$1" != "show" ]; then
	printf 'fake keepassxc-cli: unsupported command: %s\n' "$1" >&2
	exit 64
fi
shift
field=
keyfile=
no_password=0
db=
entry=
npos=0
while [ $# -gt 0 ]; do
	case "$1" in
	--attributes|-a)
		if [ $# -lt 2 ]; then
			printf 'fake keepassxc-cli: missing value for %s\n' "$1" >&2
			exit 64
		fi
		field=$2
		shift 2
		;;
	--key-file|-k)
		if [ $# -lt 2 ]; then
			printf 'fake keepassxc-cli: missing value for %s\n' "$1" >&2
			exit 64
		fi
		keyfile=$2
		shift 2
		;;
	--no-password)
		no_password=1
		shift
		;;
	-q|--quiet)
		shift
		;;
	--)
		shift
		break
		;;
	-*)
		printf 'fake keepassxc-cli: unknown option: %s\n' "$1" >&2
		exit 64
		;;
	*)
		case "$npos" in
		0) db=$1 ;;
		1) entry=$1 ;;
		*)
			printf 'fake keepassxc-cli: too many arguments\n' >&2
			exit 64
			;;
		esac
		npos=$((npos + 1))
		shift
		;;
	esac
done
if [ -f "$root/stdout_partial" ]; then
	cat "$root/stdout_partial"
fi
if [ "$npos" -ne 2 ] || [ -z "$db" ] || [ -z "$entry" ]; then
	printf 'fake keepassxc-cli: usage: show [options] <database> <entry>\n' >&2
	exit 64
fi
if [ -z "$field" ]; then
	printf 'fake keepassxc-cli: the fixture serves "show --attributes <field>" only\n' >&2
	exit 64
fi
if [ ! -e "$db" ]; then
	printf 'Failed to open database file %s: not found\n' "$db" >&2
	exit 1
fi
if [ "$no_password" -eq 0 ]; then
	printf 'Enter password to unlock %s: ' "$db" >&2
	if IFS= read -r pwline; then
		printf 'stdin:%s\n' "$pwline" >> "$root/stdinrec"
	else
		printf 'stdin:<eof>\n' >> "$root/stdinrec"
	fi
	printf '\n' >&2
else
	printf 'stdin:-\n' >> "$root/stdinrec"
fi
if [ -n "$keyfile" ] && [ ! -f "$keyfile" ]; then
	printf 'Failed to load key file %s: file does not exist\n' "$keyfile" >&2
	exit 1
fi
if [ "$no_password" -eq 0 ] && [ ! -f "$root/db_password" ]; then
	printf 'fake keepassxc-cli: no db_password fixture\n' >&2
	exit 70
fi
if [ "$no_password" -eq 0 ] && [ "$pwline" != "$(cat "$root/db_password")" ]; then
	if [ -f "$root/auth_msg" ]; then
		cat "$root/auth_msg" >&2
	else
		printf 'Could not open database: key derivation failed\n' >&2
	fi
	exit 1
fi
hit=
entry_exists=
for f in "$root"/entries/*; do
	[ -f "$f" ] || continue
	fentry=$(sed -n '1p' "$f")
	if [ "$fentry" = "$entry" ]; then
		entry_exists=1
		ffield=$(sed -n '2p' "$f")
		if [ "$ffield" = "$field" ]; then
			hit=$f
			break
		fi
	fi
done
if [ -n "$hit" ]; then
	tail -n +3 "$hit" | base64 -d
	printf '\n'
	exit 0
fi
if [ -n "$entry_exists" ]; then
	printf 'ERROR: unknown attribute %s.\n' "$field" >&2
	exit 1
fi
printf 'Could not find entry with path %s.\n' "$entry" >&2
exit 1
`

func newFakeKeePassXC(t *testing.T, entries map[string]map[string]string, dbPassword string) *fakeKeePassXC {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake keepassxc-cli is a POSIX shell script")
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "entries"), 0o755); err != nil {
		t.Fatalf("mkdir entries: %v", err)
	}
	i := 0
	for entryPath, fields := range entries {
		for field, value := range fields {
			data := entryPath + "\n" + field + "\n" + base64.StdEncoding.EncodeToString([]byte(value)) + "\n"
			if err := os.WriteFile(filepath.Join(root, "entries", fmt.Sprintf("ref%d", i)), []byte(data), 0o644); err != nil {
				t.Fatalf("write entry fixture: %v", err)
			}
			i++
		}
	}
	// The fixture database is a stand-in file — the fake never parses
	// KDBX; its existence is what the real CLI's first check tests.
	if err := os.WriteFile(filepath.Join(root, "db.kdbx"), []byte("fake kdbx stand-in\n"), 0o644); err != nil {
		t.Fatalf("write db fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "keyfile.key"), []byte(kcWireKeyFileContent), 0o600); err != nil {
		t.Fatalf("write keyfile fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "db_password"), []byte(dbPassword+"\n"), 0o600); err != nil {
		t.Fatalf("write db_password fixture: %v", err)
	}
	script := strings.ReplaceAll(fakeKeePassXCScript, "@ROOT@", root)
	if err := os.WriteFile(filepath.Join(root, "keepassxc-cli"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake keepassxc-cli: %v", err)
	}
	// The record files exist up front: the priming call records argv
	// but exits before the stdin recording.
	for _, name := range []string{"record", "stdinrec"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0o644); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Prime the exec: a freshly written script can hit a transient
	// ETXTBSY under load (the fake bw/op precedent); the priming call
	// lands in the record files, which we truncate afterwards.
	for attempt := 1; ; attempt++ {
		_, primeErr := runFakeKeePassXCPrime(root)
		if primeErr == nil || !errors.Is(primeErr, syscall.ETXTBSY) {
			break
		}
		if attempt >= 20 {
			t.Fatalf("fake keepassxc-cli priming after %d attempts: %v", attempt, primeErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, name := range []string{"record", "stdinrec"} {
		if err := os.Truncate(filepath.Join(root, name), 0); err != nil {
			t.Fatalf("truncate %s: %v", name, err)
		}
	}
	return &fakeKeePassXC{root: root}
}

func runFakeKeePassXCPrime(root string) (string, error) {
	out, err := exec.Command(filepath.Join(root, "keepassxc-cli"), "fake-prime").Output()
	return string(out), err
}

func (f *fakeKeePassXC) setKnob(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// invocations returns the recorded invocations (one line per call:
// argv — tab-separated), in order.
func (f *fakeKeePassXC) invocations(t *testing.T) []string {
	t.Helper()
	return recordLines(t, filepath.Join(f.root, "record"))
}

// stdinrec returns the recorded stdin password lines (one line per
// invocation that reads stdin — the real CLI reads the password line
// only without --no-password and only after the database check; each
// line is "stdin:<line>", "stdin:<eof>" or "stdin:-" for a
// --no-password invocation), in order.
func (f *fakeKeePassXC) stdinrec(t *testing.T) []string {
	t.Helper()
	return recordLines(t, filepath.Join(f.root, "stdinrec"))
}

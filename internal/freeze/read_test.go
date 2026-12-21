package freeze

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/blobcrypto"
)

// testBlobKey is a deterministic valid blob key (64 hex characters)
// for the frozen loading tests; it is not a secret.
const testBlobKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// sampleDocument builds a small frozen document for the tests: one
// public key, one sensitive key and one boot key (port type, not
// required, recorded default "8080").
func sampleDocument() *Document {
	return &Document{
		BlobFormatVersion: BlobFormatVersion,
		GolockVersion:     "dev",
		BasePath:          ".",
		Sources:           []SourceRecord{{Path: ".env", ContentHash: "sha256:abc"}},
		Settings:          Settings{CurrentEnv: "test"},
		Config: map[string]*ConfigEntry{
			"APP_NAME": {Value: "golock", IsSensitive: false},
			"API_TOKEN": {
				Value:       "s3cret-token",
				IsSensitive: true,
			},
			"BOOT_PORT": {
				Value: "8080",
				Boot: &BootSpec{
					Type:     "port",
					TypeArgs: nil,
					Required: false,
				},
			},
		},
		Frozen: true,
	}
}

// writeFrozenFile writes doc to path: encrypted with testBlobKey when
// keyHex is set, plaintext otherwise.
func writeFrozenFile(t *testing.T, path string, doc *Document, keyHex string) {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal document: %v", err)
	}
	if keyHex != "" {
		key, err := blobcrypto.ParseKey(keyHex)
		if err != nil {
			t.Fatalf("parse key: %v", err)
		}
		data, err = key.Encrypt(data)
		if err != nil {
			t.Fatalf("encrypt document: %v", err)
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write frozen file: %v", err)
	}
}

func envGetenv(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func envLookup(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := values[name]
		return v, ok
	}
}

func TestReadEncryptedRoundTrip(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), DefaultFileName)
	writeFrozenFile(t, path, sampleDocument(), testBlobKey)

	doc, warnings, err := Read(path, envGetenv(map[string]string{blobcrypto.KeyEnvVar: testBlobKey}))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none for an encrypted file", warnings)
	}
	if !doc.Frozen || doc.Settings.CurrentEnv != "test" || len(doc.Config) != 3 {
		t.Errorf("document markers wrong: frozen=%v env=%q config=%d", doc.Frozen, doc.Settings.CurrentEnv, len(doc.Config))
	}
}

func TestReadPlaintextWarns(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), DefaultFileName)
	writeFrozenFile(t, path, sampleDocument(), "")

	// No key in the environment: the plaintext route must not need one.
	doc, warnings, err := Read(path, envGetenv(nil))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "UNENCRYPTED") {
		t.Errorf("warnings = %v, want the plaintext warning", warnings)
	}
	if doc == nil || doc.Config["APP_NAME"].Value != "golock" {
		t.Errorf("document not loaded: %v", doc)
	}
}

func TestReadHardErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tests := []struct {
		name    string
		path    string
		keyEnv  string
		wantErr string
	}{
		{
			name:    "missing file",
			path:    filepath.Join(dir, "nope"),
			wantErr: "read",
		},
		{
			name:    "wrong key",
			path:    writeNamedFrozen(t, dir, "wrongkey", sampleDocument(), testBlobKey),
			keyEnv:  "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			wantErr: "decryption failed",
		},
		{
			name:    "encrypted without key",
			path:    writeNamedFrozen(t, dir, "nokey", sampleDocument(), testBlobKey),
			keyEnv:  "",
			wantErr: blobcrypto.KeyEnvVar,
		},
		{
			name:    "encrypted with invalid key",
			path:    writeNamedFrozen(t, dir, "badkey", sampleDocument(), testBlobKey),
			keyEnv:  "not-a-key",
			wantErr: "invalid key",
		},
		{
			name:    "malformed JSON",
			path:    writeRawFrozen(t, dir, "garbage", []byte("{not json")),
			wantErr: "parse document",
		},
		{
			name: "frozen marker missing",
			path: writeRawFrozen(t, dir, "unfrozen", []byte(`{"blobFormatVersion":1,"config":{}}`)),
			// json.Unmarshal accepts the marker as absent (false).
			wantErr: "not a frozen document",
		},
		{
			name:    "unsupported format version",
			path:    writeRawFrozen(t, dir, "version", []byte(`{"blobFormatVersion":99,"frozen":true,"config":{}}`)),
			wantErr: "unsupported document format version",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := Read(tt.path, envGetenv(map[string]string{blobcrypto.KeyEnvVar: tt.keyEnv}))
			if err == nil {
				t.Fatalf("Read(%s): want an error, got nil", tt.name)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tt.wantErr)
			}
		})
	}
}

// writeNamedFrozen writes sampleDocument encrypted (keyHex set) or as
// plaintext to dir/name and returns the path.
func writeNamedFrozen(t *testing.T, dir, name string, doc *Document, keyHex string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	writeFrozenFile(t, path, doc, keyHex)
	return path
}

// writeRawFrozen writes raw bytes to dir/name and returns the path.
func writeRawFrozen(t *testing.T, dir, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write raw frozen file: %v", err)
	}
	return path
}

func TestApplyValuesVerbatim(t *testing.T) {
	t.Parallel()
	doc := sampleDocument()
	// The process environment must NOT leak into non-boot values:
	// even a "set" APP_NAME/API_TOKEN in the lookup is ignored.
	res, err := Apply(doc, envLookup(map[string]string{
		"APP_NAME":  "ambient-name",
		"API_TOKEN": "ambient-token",
		"BOOT_PORT": "9999",
	}))
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res["APP_NAME"] != "golock" || res["API_TOKEN"] != "s3cret-token" {
		t.Errorf("non-boot values were overridden by the environment: %v", res)
	}
	if res["BOOT_PORT"] != "9999" {
		t.Errorf("BOOT_PORT = %q, want the environment override 9999", res["BOOT_PORT"])
	}
}

func TestApplyBootOverrides(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		boot    *BootSpec
		env     map[string]string
		def     string
		want    string
		wantErr string
	}{
		{
			name: "unset keeps the recorded default",
			boot: &BootSpec{Type: "port"},
			def:  "8080",
			want: "8080",
		},
		{
			name: "set overrides the default",
			boot: &BootSpec{Type: "port"},
			env:  map[string]string{"BOOT_PORT": "3000"},
			def:  "8080",
			want: "3000",
		},
		{
			name: "set-empty overrides the default (set, even when empty)",
			boot: &BootSpec{Type: "port"},
			env:  map[string]string{"BOOT_PORT": ""},
			def:  "8080",
			want: "",
		},
		{
			name:    "required with no boot value fails",
			boot:    &BootSpec{Type: "string", Required: true},
			def:     "",
			wantErr: "@required",
		},
		{
			name:    "required with set-empty fails",
			boot:    &BootSpec{Type: "string", Required: true},
			env:     map[string]string{"BOOT_PORT": ""},
			def:     "default",
			wantErr: "@required",
		},
		{
			name: "required with a boot value passes",
			boot: &BootSpec{Type: "string", Required: true},
			env:  map[string]string{"BOOT_PORT": "xyz"},
			want: "xyz",
		},
		{
			name:    "type validation rejects a bad override",
			boot:    &BootSpec{Type: "port"},
			env:     map[string]string{"BOOT_PORT": "99999"},
			def:     "8080",
			wantErr: "environment value",
		},
		{
			name:    "type validation accepts a good override",
			boot:    &BootSpec{Type: "port", TypeArgs: []string{"1024", "65535"}},
			env:     map[string]string{"BOOT_PORT": "70000"},
			def:     "8080",
			wantErr: "environment value",
		},
		{
			name:    "type validation rejects a bad recorded default (fail-closed)",
			boot:    &BootSpec{Type: "port"},
			def:     "not-a-port",
			wantErr: "recorded default",
		},
		{
			name: "empty value skips type validation",
			boot: &BootSpec{Type: "port"},
			def:  "",
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &Document{
				Config: map[string]*ConfigEntry{
					"BOOT_PORT": {Value: tt.def, Boot: tt.boot},
				},
				Frozen: true,
			}
			res, err := Apply(doc, envLookup(tt.env))
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("Apply: want an error containing %q, got nil (res=%v)", tt.wantErr, res)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error = %q, want it to contain %q", err.Error(), tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if res["BOOT_PORT"] != tt.want {
				t.Errorf("BOOT_PORT = %q, want %q", res["BOOT_PORT"], tt.want)
			}
		})
	}
}

func TestApplyCollectsAllBootErrors(t *testing.T) {
	t.Parallel()
	doc := &Document{
		Config: map[string]*ConfigEntry{
			"BOOT_A": {Value: "", Boot: &BootSpec{Type: "string", Required: true}},
			"BOOT_B": {Value: "x", Boot: &BootSpec{Type: "port"}},
			"OK_KEY": {Value: "fine"},
		},
		Frozen: true,
	}
	res, err := Apply(doc, envLookup(nil))
	if err == nil {
		t.Fatalf("Apply: want the joined boot errors, got nil")
	}
	for _, want := range []string{"BOOT_A", "BOOT_B"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to mention %s", err.Error(), want)
		}
	}
	// The result stays complete (scrubbing material for the CLI).
	if res["OK_KEY"] != "fine" || res["BOOT_B"] != "x" {
		t.Errorf("result incomplete on error: %v", res)
	}
}

func TestApplyNilDocumentAndEntry(t *testing.T) {
	t.Parallel()
	if _, err := Apply(nil, nil); err == nil {
		t.Error("Apply(nil): want an error")
	}
	doc := &Document{Config: map[string]*ConfigEntry{"NIL": nil}, Frozen: true}
	if _, err := Apply(doc, envLookup(nil)); err == nil || !strings.Contains(err.Error(), "null") {
		t.Errorf("Apply with a null entry: error = %v, want the null-entry error", err)
	}
}

func TestApplyNilLookupUsesProcessEnv(t *testing.T) {
	// Not parallel: the test reads the real process environment via
	// the nil-lookup default (os.LookupEnv).
	t.Run("non-boot keys ignore the process env", func(t *testing.T) {
		t.Setenv("APP_NAME", "ambient-name")
		res, err := Apply(sampleDocument(), nil)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if res["APP_NAME"] != "golock" {
			t.Errorf("APP_NAME = %q, want the recorded default (frozen wins)", res["APP_NAME"])
		}
	})
	t.Run("boot keys take the process env value", func(t *testing.T) {
		t.Setenv("BOOT_PORT", "4321")
		res, err := Apply(sampleDocument(), nil)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if res["BOOT_PORT"] != "4321" {
			t.Errorf("BOOT_PORT = %q, want the process env value 4321", res["BOOT_PORT"])
		}
	})
}

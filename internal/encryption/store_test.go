package encryption

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestConfigDirXDG checks that ConfigDir uses $XDG_CONFIG_HOME/golock
// when XDG_CONFIG_HOME is an absolute path.
//
// Not parallel: the test manipulates process environment (t.Setenv).
func TestConfigDirXDG(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	got, err := ConfigDir()
	if err != nil {
		t.Fatalf("ConfigDir: %v", err)
	}
	if want := filepath.Join(xdg, "golock"); got != want {
		t.Errorf("ConfigDir() = %q, want %q", got, want)
	}
}

// TestConfigDirFallback checks the ~/.config/golock fallback for an
// unset, empty or relative XDG_CONFIG_HOME (XDG base-directory rule).
// The varlock legacy path (~/.varlock) must never appear (ADR 0002/D8).
func TestConfigDirFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.UserHomeDir uses USERPROFILE etc. on Windows")
	}
	home := t.TempDir()
	for name, xdg := range map[string]string{"unset": "\x00", "empty": "", "relative": "some/relative"} {
		t.Run(name, func(t *testing.T) {
			if xdg == "\x00" {
				// "unset": clear the variable for this test only, then
				// restore whatever the process had before.
				orig, had := os.LookupEnv("XDG_CONFIG_HOME")
				if err := os.Unsetenv("XDG_CONFIG_HOME"); err != nil {
					t.Fatalf("unsetenv: %v", err)
				}
				t.Cleanup(func() {
					if had {
						_ = os.Setenv("XDG_CONFIG_HOME", orig)
					} else {
						_ = os.Unsetenv("XDG_CONFIG_HOME")
					}
				})
			} else {
				t.Setenv("XDG_CONFIG_HOME", xdg)
			}
			t.Setenv("HOME", home)
			got, err := ConfigDir()
			if err != nil {
				t.Fatalf("ConfigDir: %v", err)
			}
			if want := filepath.Join(home, ".config", "golock"); got != want {
				t.Errorf("ConfigDir() = %q, want %q", got, want)
			}
			if strings.Contains(got, "varlock") {
				t.Errorf("ConfigDir() = %q, must not contain varlock paths (ADR 0002/D8)", got)
			}
		})
	}
}

// secondPrecision is the timestamp resolution of the key-file format
// (RFC 3339, no fractional seconds).
const secondPrecision = time.Second

// TestGenerateStoresFile0600 checks the ADR 0005 acceptance: the key
// file has mode 0600 (umask must not weaken it).
func TestGenerateStoresFile0600(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows chmod does not map to POSIX permission bits")
	}
	store := NewStoreAt(t.TempDir())
	// A restrictive umask must not clear the 0600 bits.
	oldUmask := syscallUmask(0o077)
	t.Cleanup(func() { syscallUmask(oldUmask) })

	if _, err := store.Generate(DefaultKeyID); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	path, err := store.Path(DefaultKeyID)
	if err != nil {
		t.Fatalf("Path: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("key file mode = %o, want 600", mode)
	}
}

// TestGenerateLoadRoundTrip is the E5S2 acceptance round trip: a key
// generated into the store, loaded back from disk, encrypts and
// decrypts via the E5S1 crypto (internal/encryption).
func TestGenerateLoadRoundTrip(t *testing.T) {
	t.Parallel()
	store := NewStoreAt(t.TempDir())
	generated, err := store.Generate("round-trip")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	loaded, err := store.Load("round-trip")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.KeyID != generated.KeyID {
		t.Errorf("loaded KeyID = %q, want %q", loaded.KeyID, generated.KeyID)
	}
	// The file stores created_at as RFC 3339 (second precision), so
	// compare at that precision.
	if !loaded.CreatedAt.Equal(generated.CreatedAt.UTC().Truncate(secondPrecision)) {
		t.Errorf("loaded CreatedAt = %v, generated = %v", loaded.CreatedAt, generated.CreatedAt)
	}
	if !loaded.Public.Equal(generated.Public) || !bytes.Equal(loaded.Private.Bytes(), generated.Private.Bytes()) {
		t.Error("loaded key material differs from generated key material")
	}

	plaintext := []byte("golock E5S2 round trip: secret value at rest")
	envelope, err := Encrypt(loaded.Public, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := Decrypt(loaded.Private, envelope)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("round trip = %q, want %q", got, plaintext)
	}

	// A different stored key must not decrypt the envelope.
	other, err := store.Generate("other-key")
	if err != nil {
		t.Fatalf("Generate(other): %v", err)
	}
	if _, err := Decrypt(other.Private, envelope); !errors.Is(err, ErrDecrypt) {
		t.Errorf("Decrypt with wrong key = %v, want ErrDecrypt", err)
	}
}

// TestGenerateRefusesOverwrite checks that generate never destroys an
// existing key (decrypting existing values would become impossible).
func TestGenerateRefusesOverwrite(t *testing.T) {
	t.Parallel()
	store := NewStoreAt(t.TempDir())
	if _, err := store.Generate(DefaultKeyID); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	first, err := store.Load(DefaultKeyID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := store.Generate(DefaultKeyID); err == nil {
		t.Fatal("Generate overwrote an existing key, want error")
	}
	again, err := store.Load(DefaultKeyID)
	if err != nil {
		t.Fatalf("Load after refused overwrite: %v", err)
	}
	if !again.Public.Equal(first.Public) {
		t.Error("key material changed after refused overwrite")
	}
}

// TestListAndDelete checks listing (sorted, skipping broken files) and
// deletion (including ErrKeyNotFound).
func TestListAndDelete(t *testing.T) {
	t.Parallel()
	store := NewStoreAt(t.TempDir())

	// Empty store: no keys, no error.
	infos, err := store.List()
	if err != nil {
		t.Fatalf("List on empty store: %v", err)
	}
	if len(infos) != 0 {
		t.Errorf("List on empty store = %v, want none", infos)
	}

	for _, id := range []string{"zeta", "alpha", DefaultKeyID} {
		if _, err := store.Generate(id); err != nil {
			t.Fatalf("Generate(%q): %v", id, err)
		}
	}
	// A corrupted key file must not break listing.
	broken := filepath.Join(store.KeysDir(), "broken.json")
	if err := os.WriteFile(broken, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write broken key file: %v", err)
	}

	infos, err = store.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var got []string
	for _, info := range infos {
		got = append(got, info.KeyID)
	}
	want := []string{"alpha", DefaultKeyID, "zeta"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("List() ids = %v, want %v", got, want)
	}
	for _, info := range infos {
		if info.PublicHex == "" || info.CreatedAt.IsZero() {
			t.Errorf("List() entry %+v lacks public key or created time", info)
		}
	}

	if err := store.Delete(DefaultKeyID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Load(DefaultKeyID); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("Load after Delete = %v, want ErrKeyNotFound", err)
	}
	if err := store.Delete(DefaultKeyID); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("second Delete = %v, want ErrKeyNotFound", err)
	}
}

// TestInvalidKeyID checks that key ids cannot escape the keys
// directory (path traversal) or otherwise break the file naming.
func TestInvalidKeyID(t *testing.T) {
	t.Parallel()
	store := NewStoreAt(t.TempDir())
	invalid := []string{
		"", ".", "..", "...", "a/b", `a\b`, "../escape", "with space",
		"umlaut ä", strings.Repeat("x", 65),
	}
	for _, id := range invalid {
		if _, err := store.Path(id); err == nil {
			t.Errorf("Path(%q) accepted an invalid key id", id)
		}
		if _, err := store.Generate(id); err == nil {
			t.Errorf("Generate(%q) accepted an invalid key id", id)
		}
	}
	// Sanity: the documented id shapes are valid.
	for _, id := range []string{DefaultKeyID, "prod", "key_2", "v1.2-3"} {
		if _, err := store.Path(id); err != nil {
			t.Errorf("Path(%q) rejected a valid key id: %v", id, err)
		}
	}
}

// TestLoadCorruptedKeyFile checks that broken key material is rejected
// with a parse/validation error (not a panic, not a wrong key).
func TestLoadCorruptedKeyFile(t *testing.T) {
	t.Parallel()
	tests := map[string]func(*KeyFile){
		"bad version":     func(kf *KeyFile) { kf.Version = 99 },
		"bad curve":       func(kf *KeyFile) { kf.Curve = "P-521" },
		"bad private hex": func(kf *KeyFile) { kf.PrivateKey = "zz" },
		"bad public hex":  func(kf *KeyFile) { kf.PublicKey = "zz" },
		"bad timestamp":   func(kf *KeyFile) { kf.CreatedAt = "not-a-time" },
		"key mismatch": func(kf *KeyFile) {
			other, _, err := GenerateKeyPair()
			if err != nil {
				t.Fatalf("GenerateKeyPair: %v", err)
			}
			kf.PrivateKey = hex.EncodeToString(other.Bytes())
		},
		"empty file": func(kf *KeyFile) {},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			store := NewStoreAt(t.TempDir())
			if _, err := store.Generate("corrupt"); err != nil {
				t.Fatalf("Generate: %v", err)
			}
			path, err := store.Path("corrupt")
			if err != nil {
				t.Fatalf("Path: %v", err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read key file: %v", err)
			}
			var kf KeyFile
			if name != "empty file" {
				if err := json.Unmarshal(data, &kf); err != nil {
					t.Fatalf("unmarshal key file: %v", err)
				}
			}
			mutate(&kf)
			out, err := json.Marshal(&kf)
			if err != nil {
				t.Fatalf("marshal mutated key file: %v", err)
			}
			if name == "empty file" {
				out = nil
			}
			if err := os.WriteFile(path, out, 0o600); err != nil {
				t.Fatalf("write mutated key file: %v", err)
			}
			if _, err := store.Load("corrupt"); err == nil {
				t.Error("Load accepted a corrupted key file")
			}
		})
	}
}

// TestKeyFileJSONRoundTrip checks the JSON serialization of the key
// file format (stable field set, clean-room shape).
func TestKeyFileJSONRoundTrip(t *testing.T) {
	t.Parallel()
	store := NewStoreAt(t.TempDir())
	generated, err := store.Generate(DefaultKeyID)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	path, err := store.Path(DefaultKeyID)
	if err != nil {
		t.Fatalf("Path: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}
	var kf KeyFile
	if err := json.Unmarshal(data, &kf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if kf.Version != KeyFileFormatVersion {
		t.Errorf("version = %d, want %d", kf.Version, KeyFileFormatVersion)
	}
	if kf.KeyID != DefaultKeyID {
		t.Errorf("key_id = %q, want %q", kf.KeyID, DefaultKeyID)
	}
	if kf.Curve != "P-256" {
		t.Errorf("curve = %q, want P-256", kf.Curve)
	}
	// Key material must be hex with the P-256 sizes.
	priv, err := hex.DecodeString(kf.PrivateKey)
	if err != nil || len(priv) != 32 {
		t.Errorf("private_key hex decode = %v (len %d), want 32 bytes", err, len(priv))
	}
	pub, err := hex.DecodeString(kf.PublicKey)
	if err != nil || len(pub) != 65 || pub[0] != 0x04 {
		t.Errorf("public_key hex decode = %v (len %d, first byte %02x), want uncompressed 65 bytes", err, len(pub), pub[0])
	}
	// And the stored material equals the in-memory pair.
	kp, err := kf.keyPair()
	if err != nil {
		t.Fatalf("keyPair: %v", err)
	}
	if !kp.Public.Equal(generated.Public) {
		t.Error("JSON round trip changed the public key")
	}
}

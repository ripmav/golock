package commands

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
)

// runKeysGolock executes key commands through the full CLI stack
// (registry + kong + command) with the key store redirected into a
// temp dir via $XDG_CONFIG_HOME, and returns exit code, stdout and
// stderr. Pass a non-empty dir to reuse an existing store dir across
// calls (overwrite/delete scenarios).
func runKeysGolock(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runKeysInDir(t, "", args...)
}

func runKeysInDir(t *testing.T, dir string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	t.Setenv("XDG_CONFIG_HOME", dir)
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewGenerateKeyCommand(&outBuf, &errBuf))
	reg.Register(NewListKeyCommand(&outBuf, &errBuf))
	reg.Register(NewDeleteKeyCommand(&outBuf, &errBuf))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestGenerateKeyStoresDefaultKey(t *testing.T) {
	code, stdout, _ := runKeysGolock(t, "generate-key")
	if code != 0 {
		t.Fatalf("generate-key exit = %d, want 0 (stdout: %s)", code, stdout)
	}
	if !strings.Contains(stdout, encryption.DefaultKeyID) {
		t.Errorf("stdout = %q, want it to mention the default key id", stdout)
	}
	// The key file exists under $XDG_CONFIG_HOME/golock/keys.
	path := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "golock", "keys", encryption.DefaultKeyID+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("key file not written: %v", err)
	}
	var kf encryption.KeyFile
	if err := json.Unmarshal(data, &kf); err != nil {
		t.Fatalf("key file is not valid JSON: %v", err)
	}
	if kf.KeyID != encryption.DefaultKeyID || kf.Curve != "P-256" {
		t.Errorf("key file = %+v, want key_id %q curve P-256", kf, encryption.DefaultKeyID)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("key file mode = %o, want 600", mode)
		}
	}
}

func TestGenerateKeyPlainPrintsPrivateKeyHex(t *testing.T) {
	code, stdout, stderr := runKeysGolock(t, "generate-key", "--plain")
	if code != 0 {
		t.Fatalf("generate-key --plain exit = %d, want 0 (stdout: %s)", code, stdout)
	}
	// stdout carries exactly one line: the 256-bit (32-byte) hex
	// private scalar — nothing else (machine-readable contract).
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("stdout = %q, want exactly one line with the private key hex", stdout)
	}
	priv, err := hex.DecodeString(lines[0])
	if err != nil {
		t.Fatalf("stdout is not hex: %v (%q)", err, stdout)
	}
	if len(priv) != 32 {
		t.Errorf("private key is %d bytes, want 32 (256-bit P-256 scalar)", len(priv))
	}
	// Status/warning goes to stderr, and the stored key matches the
	// printed one.
	if !strings.Contains(stderr, "private key") {
		t.Errorf("stderr = %q, want a private-key warning", stderr)
	}
	stored, err := encryption.NewStore()
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	kp, err := stored.Load(encryption.DefaultKeyID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if hex.EncodeToString(kp.Private.Bytes()) != lines[0] {
		t.Error("stored private key differs from the --plain output")
	}
}

func TestGenerateKeyRefusesOverwrite(t *testing.T) {
	// runKeysGolock uses a fresh temp dir per call; the overwrite
	// check needs one shared dir, so drive the registry directly.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewGenerateKeyCommand(&outBuf, &errBuf))
	if code := cli.New(reg).Run([]string{"generate-key"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("first generate-key exit = %d, want 0", code)
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := cli.New(reg).Run([]string{"generate-key"}, &outBuf, &errBuf); code == 0 {
		t.Fatal("second generate-key exited 0, want failure (no overwrite)")
	}
}

func TestGenerateKeyCustomID(t *testing.T) {
	code, stdout, _ := runKeysGolock(t, "generate-key", "prod-2026")
	if code != 0 {
		t.Fatalf("generate-key prod-2026 exit = %d, want 0", code)
	}
	if !strings.Contains(stdout, "prod-2026") {
		t.Errorf("stdout = %q, want it to mention prod-2026", stdout)
	}
	path := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "golock", "keys", "prod-2026.json")
	if _, err := os.Stat(path); err != nil {
		t.Errorf("key file for custom id missing: %v", err)
	}
}

func TestListKeyEmpty(t *testing.T) {
	code, stdout, _ := runKeysGolock(t, "list-key")
	if code != 0 {
		t.Fatalf("list-key exit = %d, want 0", code)
	}
	if !strings.Contains(stdout, "no keys") {
		t.Errorf("stdout = %q, want a no-keys message", stdout)
	}
}

func TestListKeySortedWithPublic(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	for _, id := range []string{"zeta", "alpha"} {
		var outBuf, errBuf bytes.Buffer
		reg := cli.NewRegistry()
		reg.Register(NewGenerateKeyCommand(&outBuf, &errBuf))
		if code := cli.New(reg).Run([]string{"generate-key", id}, &outBuf, &errBuf); code != 0 {
			t.Fatalf("generate-key %s exit = %d", id, code)
		}
	}
	code, stdout, _ := runKeysInDir(t, dir, "list-key")
	if code != 0 {
		t.Fatalf("list-key exit = %d, want 0", code)
	}
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdout = %q, want two key lines", stdout)
	}
	if !strings.HasPrefix(lines[0], "alpha") || !strings.HasPrefix(lines[1], "zeta") {
		t.Errorf("list-key output not sorted by id: %q", stdout)
	}
	if !strings.Contains(lines[0], "public 04") {
		t.Errorf("list-key line lacks the uncompressed public key: %q", lines[0])
	}
}

func TestDeleteKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewGenerateKeyCommand(&outBuf, &errBuf))
	if code := cli.New(reg).Run([]string{"generate-key"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("generate-key exit = %d", code)
	}

	code, stdout, _ := runKeysInDir(t, dir, "delete-key")
	if code != 0 {
		t.Fatalf("delete-key exit = %d, want 0 (stdout: %s)", code, stdout)
	}
	if !strings.Contains(stdout, encryption.DefaultKeyID) {
		t.Errorf("stdout = %q, want it to mention the deleted key id", stdout)
	}
	path := filepath.Join(dir, "golock", "keys", encryption.DefaultKeyID+".json")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("key file still present after delete-key: %v", err)
	}

	// Deleting again fails (nothing to delete).
	if code, _, _ := runKeysInDir(t, dir, "delete-key"); code == 0 {
		t.Error("second delete-key exited 0, want failure")
	}
}

func TestDeleteKeyUnknownID(t *testing.T) {
	code, _, stderr := runKeysGolock(t, "delete-key", "does-not-exist")
	if code == 0 {
		t.Fatal("delete-key of unknown id exited 0, want failure")
	}
	if !strings.Contains(stderr, "does-not-exist") {
		t.Errorf("stderr = %q, want it to mention the unknown key id", stderr)
	}
}

func TestGenerateKeyRejectsInvalidID(t *testing.T) {
	code, _, _ := runKeysGolock(t, "generate-key", "../escape")
	if code == 0 {
		t.Fatal("generate-key accepted a path-traversal key id")
	}
}

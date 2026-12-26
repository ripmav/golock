package commands

import (
	"bytes"
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/migrate"
	"github.com/ripmav/golock/testing/cryptotest"
)

// fakeMigrateDecryptor is the hand-written Decryptor fake of the
// migrate command tests (the real varlock CLI is never a test
// dependency — WP E13S1).
type fakeMigrateDecryptor struct {
	values map[string]string
	calls  []string
}

func (f *fakeMigrateDecryptor) Decrypt(_ context.Context, key string) (string, error) {
	f.calls = append(f.calls, key)
	if v, ok := f.values[key]; ok {
		return v, nil
	}
	return "", &fakeMigrateDecryptErr{key}
}

type fakeMigrateDecryptErr struct{ key string }

func (e *fakeMigrateDecryptErr) Error() string { return "no fixture plaintext for key " + e.key }

// runMigrateCmd drives the migrate command through the full CLI stack
// (registry + kong); the command and kong share the output buffers
// (the house pattern of the crypto command tests).
func runMigrateCmd(t *testing.T, env migrateEnv, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newMigrateCommand(&outBuf, &errBuf, env))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// copyFixture copies a testdata fixture directory into a fresh temp
// dir (the migration writes in place; testdata stays pristine).
func copyFixture(t *testing.T, src, dst string) {
	t.Helper()
	err := fs.WalkDir(os.DirFS(src), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(filepath.Join(src, p))
		if rerr != nil {
			return rerr
		}
		if werr := os.MkdirAll(filepath.Join(dst, filepath.Dir(p)), 0o755); werr != nil {
			return werr
		}
		return os.WriteFile(filepath.Join(dst, p), data, 0o644)
	})
	if err != nil {
		t.Fatalf("copy fixture %s: %v", src, err)
	}
}

// TestMigrateE2EWithGolockLoad is the end-to-end proof of criterion 3
// (WP E13S1): fixture varlock project → golock migrate → golock load
// on the result passes and prints the re-encrypted plaintext.
func TestMigrateE2EWithGolockLoad(t *testing.T) {
	// cryptotest.UseStoreDir uses t.Setenv: no t.Parallel.
	dir := t.TempDir()
	copyFixture(t, "testdata/migrate-project", dir)
	store := cryptotest.StoreWithDefaultKey(t)
	cryptotest.UseStoreDir(t, store)
	dec := &fakeMigrateDecryptor{values: map[string]string{"SECRET": "s3cret"}}

	code, _, stderr := runMigrateCmd(t, migrateEnv{
		decryptor: func(string) migrate.Decryptor { return dec },
		store:     func() (*encryption.Store, error) { return store, nil },
	}, "migrate", dir)
	if code != 0 {
		t.Fatalf("golock migrate exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "migrated") {
		t.Errorf("migrate stderr = %q, want a migration summary", stderr)
	}
	if len(dec.calls) != 1 || dec.calls[0] != "SECRET" {
		t.Errorf("decryptor calls = %v, want [SECRET]", dec.calls)
	}

	// golock load on the migrated result: the re-encrypted value
	// decrypts, the builtin reference renamed to ${GOLOCK_HOME:-/tmp}
	// falls back, the load exits 0.
	var loadOut, loadErr bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&loadOut, &loadErr))
	loadCode := cli.New(reg).Run([]string{"load", dir}, &loadOut, &loadErr)
	if loadCode != 0 {
		t.Fatalf("golock load exit = %d, want 0 (stderr: %s)", loadCode, loadErr.String())
	}
	for _, want := range []string{"SECRET=s3cret", "APP_NAME=from-env", "HOME_DIR=/tmp"} {
		if !strings.Contains(loadOut.String(), want) {
			t.Errorf("golock load stdout missing %q (got %q)", want, loadOut.String())
		}
	}
}

// TestMigrateCLIDryRunWritesNothing checks criterion 4 through the CLI.
func TestMigrateCLIDryRunWritesNothing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	copyFixture(t, "testdata/migrate-project", dir)
	before := snapshotDir(t, dir)
	store := cryptotest.StoreWithDefaultKey(t)
	dec := &fakeMigrateDecryptor{values: map[string]string{"SECRET": "s3cret"}}

	code, stdout, stderr := runMigrateCmd(t, migrateEnv{
		decryptor: func(string) migrate.Decryptor { return dec },
		store:     func() (*encryption.Store, error) { return store, nil },
	}, "migrate", "--dry-run", dir)
	if code != 0 {
		t.Fatalf("golock migrate --dry-run exit = %d, want 0", code)
	}
	if !strings.Contains(stdout, "SECRET") || !strings.Contains(stdout, "re-encrypted") {
		t.Errorf("dry-run stdout = %q, want the planned SECRET re-encryption", stdout)
	}
	if !strings.Contains(stderr, "nothing written") {
		t.Errorf("dry-run stderr = %q, want the nothing-written summary", stderr)
	}
	after := snapshotDir(t, dir)
	if !maps.Equal(before, after) {
		t.Errorf("dry-run changed the directory:\nbefore %v\nafter %v", before, after)
	}
}

// TestMigrateCLIRequiredFollowUp checks the @required re-entry report:
// the encrypted value lives in the schema itself, so the marked item
// owns the @required decorator and the follow-up must name
// `golock encrypt`.
func TestMigrateCLIRequiredFollowUp(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env.schema",
		"# @required\nSECRET=varlock(\"local:ZmFrZQ==\")\n")
	emptyStore := encryption.NewStoreAt(filepath.Join(t.TempDir(), "golock"))

	code, _, stderr := runMigrateCmd(t, migrateEnv{
		decryptor: func(string) migrate.Decryptor { return &fakeMigrateDecryptor{} },
		store:     func() (*encryption.Store, error) { return emptyStore, nil },
	}, "migrate", dir)
	if code != 0 {
		t.Fatalf("golock migrate exit = %d, want 0 (marks are warnings)", code)
	}
	if !strings.Contains(stderr, "@required") || !strings.Contains(stderr, "golock encrypt") {
		t.Errorf("migrate stderr = %q, want the @required golock-encrypt follow-up", stderr)
	}
	converted, rerr := os.ReadFile(filepath.Join(dir, ".env.schema"))
	if rerr != nil {
		t.Fatalf("read converted schema: %v", rerr)
	}
	if !strings.Contains(string(converted), "# TODO(golock-migrate): re-encrypt SECRET") {
		t.Errorf("converted schema = %q, want the re-encrypt TODO comment", converted)
	}
	if !strings.Contains(string(converted), "SECRET=\n") {
		t.Errorf("converted schema = %q, want the emptied value", converted)
	}
}

// TestMigrateCLIHelpAndStrictFlags pins the command surface: unknown
// flags are rejected (kong strict, ADR 0004) and --help succeeds.
func TestMigrateCLIHelpAndStrictFlags(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	cmd := NewMigrateCommand(&out, &out)
	if cmd.Name != "migrate" {
		t.Errorf("command name = %q, want migrate", cmd.Name)
	}
	args, ok := cmd.Args.(*MigrateArgs)
	if !ok {
		t.Fatalf("command args type = %T, want *MigrateArgs", cmd.Args)
	}
	if args.Dir != "" || args.DryRun {
		t.Errorf("zero MigrateArgs = %+v, want empty", args)
	}

	dir := t.TempDir()
	env := migrateEnv{decryptor: func(string) migrate.Decryptor { return &fakeMigrateDecryptor{} }}
	if code, _, _ := runMigrateCmd(t, env, "migrate", "--bogus", dir); code == 0 {
		t.Error("golock migrate --bogus exit = 0, want 1 (strict flags)")
	}
	if code, stdout, _ := runMigrateCmd(t, env, "migrate", "--help"); code != 0 {
		t.Errorf("golock migrate --help exit = %d, want 0", code)
	} else if !strings.Contains(stdout, "--dry-run") {
		t.Errorf("golock migrate --help = %q, want the --dry-run flag", stdout)
	}
}

// TestMigrateCLIDefaultDir checks the command-shape decision: no
// positional DIR selects the current directory.
func TestMigrateCLIDefaultDir(t *testing.T) {
	// t.Chdir: no t.Parallel.
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env", "PLAIN=ok\n")
	t.Chdir(dir)
	store := cryptotest.StoreWithDefaultKey(t)

	code, _, stderr := runMigrateCmd(t, migrateEnv{
		decryptor: func(string) migrate.Decryptor { return &fakeMigrateDecryptor{} },
		store:     func() (*encryption.Store, error) { return store, nil },
	}, "migrate")
	if code != 0 {
		t.Fatalf("golock migrate exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "migrated 0 file(s)") {
		t.Errorf("migrate stderr = %q, want the no-change summary", stderr)
	}
}

// snapshotDir maps relative file names to their content (for
// byte-identity assertions).
func snapshotDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(filepath.Join(dir, p))
		if rerr != nil {
			return rerr
		}
		out[p] = string(data)
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", dir, err)
	}
	return out
}

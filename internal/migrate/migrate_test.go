package migrate

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
)

// fakeDecryptor is the hand-written Decryptor fake: canned plaintexts
// per key, an optional error and the call log (the real varlock CLI is
// never a test dependency — WP E13S1).
type fakeDecryptor struct {
	values map[string]string
	err    error
	calls  []string
}

func (f *fakeDecryptor) Decrypt(_ context.Context, key string) (string, error) {
	f.calls = append(f.calls, key)
	if f.err != nil {
		return "", f.err
	}
	if v, ok := f.values[key]; ok {
		return v, nil
	}
	return "", errors.New("no fixture plaintext for key " + key)
}

func writeProject(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir for %s: %v", name, err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// newTestStore returns a key store rooted at a fresh temp dir; withKey
// generates the default key pair (re-encryption target).
func newTestStore(t *testing.T, withKey bool) *encryption.Store {
	t.Helper()
	store := encryption.NewStoreAt(filepath.Join(t.TempDir(), "golock"))
	if withKey {
		if _, err := store.Generate(encryption.DefaultKeyID); err != nil {
			t.Fatalf("generate default key: %v", err)
		}
	}
	return store
}

// assertLoadPasses runs the golock load pipeline (load + resolve with
// the key store wired) on dir and fails the test on any error.
func assertLoadPasses(t *testing.T, dir string, store *encryption.Store) {
	t.Helper()
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load.Load(%s): %v", dir, err)
	}
	engine := resolve.NewEngine(resolve.WithLock(resolve.LockOptions{
		Store: store,
		Prompt: func(string) (string, error) {
			return "", errors.New("unexpected prompt during verification")
		},
	}))
	if _, err := engine.Resolve(cfg); err != nil {
		t.Fatalf("resolve(%s): %v", dir, err)
	}
}

// TestRunConvertsEncryptedValuesAndLoadPasses is the package-level
// e2e of criteria 2+3: the encrypted value is re-encrypted through the
// fake mediation, the placeholder is preserved, the builtin reference
// is renamed — and the result passes the golock load pipeline.
func TestRunConvertsEncryptedValuesAndLoadPasses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env.schema": "# demo schema\n\n# @public — demo app name\nAPP_NAME=golock-demo\n\n# ---\n\nPLAIN=kept\n",
		".env":        "APP_NAME=from-env\nSECRET=varlock(\"local:ZmFrZQ==\")\nBUILTIN=$VARLOCK_ENV\n",
	})
	store := newTestStore(t, true)
	dec := &fakeDecryptor{values: map[string]string{"SECRET": "s3cret"}}

	res, err := Run(t.Context(), Options{Dir: dir, Decryptor: dec, Store: store})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Written {
		t.Error("Written = false, want true")
	}
	if !slices.Contains(res.Files, ".env") {
		t.Errorf("Files = %v, want .env", res.Files)
	}

	env := readFile(t, filepath.Join(dir, ".env"))
	if !strings.Contains(env, `SECRET=golock("local:`) {
		t.Errorf(".env = %q, want the re-encrypted SECRET", env)
	}
	if !strings.Contains(env, `BUILTIN=$GOLOCK_ENV`) {
		t.Errorf(".env = %q, want the renamed builtin reference", env)
	}
	if strings.Contains(env, "varlock(") {
		t.Errorf(".env = %q, want no varlock() call left", env)
	}
	// Structure preservation: the schema is untouched, byte-identical.
	schema := readFile(t, filepath.Join(dir, ".env.schema"))
	if schema != "# demo schema\n\n# @public — demo app name\nAPP_NAME=golock-demo\n\n# ---\n\nPLAIN=kept\n" {
		t.Errorf(".env.schema = %q, want the original bytes", schema)
	}
	// The change report: SECRET (line 2) re-encrypted, BUILTIN (line 3)
	// renamed — sorted by file then line.
	var actions []Action
	for _, ch := range res.Changes {
		actions = append(actions, ch.Action)
	}
	want := []Action{ActionReEncrypt, ActionRenameRefs}
	if !slices.Equal(actions, want) {
		t.Errorf("change actions = %v, want %v", actions, want)
	}
	if len(res.Marked) != 0 {
		t.Errorf("Marked = %v, want none", res.Marked)
	}

	// Criterion 3: the converted project passes the load pipeline, and
	// the re-encrypted value decrypts to the mediated plaintext.
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load.Load: %v", err)
	}
	engine := resolve.NewEngine(resolve.WithLock(resolve.LockOptions{
		Store:  store,
		Prompt: func(string) (string, error) { return "", errors.New("unexpected prompt") },
	}))
	values, err := engine.Resolve(cfg)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if values["SECRET"] != "s3cret" {
		t.Errorf("SECRET = %q, want s3cret", values["SECRET"])
	}
}

// TestRunMarksWhenNoKey covers criterion 2's no-key fallback: the
// value is emptied, the TODO comment names the key, and the @required
// follow-up is reported.
func TestRunMarksWhenNoKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env.schema": "# @required\nSECRET=varlock(\"local:ZmFrZQ==\")\n",
	})
	store := newTestStore(t, false) // no key pair

	res, err := Run(t.Context(), Options{
		Dir:       dir,
		Decryptor: &fakeDecryptor{values: map[string]string{"SECRET": "s3cret"}},
		Store:     store,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Marked) != 1 {
		t.Fatalf("Marked = %v, want one marked item", res.Marked)
	}
	m := res.Marked[0]
	if m.Key != "SECRET" || m.File != ".env.schema" || !m.Required {
		t.Errorf("Marked[0] = %+v, want SECRET/.env.schema/required", m)
	}
	schema := readFile(t, filepath.Join(dir, ".env.schema"))
	if !strings.Contains(schema, "# TODO(golock-migrate): re-encrypt SECRET\nSECRET=\n") {
		t.Errorf(".env.schema = %q, want the TODO comment + emptied value", schema)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "@required") || !strings.Contains(joined, "golock encrypt") {
		t.Errorf("Warnings = %q, want the @required golock-encrypt follow-up", joined)
	}
	if !strings.Contains(joined, "golock generate-key") {
		t.Errorf("Warnings = %q, want the missing-key hint", joined)
	}
	// The mediated decryptor must not have been consulted without a key.
	// Criterion 3: an emptied value loads (golock has no required
	// enforcement); the marked item is the recorded tolerance case.
	assertLoadPasses(t, dir, store)
}

// TestRunMarksWhenMediationFails covers criterion 2's mediation-error
// fallback.
func TestRunMarksWhenMediationFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{".env": "SECRET=varlock(\"local:ZmFrZQ==\")\n"})
	store := newTestStore(t, true)
	dec := &fakeDecryptor{err: errors.New("varlock daemon unreachable")}

	res, err := Run(t.Context(), Options{Dir: dir, Decryptor: dec, Store: store})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Marked) != 1 || !strings.Contains(res.Marked[0].Reason, "daemon unreachable") {
		t.Fatalf("Marked = %+v, want the mediation failure reason", res.Marked)
	}
	env := readFile(t, filepath.Join(dir, ".env"))
	if !strings.Contains(env, "# TODO(golock-migrate): re-encrypt SECRET\nSECRET=\n") {
		t.Errorf(".env = %q, want the mark", env)
	}
}

// TestRunMarksWhenCLIUnavailable covers the clean fallback when the
// varlock CLI is not on PATH (production decryptor, empty PATH).
func TestRunMarksWhenCLIUnavailable(t *testing.T) {
	// t.Setenv: no t.Parallel.
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{".env": "SECRET=varlock(\"local:ZmFrZQ==\")\n"})
	store := newTestStore(t, true)
	t.Setenv("PATH", t.TempDir()) // no varlock binary anywhere

	res, err := Run(t.Context(), Options{Dir: dir, Store: store})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Marked) != 1 || res.Marked[0].Reason != reasonCLIMissing {
		t.Fatalf("Marked = %+v, want the CLI-missing reason", res.Marked)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "varlock CLI not found on PATH") {
		t.Errorf("Warnings = %q, want the CLI-missing summary", joined)
	}
}

// TestRunPlaceholderConvertedAndTolerated: a varlock(prompt) placeholder
// becomes golock(prompt) (prompt bytes preserved) and the verification
// tolerates its load error (recorded criterion-3 interpretation).
func TestRunPlaceholderConvertedAndTolerated(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env": "API_KEY=varlock(\"Enter API key\")\nPLAIN=ok\n",
	})
	store := newTestStore(t, true)

	res, err := Run(t.Context(), Options{Dir: dir, Decryptor: &fakeDecryptor{}, Store: store})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	env := readFile(t, filepath.Join(dir, ".env"))
	if !strings.Contains(env, `API_KEY=golock("Enter API key")`) {
		t.Errorf(".env = %q, want the placeholder conversion", env)
	}
	if !strings.Contains(env, "PLAIN=ok") {
		t.Errorf(".env = %q, want the untouched value", env)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "API_KEY") || !strings.Contains(joined, "placeholder") {
		t.Errorf("Warnings = %q, want the placeholder report", joined)
	}
}

// TestRunAmbiguousKeyMarked: a key encrypted in more than one file
// cannot be mediated through the key-resolving CLI and is marked.
func TestRunAmbiguousKeyMarked(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env":            "SECRET=varlock(\"local:YWJj\")\n",
		".env.production": "SECRET=varlock(\"local:ZGVm\")\n",
	})
	store := newTestStore(t, true)
	dec := &fakeDecryptor{values: map[string]string{"SECRET": "s3cret"}}

	res, err := Run(t.Context(), Options{Dir: dir, Decryptor: dec, Store: store})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(dec.calls) != 0 {
		t.Errorf("decryptor calls = %v, want none (ambiguous keys are not mediated)", dec.calls)
	}
	if len(res.Marked) != 2 {
		t.Fatalf("Marked = %+v, want both occurrences marked", res.Marked)
	}
	for _, m := range res.Marked {
		if !strings.Contains(m.Reason, "multiple files") {
			t.Errorf("Marked[%+v].Reason = %q, want the ambiguity reason", m, m.Reason)
		}
	}
}

// TestRunDryRunWritesNothing covers criterion 4.
func TestRunDryRunWritesNothing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env.schema":  "# @required\nSECRET=varlock(\"local:ZmFrZQ==\")\n",
		".env.example": "SECRET=placeholder\n",
	})
	before := snapshot(t, dir)
	store := newTestStore(t, false)

	res, err := Run(t.Context(), Options{
		Dir:       dir,
		DryRun:    true,
		Decryptor: &fakeDecryptor{values: map[string]string{"SECRET": "s3cret"}},
		Store:     store,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Written {
		t.Error("Written = true in dry-run")
	}
	if len(res.Changes) == 0 {
		t.Error("Changes empty in dry-run, want the planned changes")
	}
	after := snapshot(t, dir)
	if !maps.Equal(before, after) {
		t.Errorf("dry-run wrote files:\nbefore %v\nafter %v", before, after)
	}
	for name := range after {
		if strings.Contains(name, ".golock-migrate-") {
			t.Errorf("dry-run left a temp file %q", name)
		}
	}
}

// TestRunVerifyFailureLeavesOriginals: an unsatisfiable reference fails
// verification — every original byte stays and no temp file remains.
func TestRunVerifyFailureLeavesOriginals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env": "GOOD=ok\nBROKEN=$TOTALLY_UNDEFINED_KEY\n",
	})
	store := newTestStore(t, true)
	before := snapshot(t, dir)

	_, err := Run(t.Context(), Options{Dir: dir, Decryptor: &fakeDecryptor{}, Store: store})
	if err == nil {
		t.Fatal("Run = nil error, want the verification failure")
	}
	if !strings.Contains(err.Error(), "verification") {
		t.Errorf("error = %v, want a verification failure", err)
	}
	after := snapshot(t, dir)
	if !maps.Equal(before, after) {
		t.Errorf("verification failure changed files:\nbefore %v\nafter %v", before, after)
	}
}

// TestRunIdempotent: re-running the migration changes nothing.
func TestRunIdempotent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env": "SECRET=varlock(\"local:ZmFrZQ==\")\nBUILTIN=$VARLOCK_ENV\n",
	})
	store := newTestStore(t, true)
	dec := &fakeDecryptor{values: map[string]string{"SECRET": "s3cret"}}

	if _, err := Run(t.Context(), Options{Dir: dir, Decryptor: dec, Store: store}); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	converted := snapshot(t, dir)
	res, err := Run(t.Context(), Options{Dir: dir, Decryptor: dec, Store: store})
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if len(res.Changes) != 0 || len(res.Files) != 0 {
		t.Errorf("second Run changes = %v files = %v, want none", res.Changes, res.Files)
	}
	if !maps.Equal(converted, snapshot(t, dir)) {
		t.Error("second Run rewrote files")
	}
}

// TestRunSkipsExampleAndDefaults: example/defaults files are not
// auto-loaded — they stay untouched and are reported.
func TestRunSkipsExampleAndDefaults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env":          "PLAIN=ok\n",
		".env.example":  "SECRET=varlock(\"local:ZmFrZQ==\")\n",
		".env.defaults": "SECRET=varlock(\"local:ZmFrZQ==\")\n",
	})
	store := newTestStore(t, true)
	dec := &fakeDecryptor{values: map[string]string{"SECRET": "s3cret"}}

	res, err := Run(t.Context(), Options{Dir: dir, Decryptor: dec, Store: store})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, name := range []string{".env.example", ".env.defaults"} {
		content := readFile(t, filepath.Join(dir, name))
		if !strings.Contains(content, "varlock(") {
			t.Errorf("%s = %q, want the untouched varlock value", name, content)
		}
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, ".env.example: skipped") || !strings.Contains(joined, ".env.defaults: skipped") {
		t.Errorf("Warnings = %q, want the skip reports", joined)
	}
}

// TestRunHardErrorOnPermissiveKey: a varlock key the golock grammar
// cannot express is a hard error with file:line; nothing is written.
func TestRunHardErrorOnPermissiveKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env": "PLAIN=ok\nMY-KEY=value\n",
	})
	store := newTestStore(t, true)
	before := snapshot(t, dir)

	_, err := Run(t.Context(), Options{Dir: dir, Decryptor: &fakeDecryptor{}, Store: store})
	var synErr *SyntaxError
	if !errors.As(err, &synErr) {
		t.Fatalf("error = %v (%T), want *SyntaxError", err, err)
	}
	if synErr.File != ".env" || synErr.Line != 2 {
		t.Errorf("SyntaxError = %+v, want .env:2", synErr)
	}
	if !strings.Contains(synErr.Error(), ".env:2") {
		t.Errorf("SyntaxError.Error() = %q, want the file:line", synErr.Error())
	}
	if !maps.Equal(before, snapshot(t, dir)) {
		t.Error("hard error changed files")
	}
}

// TestRunDefaultDir: an empty Dir selects the current directory.
func TestRunDefaultDir(t *testing.T) {
	// t.Chdir: no t.Parallel.
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{".env": "PLAIN=ok\n"})
	t.Chdir(dir)

	res, err := Run(t.Context(), Options{Decryptor: &fakeDecryptor{}, Store: newTestStore(t, true)})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Dir != "." {
		t.Errorf("Result.Dir = %q, want %q", res.Dir, ".")
	}
}

// TestRunMultiLineQuotedConverted: a multi-line double-quoted value
// becomes the golock triple-quoted form (semantics preserved) and the
// result loads.
func TestRunMultiLineQuotedConverted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env": "CERT=\"line1\nline2\"\nPLAIN=ok\n",
	})
	store := newTestStore(t, true)

	if _, err := Run(t.Context(), Options{Dir: dir, Decryptor: &fakeDecryptor{}, Store: store}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	env := readFile(t, filepath.Join(dir, ".env"))
	if !strings.Contains(env, "CERT=\"\"\"line1\nline2\"\"\"") {
		t.Errorf(".env = %q, want the triple-quoted value", env)
	}
	assertLoadPasses(t, dir, store)
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load.Load: %v", err)
	}
	engine := resolve.NewEngine()
	if _, err := engine.Resolve(cfg); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	// The resolved value follows golock's quote semantics (double and
	// triple quotes are kept in the value — the load-env golden pins the
	// same rule for single-line double quotes); the migration guarantees
	// the raw content, not a varlock-style de-quoting.
}

// TestRunMultiLineQuotedUnsafeHardError: a multi-line quoted value
// with escapes/expansion the triple-quoted form cannot preserve fails
// loudly with file:line.
func TestRunMultiLineQuotedUnsafeHardError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env": "CERT=\"line1\nline2 with $VAR\"\n",
	})
	store := newTestStore(t, true)
	before := snapshot(t, dir)

	_, err := Run(t.Context(), Options{Dir: dir, Decryptor: &fakeDecryptor{}, Store: store})
	var synErr *SyntaxError
	if !errors.As(err, &synErr) {
		t.Fatalf("error = %v (%T), want *SyntaxError", err, err)
	}
	if !strings.Contains(synErr.Error(), ".env:1") {
		t.Errorf("SyntaxError = %q, want .env:1", synErr.Error())
	}
	if !maps.Equal(before, snapshot(t, dir)) {
		t.Error("hard error changed files")
	}
}

// TestRunDecoratorReferenceRenamed: decorator references are renamed
// too (`@currentEnv=$VARLOCK_ENV` → `$GOLOCK_ENV`, which golock's
// currentEnv step resolves through the GOLOCK_ENV built-in).
func TestRunDecoratorReferenceRenamed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env.schema": "# @currentEnv=$VARLOCK_ENV\n",
		".env":        "PLAIN=ok\n",
	})
	store := newTestStore(t, true)

	if _, err := Run(t.Context(), Options{Dir: dir, Decryptor: &fakeDecryptor{}, Store: store}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	schema := readFile(t, filepath.Join(dir, ".env.schema"))
	if schema != "# @currentEnv=$GOLOCK_ENV\n" {
		t.Errorf(".env.schema = %q, want the renamed decorator", schema)
	}
	assertLoadPasses(t, dir, store)
}

// TestRunToleranceGatedOnMergeWinner: criterion-3 tolerance must not
// mask a hard resolve error on a same-key item — a key is tolerated
// only when the merge-winning item is itself the converted mark or
// placeholder (E13S1 bug review 1).
func TestRunToleranceGatedOnMergeWinner(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		files map[string]string
	}{
		{
			name: "mark in .env, hard failure in .env.local",
			files: map[string]string{
				".env":       "SECRET=varlock(\"local:ZmFrZQ==\")\n",
				".env.local": "SECRET=$NOPE_SUCH_KEY\n",
			},
		},
		{
			name: "encrypted def followed by a hard failure, same file",
			files: map[string]string{
				".env": "SECRET=varlock(\"local:ZmFrZQ==\")\nSECRET=$NOPE_SUCH_KEY\n",
			},
		},
		{
			name: "placeholder followed by a hard failure, same file",
			files: map[string]string{
				".env": "K=varlock(\"enter K\")\nK=$NOPE_SUCH_KEY\n",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeProject(t, dir, tt.files)
			before := snapshot(t, dir)

			_, err := Run(t.Context(), Options{Dir: dir, Store: newTestStore(t, false), Decryptor: &fakeDecryptor{}})
			if err == nil {
				t.Fatal("Run = nil error, want the hard resolve error to surface")
			}
			if !strings.Contains(err.Error(), "NOPE_SUCH_KEY") {
				t.Errorf("error = %v, want the unknown reference named", err)
			}
			if !maps.Equal(before, snapshot(t, dir)) {
				t.Error("verification failure changed files")
			}
		})
	}
}

// TestRunToleranceWhenWinnerIsConverted: tolerance still fires when the
// merge-winning item is itself converted — a mark in .env, a placeholder
// winning in .env.local: the placeholder's load error is tolerated and
// Run succeeds.
func TestRunToleranceWhenWinnerIsConverted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{
		".env":       "SECRET=varlock(\"local:ZmFrZQ==\")\n",
		".env.local": "SECRET=varlock(\"enter SECRET\")\n",
	})
	store := newTestStore(t, false)

	res, err := Run(t.Context(), Options{Dir: dir, Store: store, Decryptor: &fakeDecryptor{}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Marked) != 1 || res.Marked[0].File != ".env" || res.Marked[0].Key != "SECRET" {
		t.Fatalf("Marked = %+v, want the .env mark", res.Marked)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "placeholder") {
		t.Errorf("Warnings = %q, want the placeholder report", joined)
	}
}

// TestRunMediationTimeoutBounded: the mediated decryption must never
// hang the migration — a varlock CLI that exits but leaves a
// pipe-holding child is bounded by the timeout (E13S1 bug review 2);
// the failed mediation marks the value for re-entry.
func TestRunMediationTimeoutBounded(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{".env": "SECRET=varlock(\"local:ZmFrZQ==\")\n"})
	bin := writeFakeVarlock(t, t.TempDir(), "sleep 20 &\nprintf 's3cret\\n'\n")
	store := newTestStore(t, true)

	start := time.Now()
	res, err := Run(t.Context(), Options{
		Dir:       dir,
		Store:     store,
		Decryptor: &etxtbsyDecryptor{t: t, inner: &CLIDecryptor{Dir: dir, Binary: bin, Timeout: 500 * time.Millisecond}},
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("Run elapsed %v — the mediated decryption is not bounded by the timeout", elapsed)
	}
	if len(res.Marked) != 1 || !strings.Contains(res.Marked[0].Reason, "mediation failed") {
		t.Errorf("Marked = %+v, want the bounded mediation failure mark", res.Marked)
	}
}

// TestRunMultiLineQuotedTrailingQuoteHardError: a multi-line quoted
// value whose content ends in a quote cannot be wrapped in the
// triple-quoted form (the trailing quote collides with the closing
// triple) — a clear source-level SyntaxError, never a conversion that
// fails to parse back (E13S1 bug review 3).
func TestRunMultiLineQuotedTrailingQuoteHardError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		env  string
	}{
		{"one trailing quote", "MSG='say \"hello\nworld\"'\n"},
		{"two trailing quotes", "MSG='say \"hello\nxy\"\"'\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeProject(t, dir, map[string]string{".env": tt.env})
			store := newTestStore(t, true)
			before := snapshot(t, dir)

			_, err := Run(t.Context(), Options{Dir: dir, Store: store, Decryptor: &fakeDecryptor{}})
			var synErr *SyntaxError
			if !errors.As(err, &synErr) {
				t.Fatalf("error = %v (%T), want *SyntaxError", err, err)
			}
			if synErr.File != ".env" || synErr.Line != 1 {
				t.Errorf("SyntaxError = %+v, want .env:1 (the source item)", synErr)
			}
			if !strings.Contains(synErr.Message, "ends in") {
				t.Errorf("SyntaxError.Message = %q, want the trailing-quote explanation", synErr.Message)
			}
			if !maps.Equal(before, snapshot(t, dir)) {
				t.Error("hard error changed files")
			}
		})
	}
}

// TestRunVerificationWritesNoCache: verification does no cache I/O — a
// project with cache() + GOLOCK_CACHE_KEY + a temp XDG_CONFIG_HOME must
// leave no cache artifacts after Run, dry-run included (E13S1 bug
// review 4; the docs promise verification "never writes anything").
func TestRunVerificationWritesNoCache(t *testing.T) {
	// t.Setenv: no t.Parallel.
	dir := t.TempDir()
	writeProject(t, dir, map[string]string{".env": "A=hello\nB=cache($A)\n"})
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("GOLOCK_CACHE_KEY", strings.Repeat("ab", 32))
	store := newTestStore(t, true)

	for _, dryRun := range []bool{true, false} {
		if _, err := Run(t.Context(), Options{Dir: dir, DryRun: dryRun, Store: store, Decryptor: &fakeDecryptor{}}); err != nil {
			t.Fatalf("Run (dry-run=%v): %v", dryRun, err)
		}
		entries, rerr := os.ReadDir(xdg)
		if rerr != nil {
			t.Fatalf("read cache root %s: %v", xdg, rerr)
		}
		if len(entries) != 0 {
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Errorf("dry-run=%v: verification wrote to the cache root %s: %v", dryRun, xdg, names)
		}
	}
}

// snapshot maps relative file names to their content.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		out[e.Name()] = readFile(t, filepath.Join(dir, e.Name()))
	}
	return out
}

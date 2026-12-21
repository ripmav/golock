package resolve

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/load"
)

// base64Std encodes an envelope for .env storage (the text encoding
// deferred to E5S3 by E5S1).
func base64Std(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// testLock builds a key store with a generated key pair in a temp dir
// and returns it together with the store dir.
func testLock(t *testing.T) (*encryption.Store, string) {
	t.Helper()
	dir := t.TempDir()
	store := encryption.NewStoreAt(dir)
	if _, err := store.Generate(DefaultKeyID); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return store, dir
}

// encryptValue encrypts plaintext for the store's default key and
// returns the golock("local:<base64>") raw value.
func encryptValue(t *testing.T, store *encryption.Store, plaintext string) string {
	t.Helper()
	kp, err := store.Load(DefaultKeyID)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	envelope, err := encryption.Encrypt(kp.Public, []byte(plaintext))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return `golock("local:` + base64Std(envelope) + `")`
}

// writeEnvFile writes content to <dir>/.env and returns the path.
func writeEnvFile(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	return path
}

// fixedPrompter returns a prompter that yields the given answers in
// order; extra calls fail the test.
func fixedPrompter(t *testing.T, answers ...string) PromptFunc {
	t.Helper()
	i := 0
	return func(prompt string) (string, error) {
		if i >= len(answers) {
			t.Fatalf("unexpected prompt %q", prompt)
		}
		a := answers[i]
		i++
		return a, nil
	}
}

func TestGolockDecryptRoundTrip(t *testing.T) {
	store, dir := testLock(t)
	raw := encryptValue(t, store, "s3cret")
	path := writeEnvFile(t, dir, "API_KEY="+raw+"\n")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	// A decrypt-only run: the prompter must never fire.
	eng := newTestEngine(nil, WithLock(LockOptions{
		Store:  store,
		Prompt: func(string) (string, error) { t.Fatal("prompt must not fire on decrypt"); return "", nil },
	}))
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res["API_KEY"] != "s3cret" {
		t.Errorf("resolved %q, want %q", res["API_KEY"], "s3cret")
	}
	// Decrypt never writes back: the file is byte-identical.
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("decrypt modified the file:\nbefore %q\nafter  %q", before, after)
	}
}

func TestGolockPromptWriteBackRoundTrip(t *testing.T) {
	store, dir := testLock(t)
	content := "# secrets\n# @sensitive\nAPI_KEY=golock(\"Enter the API key\") # trailing\n"
	path := writeEnvFile(t, dir, content)

	eng := newTestEngine(nil, WithLock(LockOptions{Store: store, Prompt: fixedPrompter(t, "s3cret")}))
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res["API_KEY"] != "s3cret" {
		t.Fatalf("resolved %q, want %q", res["API_KEY"], "s3cret")
	}

	// Write-back: the value region is replaced; decorators, header and
	// post-comment survive (Updater-Semantik).
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	got := string(after)
	if !strings.HasPrefix(got, "# secrets\n# @sensitive\n") {
		t.Errorf("header/decorator comment lost: %q", got)
	}
	if !strings.Contains(got, `API_KEY=golock("local:`) {
		t.Errorf("value not written back: %q", got)
	}
	if !strings.HasSuffix(strings.TrimRight(got, "\n"), " # trailing") {
		t.Errorf("post-comment lost: %q", got)
	}
	if !strings.Contains(got, "\n") || strings.Count(got, "\n") != 3 {
		t.Errorf("line structure changed: %q", got)
	}
	// No temp file left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}

	// Round-Trip: a fresh engine (decrypt path, no prompter) reads the
	// written-back value.
	eng2 := newTestEngine(nil, WithLock(LockOptions{
		Store:  store,
		Prompt: func(string) (string, error) { t.Fatal("prompt must not fire on re-resolve"); return "", nil },
	}))
	cfg2, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	res2, err := eng2.Resolve(cfg2)
	if err != nil {
		t.Fatalf("re-resolve: %v", err)
	}
	if res2["API_KEY"] != "s3cret" {
		t.Errorf("round-trip resolved %q, want %q", res2["API_KEY"], "s3cret")
	}
}

func TestGolockPromptCancelNoWriteBack(t *testing.T) {
	store, dir := testLock(t)
	content := "API_KEY=golock(\"Enter the API key\")\n"
	path := writeEnvFile(t, dir, content)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	eng := newTestEngine(nil, WithLock(LockOptions{
		Store: store,
		Prompt: func(string) (string, error) {
			return "", ErrPromptCancelled
		},
	}))
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	_, err = eng.Resolve(cfg)
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if !errors.Is(err, ErrPromptCancelled) {
		t.Errorf("error does not wrap ErrPromptCancelled: %v", err)
	}
	// Clean abort: the file is byte-identical, no temp file.
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("cancelled prompt still wrote back:\nbefore %q\nafter  %q", before, after)
	}
	assertNoTempFiles(t, dir)
}

func TestGolockBatchAbortKeepsAllFiles(t *testing.T) {
	store, dir := testLock(t)
	// Item A prompts fine; item B (sorted BEFORE A? no — "AAA" sorts
	// before "ZZZ") fails to decrypt. Resolution is deterministic
	// (sorted keys), so AAA fails first and ZZZ's prompt never fires;
	// in the second config ZZZ prompts and AAA (later) fails, proving
	// an earlier scheduled write-back is dropped when the batch aborts.
	bad := `golock("local:!!!not-base64!!!")`

	t.Run("later item fails after earlier prompt", func(t *testing.T) {
		content := "AAA=golock(\"first\")\nZZZ=" + bad + "\n"
		path := writeEnvFile(t, dir, content)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		prompted := false
		eng := newTestEngine(nil, WithLock(LockOptions{
			Store: store,
			Prompt: func(string) (string, error) {
				prompted = true
				return "value", nil
			},
		}))
		cfg, err := load.Load(dir, load.LoadOptions{})
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		_, err = eng.Resolve(cfg)
		if err == nil {
			t.Fatal("expected decrypt error for the bad envelope")
		}
		if !prompted {
			t.Error("earlier item's prompt never fired (AAA sorts before ZZZ)")
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("aborted batch still wrote back:\nbefore %q\nafter  %q", before, after)
		}
		assertNoTempFiles(t, dir)
	})

	t.Run("cancelled second prompt drops first write-back", func(t *testing.T) {
		content := "AAA=golock(\"first\")\nZZZ=golock(\"second\")\n"
		path := writeEnvFile(t, dir, content)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		n := 0
		eng := newTestEngine(nil, WithLock(LockOptions{
			Store: store,
			Prompt: func(string) (string, error) {
				n++
				if n == 1 {
					return "value", nil
				}
				return "", ErrPromptCancelled
			},
		}))
		cfg, err := load.Load(dir, load.LoadOptions{})
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		_, err = eng.Resolve(cfg)
		if !errors.Is(err, ErrPromptCancelled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("cancellation wrote back partially:\nbefore %q\nafter  %q", before, after)
		}
		assertNoTempFiles(t, dir)
	})
}

func TestGolockMultipleItemsOneFile(t *testing.T) {
	store, dir := testLock(t)
	content := "# one\nA=golock(\"prompt A\")\n# two\nB=golock(\"prompt B\")\n"
	path := writeEnvFile(t, dir, content)

	eng := newTestEngine(nil, WithLock(LockOptions{Store: store, Prompt: fixedPrompter(t, "va", "vb")}))
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res["A"] != "va" || res["B"] != "vb" {
		t.Fatalf("resolved %q/%q, want va/vb", res["A"], res["B"])
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	got := string(after)
	if strings.Count(got, `golock("local:`) != 2 {
		t.Errorf("expected two written-back values: %q", got)
	}
	if !strings.Contains(got, "# one\nA=") || !strings.Contains(got, "\n# two\nB=") {
		t.Errorf("comments/structure lost: %q", got)
	}
}

func TestGolockArgumentValidation(t *testing.T) {
	store, _ := testLock(t)
	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{"no args", `golock()`, "exactly one argument"},
		{"two args", `golock("a", "b")`, "exactly one argument"},
		{"non-literal arg", "golock($HOME)", "literal string"},
		{"empty prompt", `golock("")`, "empty prompt"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eng := newTestEngine(nil, WithLock(LockOptions{
				Store:  store,
				Prompt: fixedPrompter(t), // must never fire
			}))
			_, err := eng.Resolve(newConfig(map[string]string{"K": tt.raw}))
			if err == nil {
				t.Fatalf("expected error for %s", tt.raw)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestGolockWithoutWithLockUnregistered(t *testing.T) {
	// Base engines keep the base registry: golock() is not registered.
	_, err := newTestEngine(nil).Resolve(newConfig(map[string]string{"K": `golock("x")`}))
	if err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Errorf("expected not-registered error, got %v", err)
	}
}

func TestGolockMissingStore(t *testing.T) {
	eng := newTestEngine(nil, WithLock(LockOptions{
		Prompt: fixedPrompter(t),
	}))
	_, err := eng.Resolve(newConfig(map[string]string{"K": `golock("local:AAAA")`}))
	if err == nil || !strings.Contains(err.Error(), "no key store") {
		t.Errorf("expected missing-store error, got %v", err)
	}
}

func TestGolockWrongKeyFailsDecrypt(t *testing.T) {
	store, _ := testLock(t)
	other := encryption.NewStoreAt(t.TempDir())
	otherKP, err := other.Generate(DefaultKeyID)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	envelope, err := encryption.Encrypt(otherKP.Public, []byte("s3cret"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	raw := `golock("local:` + base64Std(envelope) + `")`

	eng := newTestEngine(nil, WithLock(LockOptions{Store: store, Prompt: fixedPrompter(t)}))
	_, err = eng.Resolve(newConfig(map[string]string{"K": raw}))
	if !errors.Is(err, encryption.ErrDecrypt) {
		t.Errorf("expected ErrDecrypt, got %v", err)
	}
}

func TestGolockSingleQuotedAndUnquoted(t *testing.T) {
	// Single quotes are stripped by Expand; unquoted values arrive
	// bare — both must decrypt like the double-quoted form.
	store, _ := testLock(t)
	kp, err := store.Load(DefaultKeyID)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	envelope, err := encryption.Encrypt(kp.Public, []byte("v"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	b64 := base64Std(envelope)
	for _, raw := range []string{
		`golock('local:` + b64 + `')`,
		`golock(local:` + b64 + `)`,
	} {
		eng := newTestEngine(nil, WithLock(LockOptions{Store: store, Prompt: fixedPrompter(t)}))
		res, err := eng.Resolve(newConfig(map[string]string{"K": raw}))
		if err != nil {
			t.Fatalf("resolve %s: %v", raw, err)
		}
		if res["K"] != "v" {
			t.Errorf("%s resolved %q, want %q", raw, res["K"], "v")
		}
	}
}

func TestStdinPrompter(t *testing.T) {
	t.Run("line input", func(t *testing.T) {
		var out bytes.Buffer
		p := StdinPrompter(strings.NewReader("s3cret\n"), &out)
		got, err := p("Enter key")
		if err != nil || got != "s3cret" {
			t.Fatalf("got %q, %v", got, err)
		}
		if out.String() != "Enter key: " {
			t.Errorf("prompt output %q", out.String())
		}
	})
	t.Run("crlf trimmed", func(t *testing.T) {
		p := StdinPrompter(strings.NewReader("s3cret\r\n"), io.Discard)
		got, err := p("k")
		if err != nil || got != "s3cret" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("eof without newline", func(t *testing.T) {
		p := StdinPrompter(strings.NewReader("s3cret"), io.Discard)
		got, err := p("k")
		if err != nil || got != "s3cret" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("empty input cancels", func(t *testing.T) {
		p := StdinPrompter(strings.NewReader("\n"), io.Discard)
		if _, err := p("k"); !errors.Is(err, ErrPromptCancelled) {
			t.Errorf("expected cancellation, got %v", err)
		}
	})
	t.Run("eof cancels", func(t *testing.T) {
		p := StdinPrompter(strings.NewReader(""), io.Discard)
		if _, err := p("k"); !errors.Is(err, ErrPromptCancelled) {
			t.Errorf("expected cancellation, got %v", err)
		}
	})
	t.Run("empty prompt rejected", func(t *testing.T) {
		p := StdinPrompter(strings.NewReader("x\n"), io.Discard)
		if _, err := p(""); err == nil {
			t.Error("expected empty-prompt error")
		}
	})
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

package commands

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/sensitivity"
)

// The crypto commands (WP E5S4) wrap the E5 building blocks for the
// user: encrypt (stdin/prompt or --file batch → E5S1 envelope with the
// E5S2 store's public key), reveal (decrypt sensitive values only) and
// lock (session invalidation — a documented no-op on the one-shot file
// backend). Ciphertext on stdout is base64 of the E5S1 envelope — the
// same text encoding the golock("local:<base64>") values use (E5S3),
// so stdout stays pipe- and terminal-safe.

// EncryptArgs are the flags of the encrypt command.
type EncryptArgs struct {
	// CacheFlags are the global cache flags (WP E9S1),
	// accepted by every command.
	CacheFlags
	// KeyID selects the key pair to encrypt for; empty selects the
	// default key id (encryption.DefaultKeyID, D9).
	KeyID string `name:"key" placeholder:"KEY-ID" help:"Key id to encrypt for. Defaults to golock-default. Conflicts with --file."`
	// File batch-encrypts the plaintext item values of one env-spec
	// file in place (sensitive values only, see runEncryptFile);
	// conflicts with --key (the batch always uses the default key).
	File string `name:"file" placeholder:"PATH" help:"Batch-encrypt the plaintext values of this file in place (default key; conflicts with --key)."`
}

// encryptEnv carries the injectable dependencies of the encrypt
// command (tests inject a pipe stdin, a fake TTY flag, a store factory
// and a canned prompter); zero values select the production defaults.
// detectHelper nil keeps the command file-backend-only — the zero value
// must never trigger host detection in tests (WP E14S1).
type encryptEnv struct {
	stdin        io.Reader
	isTTY        func(io.Reader) bool
	store        func() (*encryption.Store, error)
	prompt       resolve.PromptFunc
	detectHelper func() (encryption.HelperClient, string)
}

// NewEncryptCommand returns the encrypt command (WP E5S4): stdin (or
// an interactive prompt) → E5S1 envelope, printed as base64 on stdout;
// status lines go to stderr so stdout carries ciphertext only.
// --file batch-encrypts the sensitive plaintext values of one file in
// place; --key and --file together are an error. New values use the
// detected backend (E14S1): the hardware helper when present, else the
// file backend; a helper failure at runtime degrades to the file
// backend with a warning.
func NewEncryptCommand(stdout, stderr io.Writer) *cli.Command {
	return newEncryptCommand(stdout, stderr, encryptEnv{detectHelper: encryption.DetectHelper})
}

func newEncryptCommand(stdout, stderr io.Writer, env encryptEnv) *cli.Command {
	if env.stdin == nil {
		env.stdin = os.Stdin
	}
	if env.isTTY == nil {
		env.isTTY = isTTYReader
	}
	if env.store == nil {
		env.store = encryption.NewStore
	}
	if env.prompt == nil {
		env.prompt = resolve.StdinPrompter(env.stdin, stderr)
	}
	return &cli.Command{
		Name: "encrypt",
		Help: "Encrypt a value (stdin or prompt) or batch-encrypt a file's sensitive values in place.",
		Args: &EncryptArgs{},
		Run: func(args any) error {
			return runEncrypt(args.(*EncryptArgs), stdout, stderr, env)
		},
	}
}

func runEncrypt(ea *EncryptArgs, stdout, stderr io.Writer, env encryptEnv) error {
	if err := applyCacheFlags(&ea.CacheFlags, stderr, os.Getenv); err != nil {
		return err
	}
	if ea.KeyID != "" && ea.File != "" {
		return errors.New("encrypt: --key and --file cannot be combined (the file batch always uses the default key)")
	}
	if ea.File != "" {
		return runEncryptFile(ea, stderr, env)
	}

	// E14S1 backend selection: --key selects a file-backend key; a
	// detected hardware backend keys via the helper (fixed default key)
	// and cannot honor it — refuse loudly instead of silently switching
	// backends or encrypting for a key the user did not select.
	helper, helperPath := detectHelperForEnv(env)
	if ea.KeyID != "" && helper != nil {
		return fmt.Errorf("encrypt: --key selects a file-backend key, but the hardware backend is active "+
			"(helper keys live in the helper; key %q) — unset --key to use the hardware backend, "+
			"or remove the helper to use the file backend", encryption.HelperDefaultKeyID)
	}

	plaintext, err := encryptInput(env)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	if helper != nil {
		envelope, herr := encryption.NewHardwareBackend(helper).Encrypt(context.Background(), plaintext)
		if herr == nil {
			// stdout carries ONLY the ciphertext; the status line goes to stderr.
			_, _ = fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(envelope))
			_, _ = fmt.Fprintf(stderr, "encrypted %d byte(s) for key %q via the hardware backend", len(plaintext), encryption.HelperDefaultKeyID)
			if helperPath != "" {
				_, _ = fmt.Fprintf(stderr, " (%s)", helperPath)
			}
			_, _ = fmt.Fprintln(stderr)
			return nil
		}
		// Loud-once fallback: the helper is present but failed at runtime.
		_, _ = fmt.Fprintf(stderr, "warning: hardware backend failed (%v); falling back to the file backend\n", herr)
	}

	store, err := env.store()
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	keyID := ea.KeyID
	if keyID == "" {
		keyID = encryption.DefaultKeyID
	}
	kp, err := store.Load(keyID)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	envelope, err := encryption.Encrypt(kp.Public, plaintext)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	// stdout carries ONLY the ciphertext; the status line goes to stderr.
	_, _ = fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(envelope))
	_, _ = fmt.Fprintf(stderr, "encrypted %d byte(s) for key %q via the file backend\n", len(plaintext), keyID)
	return nil
}

// detectHelperForEnv runs the injectable detection seam; a nil seam
// (test zero value) keeps the file backend.
func detectHelperForEnv(env encryptEnv) (encryption.HelperClient, string) {
	if env.detectHelper == nil {
		return nil, ""
	}
	return env.detectHelper()
}

// encryptInput reads the plaintext to encrypt: piped stdin when it
// carries data, otherwise an interactive prompt on a terminal. A single
// trailing newline (LF or CRLF) is stripped from piped input
// (echo-style pipes); everything else is taken verbatim. Empty input
// on a non-terminal fails instead of hanging or encrypting nothing.
func encryptInput(env encryptEnv) ([]byte, error) {
	if env.isTTY(env.stdin) {
		value, err := env.prompt("Value to encrypt")
		if err != nil {
			if errors.Is(err, resolve.ErrPromptCancelled) {
				return nil, errors.New("no input (prompt cancelled)")
			}
			return nil, err
		}
		return []byte(value), nil
	}
	data, err := io.ReadAll(env.stdin)
	if err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	text := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if text == "" {
		return nil, errors.New("no input on stdin (pipe a value, or run on a terminal to be prompted)")
	}
	return []byte(text), nil
}

// runEncryptFile is the --file batch (WP E5S4): encrypt the SENSITIVE
// plaintext item values of one env-spec file in place, replacing each
// with golock("local:<base64>") (structure preserved, atomic write via
// resolve.ApplyValueEdits). New values use the detected backend (E14S1):
// the hardware helper when present, else the file backend; the first
// hardware failure degrades the remaining values to the file backend
// with a loud-once warning, and the batch status line reports the
// per-backend split. Items explicitly marked non-sensitive
// (@public / @sensitive=false) are skipped — encrypting them would
// contradict the E4S1 model (and reveal refuses encrypted non-sensitive
// values). Already-encrypted values, expression values, multi-line and
// empty values are skipped with a warning; the batch is idempotent.
func runEncryptFile(ea *EncryptArgs, stderr io.Writer, env encryptEnv) error {
	target := ea.File
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("encrypt: --file %q is a directory (a single file is required)", target)
	}

	cfg, err := load.Load(target, load.LoadOptions{})
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	for _, warning := range cfg.Warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}

	// Backend state (E14S1): the batch starts on the detected backend
	// and degrades to the file backend on the first hardware failure.
	helper, _ := detectHelperForEnv(env)
	hwActive := helper != nil
	var hwBackend *encryption.HardwareBackend
	if helper != nil {
		hwBackend = encryption.NewHardwareBackend(helper)
	}
	warnedHW := false
	hwCount, fileCount := 0, 0
	var kp *encryption.KeyPair
	fileKey := func() (*encryption.KeyPair, error) {
		if kp != nil {
			return kp, nil
		}
		// The batch always uses the default key (--key conflicts with
		// --file, checked by the caller); the store is loaded lazily so
		// an all-hardware batch never needs it.
		store, serr := env.store()
		if serr != nil {
			return nil, serr
		}
		kp, serr = store.Load(encryption.DefaultKeyID)
		if serr != nil {
			return nil, serr
		}
		return kp, nil
	}
	encryptOne := func(plaintext []byte) ([]byte, error) {
		if hwActive {
			envelope, herr := hwBackend.Encrypt(context.Background(), plaintext)
			if herr == nil {
				hwCount++
				return envelope, nil
			}
			if !warnedHW {
				_, _ = fmt.Fprintf(stderr, "warning: hardware backend failed (%v); falling back to the file backend\n", herr)
				warnedHW = true
			}
			hwActive = false
		}
		kpe, kerr := fileKey()
		if kerr != nil {
			return nil, kerr
		}
		envelope, ferr := encryption.Encrypt(kpe.Public, plaintext)
		if ferr != nil {
			return nil, ferr
		}
		fileCount++
		return envelope, nil
	}

	rep := sensitivity.Analyze(cfg, sensitivity.Model{})
	var edits []resolve.ValueEdit
	skipped := 0
	skip := func(key, reason string) {
		skipped++
		_, _ = fmt.Fprintf(stderr, "warning: key %q skipped (%s)\n", key, reason)
	}
	for _, key := range sortedItemKeys(cfg.Items) {
		item := cfg.Items[key]
		if filepath.Clean(item.Source) != filepath.Clean(target) {
			skip(key, fmt.Sprintf("item lives in %s (imported), not in the target file", item.Source))
			continue
		}
		if rep.Results[key].Public {
			skip(key, "explicitly non-sensitive (@public/@sensitive=false)")
			continue
		}
		raw := item.RawValue
		if strings.TrimSpace(raw) == "" {
			skip(key, "empty value")
			continue
		}
		if strings.Contains(raw, "\n") {
			skip(key, "multi-line value (in-place batch editing is line-oriented)")
			continue
		}
		ex, perr := envspec.ParseValueExpr(raw)
		if perr != nil {
			skip(key, "value does not parse as an env-spec expression")
			continue
		}
		if isEncryptedGolockValue(ex) {
			continue // already encrypted: idempotent re-runs stay quiet
		}
		if ex.Kind != envspec.ExprLiteral {
			skip(key, "expression value (only plain literals are encrypted)")
			continue
		}
		envelope, err := encryptOne([]byte(ex.Text))
		if err != nil {
			return fmt.Errorf("encrypt: item %q: %w", key, err)
		}
		edits = append(edits, resolve.ValueEdit{
			Key:      key,
			OldValue: raw,
			NewValue: resolve.GolockResolverName + `("` + resolve.LocalPrefix +
				base64.StdEncoding.EncodeToString(envelope) + `")`,
		})
	}

	if len(edits) == 0 {
		_, _ = fmt.Fprintf(stderr, "nothing to encrypt in %s (%d value(s) skipped)\n", target, skipped)
		return nil
	}
	if err := resolve.ApplyValueEdits(target, edits); err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	// Per-backend split: a mid-batch hardware failure degrades only the
	// values after it, so a single final-state label would misattribute
	// the earlier values, which sit under the helper key.
	var summary string
	switch {
	case hwCount > 0 && fileCount > 0:
		summary = fmt.Sprintf("%d via hardware backend (key %q); %d via file backend (key %q)",
			hwCount, encryption.HelperDefaultKeyID, fileCount, encryption.DefaultKeyID)
	case fileCount == 0:
		summary = fmt.Sprintf("key %q, hardware backend", encryption.HelperDefaultKeyID)
	default:
		summary = fmt.Sprintf("key %q, file backend", encryption.DefaultKeyID)
	}
	_, _ = fmt.Fprintf(stderr, "encrypted %d value(s) in %s (%s", len(edits), target, summary)
	if skipped > 0 {
		_, _ = fmt.Fprintf(stderr, "; %d skipped", skipped)
	}
	_, _ = fmt.Fprintln(stderr, ")")
	return nil
}

// isEncryptedGolockValue reports whether ex is a golock("local:…")
// call — the shape check of golockLocalEnvelope without payload
// decoding (the batch skips such values without validating them).
func isEncryptedGolockValue(ex envspec.Expr) bool {
	if ex.Kind != envspec.ExprCall || ex.Name != resolve.GolockResolverName || len(ex.Args) != 1 {
		return false
	}
	arg := ex.Args[0]
	if arg.Kind != envspec.ExprLiteral {
		return false
	}
	return strings.HasPrefix(stripOuterQuotes(arg.Text), resolve.LocalPrefix)
}

// golockLocalEnvelope extracts the binary E5S1 envelope of a
// golock("local:<base64>") raw value (WP E5S4; shared by reveal and
// the encrypt batch). ok is false when raw is not an encrypted golock()
// value; err reports a malformed local value (invalid base64).
func golockLocalEnvelope(raw string) (envelope []byte, ok bool, err error) {
	ex, perr := envspec.ParseValueExpr(raw)
	if perr != nil {
		// Unparseable: not a value this command can act on; broken
		// golock() calls surface at load/resolve time.
		return nil, false, nil
	}
	if ex.Kind != envspec.ExprCall || ex.Name != resolve.GolockResolverName || len(ex.Args) != 1 {
		return nil, false, nil
	}
	arg := ex.Args[0]
	if arg.Kind != envspec.ExprLiteral {
		return nil, false, nil
	}
	text := stripOuterQuotes(arg.Text)
	if !strings.HasPrefix(text, resolve.LocalPrefix) {
		return nil, false, nil // golock(<prompt>) placeholder: not encrypted
	}
	envelope, derr := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, resolve.LocalPrefix))
	if derr != nil {
		return nil, false, fmt.Errorf("golock() local value is not valid base64: %w", derr)
	}
	return envelope, true, nil
}

// stripOuterQuotes strips one layer of surrounding matching quotes
// (double quote or backtick) from a call-argument literal — the same
// normalization the golock() resolver applies to its arguments
// (resolve.unquoteOuter).
func stripOuterQuotes(text string) string {
	if len(text) >= 2 {
		if q := text[0]; (q == '"' || q == '`') && text[len(text)-1] == q {
			return text[1 : len(text)-1]
		}
	}
	return text
}

// isTTYReader reports whether r is a terminal-like character device —
// the same ModeCharDevice approximation as the run command's TTY
// detection (E4S3).
func isTTYReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

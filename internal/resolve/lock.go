// golock() value resolver (WP E5S3): decrypt-at-load and
// prompt → encrypt → write-back for values at rest in .env files.
//
// Value syntax (D9: the resolver is golock(), never varlock(); §6.4
// inspiration, clean-room per ADR 0002):
//
//	golock("local:<base64>")   encrypted value — decrypted at resolve
//	                           time (load) with the stored private key;
//	                           the file is never modified.
//	golock(<prompt>)           placeholder — the user is prompted (stdin),
//	                           the answer is encrypted (stored public key)
//	                           and written back into the item's source
//	                           file as golock("local:<base64>") (atomic
//	                           temp+rename); the plaintext value is
//	                           returned for this run.
//
// The envelope payload is the E5S1 binary envelope, base64-encoded
// because .env files are text (the text encoding was explicitly deferred
// to this story; E5S1 log).
//
// Write-back scheduling: placeholder resolutions do NOT touch the file
// during resolution; each pending replacement is collected on the Scope
// and committed after ALL items resolved successfully (Engine.Resolve),
// so a cancelled prompt or any later error leaves every source file
// byte-identical (no partial batch). Per file, all pending replacements
// are applied in ONE atomic write.
//
// The resolver is opt-in: engines built without WithLock do not register
// "golock" (base behavior unchanged; CLI wiring is E5S4).
//
// Backend dispatch (E14S1): "local:" envelopes carry a backend byte —
// file-backend envelopes (0x01) decrypt with the stored private key as
// before; hardware-backend envelopes (0x02, varlock native helper) go
// to the detected helper and never need the file store. A hardware value
// with no helper available fails loudly (ErrNoHardwareBackend); new values
// (prompt write-back, encrypt) use the detected backend, degrading to the
// file backend with a warning when the helper fails at runtime.
package resolve

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/envspec"
)

const (
	// GolockResolverName is the registry name of the golock() resolver
	// (D9: golock(), never varlock()).
	GolockResolverName = "golock"

	// DefaultKeyID is the key pair used when LockOptions.KeyID is empty
	// (same default as the generate-key CLI, E5S2).
	DefaultKeyID = "golock-default"

	// LocalPrefix marks an encrypted value inside golock(): the text
	// after it is the base64-encoded E5S1 envelope.
	LocalPrefix = "local:"
)

// ErrPromptCancelled reports a cancelled secret prompt: the user sent
// EOF or an empty line, or the injected prompter aborted. A cancelled
// prompt fails the resolution WITHOUT any write-back (the batch is
// aborted cleanly).
var ErrPromptCancelled = errors.New("resolve: prompt cancelled")

// PromptFunc asks the user for a plaintext value; prompt is the
// golock() argument. Returning an error aborts the resolution — no
// write-back is scheduled for the cancelled item; ErrPromptCancelled
// marks a user/EOF cancellation.
type PromptFunc func(prompt string) (string, error)

// StdinPrompter returns a PromptFunc that writes the prompt (plus ": ")
// to out and reads one line from in; trailing \r\n is trimmed, the
// value is otherwise taken verbatim. EOF without any input and empty
// input yield ErrPromptCancelled — an empty secret is treated as a
// cancellation because re-running the prompt is cheap, while a wrong
// empty value would be written back and encrypted.
func StdinPrompter(in io.Reader, out io.Writer) PromptFunc {
	return func(prompt string) (string, error) {
		if prompt == "" {
			return "", errors.New("resolve: golock(): empty prompt")
		}
		if _, err := fmt.Fprint(out, prompt, ": "); err != nil {
			return "", fmt.Errorf("resolve: golock(): write prompt: %w", err)
		}
		line, err := readLine(in)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", fmt.Errorf("%w: no input on stdin", ErrPromptCancelled)
			}
			return "", err
		}
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			return "", fmt.Errorf("%w: empty input", ErrPromptCancelled)
		}
		return line, nil
	}
}

// readLine reads one line (up to and including the first \n). EOF before
// any byte yields io.EOF; EOF after partial input returns the partial
// line (piped input without trailing newline works). Single-byte reads
// keep the reader unbuffered, so consecutive prompts on the same stdin
// do not lose buffered bytes.
func readLine(in io.Reader) (string, error) {
	var b []byte
	one := make([]byte, 1)
	for {
		n, err := in.Read(one)
		if n > 0 {
			if one[0] == '\n' {
				return string(b), nil
			}
			b = append(b, one[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(b) == 0 {
					return "", io.EOF
				}
				return string(b), nil
			}
			return "", err
		}
	}
}

// LockOptions configures the golock() resolver (WithLock).
type LockOptions struct {
	// Store is the key store holding the key pair (E5S2). Required for
	// file-backend values: a nil store makes every file-backend golock()
	// resolution fail (hardware-backend values work without one).
	Store *encryption.Store
	// KeyID selects the key pair; empty selects DefaultKeyID.
	KeyID string
	// Prompt reads the plaintext for placeholder values; nil selects
	// StdinPrompter(os.Stdin, os.Stderr) — the prompt goes to stderr so
	// machine-readable stdout stays clean.
	Prompt PromptFunc
	// Helper is the hardware helper client for hardware-backend values
	// (envelope backend 0x02, E14S1); nil means no hardware backend —
	// the composition root wires encryption.DetectHelper (per-process
	// auto-detection), tests inject hand-written fakes. The real helper
	// is never a test dependency (WP E14S1 acceptance 2). Hardware
	// values work without a file key store.
	Helper encryption.HelperClient
	// Warn reports non-fatal degradation — e.g. a hardware encrypt
	// failure that falls back to the file backend; nil discards.
	Warn func(format string, args ...any)
}

// Lock is the resolved golock() resolver configuration carried by the
// Engine (WithLock). A Lock is not safe for concurrent use (the key
// pair is cached on first use); one Engine serves sequential resolves.
type Lock struct {
	store  *encryption.Store
	keyID  string
	prompt PromptFunc
	warn   func(format string, args ...any)
	hw     *encryption.HardwareBackend // nil: no hardware backend wired (E14S1)
	kp     *encryption.KeyPair         // lazily loaded, cached
}

// WithLock enables the golock() resolver (E5S3): the engine registers
// GolockResolverName and decrypts/prompt-encrypts golock() values.
// Without this option the base registry is unchanged.
func WithLock(o LockOptions) Option {
	return func(e *Engine) {
		keyID := o.KeyID
		if keyID == "" {
			keyID = DefaultKeyID
		}
		prompt := o.Prompt
		if prompt == nil {
			prompt = StdinPrompter(os.Stdin, os.Stderr)
		}
		var hw *encryption.HardwareBackend
		if o.Helper != nil {
			hw = encryption.NewHardwareBackend(o.Helper)
		}
		e.lock = &Lock{store: o.Store, keyID: keyID, prompt: prompt, warn: o.Warn, hw: hw}
		e.registry[GolockResolverName] = golockResolver
	}
}

// keyPair loads (once) and returns the configured key pair.
func (l *Lock) keyPair() (*encryption.KeyPair, error) {
	if l.kp != nil {
		return l.kp, nil
	}
	if l.store == nil {
		return nil, errors.New("resolve: golock(): no key store configured")
	}
	kp, err := l.store.Load(l.keyID)
	if err != nil {
		return nil, fmt.Errorf("resolve: golock(): %w", err)
	}
	l.kp = kp
	return kp, nil
}

// golockResolver resolves one golock() call (see package comment):
// "local:<base64>" values are decrypted; any other literal is the
// prompt of the encrypt/write-back flow.
func golockResolver(s *Scope, ex envspec.Expr, _ int) (string, error) {
	lock := s.eng.lock
	if lock == nil {
		return "", fmt.Errorf("resolve: resolver %q is not configured (use WithLock)", GolockResolverName)
	}
	if len(ex.Args) != 1 {
		return "", fmt.Errorf("resolve: golock() takes exactly one argument (a %q value or a prompt), got %d", LocalPrefix, len(ex.Args))
	}
	arg := ex.Args[0]
	if arg.Kind != envspec.ExprLiteral {
		return "", errors.New(`resolve: golock() argument must be a literal string (quotes required for prompts with spaces)`)
	}
	text := unquoteOuter(arg.Text)
	if strings.HasPrefix(text, LocalPrefix) {
		return lock.decrypt(text)
	}
	return lock.promptEncryptWriteBack(s, text)
}

// decrypt decrypts a golock("local:<base64>") value (E14S1 dispatch):
// a clearly hardware-backend envelope (0x02) goes to the detected
// helper and never needs the file store — a hardware value with no
// helper fails loudly (ErrNoHardwareBackend), never with a file-key
// retry. Everything else keeps the historical file-backend path and its
// E5S3 error order (the missing store surfaces before envelope
// validation), so pre-E14S1 behavior is unchanged for 0x01 values.
func (l *Lock) decrypt(text string) (string, error) {
	envelope, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, LocalPrefix))
	if err != nil {
		return "", fmt.Errorf("resolve: golock(): envelope is not valid base64: %w", err)
	}
	if backend, berr := encryption.BackendOf(envelope); berr == nil && backend == encryption.BackendHardwareHelper {
		if l.hw == nil {
			return "", fmt.Errorf("resolve: golock(): %w", encryption.ErrNoHardwareBackend)
		}
		// The resolve engine has no context plumbing (the pre-E14S1
		// API); the helper client enforces its own per-call timeout.
		plaintext, derr := l.hw.Decrypt(context.Background(), envelope)
		if derr != nil {
			return "", fmt.Errorf("resolve: golock(): %w", derr)
		}
		return string(plaintext), nil
	}
	kp, err := l.keyPair()
	if err != nil {
		return "", err
	}
	plaintext, err := encryption.Decrypt(kp.Private, envelope)
	if err != nil {
		return "", fmt.Errorf("resolve: golock(): %w", err)
	}
	return string(plaintext), nil
}

// encryptValue encrypts for the detected backend (E14S1 auto-detection,
// wired at the composition root): the hardware helper when one is
// configured, else the file backend with the stored key. A hardware
// failure degrades to the file backend with a warning (loud-once, never
// fatal on the default path).
func (l *Lock) encryptValue(ctx context.Context, value []byte) ([]byte, error) {
	if l.hw != nil {
		envelope, err := l.hw.Encrypt(ctx, value)
		if err == nil {
			return envelope, nil
		}
		if l.warn != nil {
			l.warn("warning: hardware backend encrypt failed (%v); using the file backend", err)
		}
	}
	kp, err := l.keyPair()
	if err != nil {
		return nil, err
	}
	return encryption.Encrypt(kp.Public, value)
}

// promptEncryptWriteBack runs the placeholder flow: prompt (stdin) →
// encrypt (detected backend, E14S1) → schedule the write-back of
// golock("local:<base64>") into the item's source file (committed by
// Engine.Resolve only when the whole batch resolved). A cancelled or
// failed prompt returns an error and schedules NOTHING.
func (l *Lock) promptEncryptWriteBack(s *Scope, prompt string) (string, error) {
	if prompt == "" {
		return "", errors.New("resolve: golock(): empty prompt")
	}
	value, err := l.prompt(prompt)
	if err != nil {
		return "", fmt.Errorf("resolve: golock(%q): %w", prompt, err)
	}
	envelope, err := l.encryptValue(context.Background(), []byte(value))
	if err != nil {
		return "", fmt.Errorf("resolve: golock(): encrypt: %w", err)
	}
	newRaw := GolockResolverName + `("` + LocalPrefix +
		base64.StdEncoding.EncodeToString(envelope) + `")`
	if s.item == nil || s.item.Source == "" {
		return "", errors.New("resolve: golock(): write-back needs the item's source file (item has no Source)")
	}
	s.scheduleWriteBack(s.item.Source, s.item.Key, s.item.RawValue, newRaw)
	return value, nil
}

// unquoteOuter strips one layer of surrounding matching quotes (double
// quote or backtick) from a call-argument literal: Expand keeps double
// quotes/backticks verbatim inside call arguments while single-quoted
// sections arrive unquoted, so a prompt or local: value may reach the
// resolver quoted or unquoted; both normalize to the same text.
// Non-matching or single characters are kept verbatim.
func unquoteOuter(text string) string {
	if len(text) >= 2 {
		if q := text[0]; (q == '"' || q == '`') && text[len(text)-1] == q {
			return text[1 : len(text)-1]
		}
	}
	return text
}

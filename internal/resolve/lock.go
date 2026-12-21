// golock() value resolver (WP E5S3, Epic E5): decrypt-at-load and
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
// The envelope payload is the E5S1 binary envelope; .env files are
// text, so the envelope is base64 (standard alphabet) encoded — the
// text encoding was explicitly deferred to this story (E5S1 log).
//
// Write-back scheduling: placeholder resolutions do NOT touch the file
// during resolution. Each pending replacement is collected on the
// Scope and committed after ALL items resolved successfully (Engine.
// Resolve), so a cancelled prompt or any later resolution error leaves
// every source file byte-identical (no partial batch). Per file, all
// pending replacements are applied in ONE atomic write.
//
// The resolver is opt-in: engines built without WithLock do not
// register "golock" (base behavior unchanged; CLI wiring is E5S4).
package resolve

import (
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

	// DefaultKeyID is the key pair the resolver uses when LockOptions.
	// KeyID is empty (same default as the generate-key CLI, E5S2).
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
// golock() argument (the prompt text). Returning an error aborts the
// resolution — no write-back is scheduled for the cancelled item.
// ErrPromptCancelled marks a user/EOF cancellation.
type PromptFunc func(prompt string) (string, error)

// StdinPrompter returns a PromptFunc that writes the prompt (plus ": ")
// to out and reads one line from in. Trailing \r\n is trimmed; the
// value is otherwise taken verbatim. EOF without any input and empty
// input yield ErrPromptCancelled (an empty secret is treated as a
// cancellation — re-running the prompt is cheap, a wrong empty value
// would be written back and encrypted).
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

// readLine reads one line (up to and including the first \n). EOF
// before any byte yields io.EOF; EOF after partial input returns the
// partial line (piped input without trailing newline works). Single-
// byte reads keep the reader unbuffered, so consecutive prompts on the
// same stdin do not lose buffered bytes.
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
	// Store is the key store holding the key pair (E5S2). Required:
	// a nil store makes every golock() resolution fail.
	Store *encryption.Store
	// KeyID selects the key pair; empty selects DefaultKeyID.
	KeyID string
	// Prompt reads the plaintext for placeholder values; nil selects
	// StdinPrompter(os.Stdin, os.Stderr) (the prompt goes to stderr so
	// machine-readable stdout stays clean).
	Prompt PromptFunc
}

// Lock is the resolved golock() resolver configuration carried by the
// Engine (WithLock). A Lock is not safe for concurrent use (the key
// pair is cached on first use); one Engine serves sequential resolves.
type Lock struct {
	store  *encryption.Store
	keyID  string
	prompt PromptFunc
	kp     *encryption.KeyPair // lazily loaded, cached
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
		e.lock = &Lock{store: o.Store, keyID: keyID, prompt: prompt}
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

// decrypt decrypts a golock("local:<base64>") value with the stored
// private key (E5S1 envelope, E5S2 key store).
func (l *Lock) decrypt(text string) (string, error) {
	kp, err := l.keyPair()
	if err != nil {
		return "", err
	}
	envelope, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, LocalPrefix))
	if err != nil {
		return "", fmt.Errorf("resolve: golock(): envelope is not valid base64: %w", err)
	}
	plaintext, err := encryption.Decrypt(kp.Private, envelope)
	if err != nil {
		return "", fmt.Errorf("resolve: golock(): %w", err)
	}
	return string(plaintext), nil
}

// promptEncryptWriteBack runs the placeholder flow: prompt (stdin) →
// encrypt (stored public key) → schedule the write-back of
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
	kp, err := l.keyPair()
	if err != nil {
		return "", err
	}
	envelope, err := encryption.Encrypt(kp.Public, []byte(value))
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
// sections arrive unquoted. A prompt or local: value may therefore
// reach the resolver quoted or unquoted; both normalize to the same
// text. Non-matching or single characters are kept verbatim.
func unquoteOuter(text string) string {
	if len(text) >= 2 {
		if q := text[0]; (q == '"' || q == '`') && text[len(text)-1] == q {
			return text[1 : len(text)-1]
		}
	}
	return text
}

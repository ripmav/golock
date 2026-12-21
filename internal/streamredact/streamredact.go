// Package streamredact scrubs sensitive values out of child-process
// output streams (WP E4S3, functional analysis §6.2: per-stream redaction
// for `run` with pipe/redirect detection, chunk holdback, split
// warning and post-exit drain).
//
// Design:
//
//   - Per-stream policy (PolicyResolve): a TTY stream passes through
//     raw; a pipe/redirect stream is scrubbed. CLI flags override the
//     auto decision; the _GOLOCK_REDACT_STDOUT env var overrides the
//     auto decision for stdout (see Policy for the precedence chain).
//   - Chunk holdback: incoming bytes are buffered and flushed after
//     Holdback (default 100ms) so a secret split across two Write
//     chunks is matched as a whole. In addition, any buffered tail
//     that is a proper prefix of a registered secret is always held
//     back (Retention), so secrets straddling chunk boundaries or
//     timer flushes are still recognized.
//   - Split warning: when a drain (after the child exited) finds a
//     tail that is an incomplete secret prefix, the partial secret is
//     masked (fail-safe) and Warn reports the split — the secret was
//     truncated by the stream ending, so it could not be confirmed.
//   - Drain: after the child exits, the remaining buffered bytes are
//     flushed within DrainTimeout (default 2s); a timeout is an error.
//
// The replacement form (sensitivity.Mask ▒-mask vs *** ) is decided by
// the caller: NewWriter takes explicit Replacement pairs, and the run
// command supplies the §6.2 mask (E4S2 output-route decision).
package streamredact

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// Timing defaults (functional analysis §6.2).
const (
	// DefaultHoldback is the default chunk-holdback window: buffered
	// bytes are flushed after this delay so secrets across chunk
	// boundaries coalesce into one scrubbing pass.
	DefaultHoldback = 100 * time.Millisecond
	// DefaultDrainTimeout bounds the post-child-exit drain.
	DefaultDrainTimeout = 2 * time.Second
)

// Replacement maps one secret value to its replacement text. Pairs are
// matched exact-string, longest-first (the errs.Scrubber matching
// contract), so overlapping secrets cannot leave fragments behind.
type Replacement struct {
	// Secret is the value to remove from the stream.
	Secret string
	// Text replaces every occurrence of Secret.
	Text string
}

// Writer is an io.Writer that scrubs registered secrets out of the
// bytes written to it, with chunk holdback and post-exit drain. Create
// it via Redactor.NewWriter. A Writer is safe for concurrent use but
// in the run command each stream has exactly one writing goroutine
// (the exec copy goroutine) plus the drain after the child exited.
type Writer struct {
	mu     sync.Mutex
	w      io.Writer
	repls  []Replacement // longest-first, non-empty secrets
	hold   time.Duration
	drainT time.Duration
	warn   func(format string, args ...any)

	buf      []byte
	timer    *time.Timer
	firstErr error
}

// Redactor configures Writers for one run invocation.
type Redactor struct {
	// Replacements are the secret→text pairs (longest-first ordering
	// is normalized internally; empty secrets are dropped).
	Replacements []Replacement
	// Holdback overrides DefaultHoldback when non-zero.
	Holdback time.Duration
	// DrainTimeout overrides DefaultDrainTimeout when non-zero.
	DrainTimeout time.Duration
	// Warn receives split warnings; nil discards them.
	Warn func(format string, args ...any)
}

// NewWriter returns a Writer scrubbing r.Replacements into w.
func (r *Redactor) NewWriter(w io.Writer) *Writer {
	repls := normalizeReplacements(r.Replacements)
	hold := r.Holdback
	if hold <= 0 {
		hold = DefaultHoldback
	}
	drain := r.DrainTimeout
	if drain <= 0 {
		drain = DefaultDrainTimeout
	}
	return &Writer{
		w:      w,
		repls:  repls,
		hold:   hold,
		drainT: drain,
		warn:   r.Warn,
	}
}

// maxHoldbackLen is the longest tail Retention may hold: one byte
// shorter than the longest registered secret.
func (w *Writer) maxHoldbackLen() int {
	max := 0
	for _, repl := range w.repls {
		if len(repl.Secret) > max {
			max = len(repl.Secret)
		}
	}
	return max - 1
}

// Write buffers p and schedules a holdback flush; it reports len(p)
// once the bytes are accepted (io.Writer contract — the underlying
// write happens on the flush; its first error surfaces via Drain and
// from subsequent Write calls). With no registered secrets, Write is a
// direct pass-through (no buffering, no timer).
func (w *Writer) Write(p []byte) (int, error) {
	if len(w.repls) == 0 {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.firstErr != nil {
			return 0, w.firstErr
		}
		if _, err := w.w.Write(p); err != nil {
			w.firstErr = err
			return 0, err
		}
		return len(p), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.firstErr != nil {
		return 0, w.firstErr
	}
	w.buf = append(w.buf, p...)
	if w.timer == nil {
		w.timer = time.AfterFunc(w.hold, w.flushTimer)
	}
	return len(p), nil
}

// flushTimer is the holdback timer callback: it flushes the buffer
// (minus any retained secret-prefix tail) under the lock.
func (w *Writer) flushTimer() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.timer = nil
	w.flushLocked()
}

// flushLocked scrubs and writes buf[:keep] to the underlying writer,
// retaining the trailing secret-prefix tail (Retention) for the next
// chunk. Callers must hold w.mu.
func (w *Writer) flushLocked() {
	if len(w.buf) == 0 {
		return
	}
	keep := w.retentionLen()
	flushable := len(w.buf) - keep
	if flushable <= 0 {
		return // only a secret-prefix tail: hold for the next chunk
	}
	text := scrub(w.repls, string(w.buf[:flushable]))
	w.buf = append(w.buf[:0], w.buf[flushable:]...)
	if _, err := w.w.Write([]byte(text)); err != nil && w.firstErr == nil {
		w.firstErr = err
	}
}

// retentionLen returns how many trailing bytes of the buffer are a
// proper prefix of a registered secret (capped at one byte shorter
// than the longest secret). They cannot be decided yet and must not be
// written raw.
func (w *Writer) retentionLen() int {
	maxHold := w.maxHoldbackLen()
	if maxHold <= 0 {
		return 0
	}
	limit := min(maxHold, len(w.buf))
	for n := limit; n > 0; n-- {
		tail := string(w.buf[len(w.buf)-n:])
		for _, repl := range w.repls {
			if len(repl.Secret) > n && strings.HasPrefix(repl.Secret, tail) {
				return n
			}
		}
	}
	return 0
}

// Drain flushes everything still buffered after the child exited: the
// remaining bytes are scrubbed, a tail that is an incomplete secret
// prefix is masked (fail-safe) and reported via Warn (split warning).
// It waits at most DrainTimeout for the flush; a timeout is an error.
// Drain is idempotent.
func (w *Writer) Drain() error {
	if len(w.repls) == 0 {
		return nil
	}
	done := make(chan error, 1)
	go func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.timer != nil {
			w.timer.Stop()
			w.timer = nil
		}
		w.flushLocked()
		if len(w.buf) > 0 {
			// Residual tail: an incomplete secret prefix (flushLocked
			// holds it back). Mask it — the full secret never reaches
			// the output — and warn that the stream ended mid-secret.
			tail := string(w.buf)
			w.buf = w.buf[:0]
			text, masked := maskPartialTail(w.repls, tail)
			if !masked {
				// Unreachable via retention: keep the bytes rather than
				// silently dropping child output.
				text = tail
			} else {
				w.warnSplit(len(tail))
			}
			if _, err := w.w.Write([]byte(text)); err != nil && w.firstErr == nil {
				w.firstErr = err
			}
		}
		done <- w.firstErr
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(w.drainT):
		return fmt.Errorf("stream redaction: drain timed out after %s", w.drainT)
	}
}

// warnSplit reports a secret split by the stream end. The partial text
// is never included in the warning (it is secret material).
func (w *Writer) warnSplit(heldBytes int) {
	if w.warn == nil {
		return
	}
	w.warn("redaction: stream ended mid-secret (%d bytes held back); partial value masked", heldBytes)
}

// maskPartialTail replaces a residual tail (an incomplete secret
// prefix, see retentionLen) with the replacement text of the first
// registered secret it extends. Exact scrubbing cannot match it (the
// tail is shorter than every secret), and the tail can never contain a
// complete secret (every secret is longer than the tail). ok=false
// means no registered secret continues the tail — unreachable through
// the retention path, but the caller then keeps the bytes as-is.
func maskPartialTail(repls []Replacement, tail string) (string, bool) {
	for _, repl := range repls {
		if strings.HasPrefix(repl.Secret, tail) {
			return repl.Text, true
		}
	}
	return tail, false
}

// scrub replaces every occurrence of each secret in text with its
// replacement (exact-string, longest-first). It is the stream
// counterpart of the commands-package scrubMasked matching contract.
func scrub(repls []Replacement, text string) string {
	if len(repls) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		matched := ""
		for _, repl := range repls {
			if strings.HasPrefix(text[i:], repl.Secret) {
				matched = repl.Secret
				break // repls are longest-first
			}
		}
		if matched != "" {
			for _, repl := range repls {
				if repl.Secret == matched {
					b.WriteString(repl.Text)
					break
				}
			}
			i += len(matched)
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

// normalizeReplacements drops empty secrets and duplicates (first
// wins) and sorts longest-first (ties lexicographic), so matching is
// deterministic and overlap-safe.
func normalizeReplacements(in []Replacement) []Replacement {
	seen := make(map[string]struct{}, len(in))
	out := make([]Replacement, 0, len(in))
	for _, repl := range in {
		if repl.Secret == "" {
			continue
		}
		if _, dup := seen[repl.Secret]; dup {
			continue
		}
		seen[repl.Secret] = struct{}{}
		out = append(out, repl)
	}
	slices.SortStableFunc(out, func(a, b Replacement) int {
		if len(a.Secret) != len(b.Secret) {
			return len(b.Secret) - len(a.Secret)
		}
		return strings.Compare(a.Secret, b.Secret)
	})
	return out
}

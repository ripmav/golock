package streamredact

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// testReplacements is the standard secret set of the tests: one long
// secret ("hunter2secret") and one overlapping short prefix secret
// ("hun"), replaced by recognisable markers.
var testReplacements = []Replacement{
	{Secret: "hunter2secret", Text: "[LONG]"},
	{Secret: "hun", Text: "[SHORT]"},
}

func newTestWriter(w io.Writer, repls []Replacement, opts func(*Redactor)) *Writer {
	r := &Redactor{Replacements: repls}
	if opts != nil {
		opts(r)
	}
	return r.NewWriter(w)
}

func TestWriterHoldbackCoalescesAcrossChunks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		w := newTestWriter(&out, testReplacements, nil)
		if _, err := w.Write([]byte("hunter")); err != nil {
			t.Fatalf("write: %v", err)
		}
		// Inside the holdback window: nothing may reach the writer yet
		// (the split point is not a secret prefix, so only the timer
		// keeps the two chunks together).
		time.Sleep(DefaultHoldback / 2)
		synctest.Wait()
		if out.Len() != 0 {
			t.Fatalf("flushed before the holdback elapsed: %q", out.String())
		}
		if _, err := w.Write([]byte("2secret")); err != nil {
			t.Fatalf("write: %v", err)
		}
		time.Sleep(DefaultHoldback)
		synctest.Wait()
		if got := out.String(); got != "[LONG]" {
			t.Errorf("output = %q, want %q (secret across chunk boundaries must be matched)", got, "[LONG]")
		}
		if err := w.Drain(); err != nil {
			t.Fatalf("drain: %v", err)
		}
	})
}

func TestWriterRetentionHoldsSecretPrefixTail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		w := newTestWriter(&out, testReplacements, nil)
		// "hun" is a proper prefix of both secrets: the timer fires
		// but retention must hold the tail back — never write it raw.
		if _, err := w.Write([]byte("xx hun")); err != nil {
			t.Fatalf("write: %v", err)
		}
		time.Sleep(DefaultHoldback)
		synctest.Wait()
		if got := out.String(); got != "xx " {
			t.Errorf("output = %q, want %q (secret-prefix tail must be held back)", got, "xx ")
		}
		if _, err := w.Write([]byte("ter2secret rest")); err != nil {
			t.Fatalf("write: %v", err)
		}
		time.Sleep(DefaultHoldback)
		synctest.Wait()
		if err := w.Drain(); err != nil {
			t.Fatalf("drain: %v", err)
		}
		if got := out.String(); got != "xx [LONG] rest" {
			t.Errorf("output = %q, want %q", got, "xx [LONG] rest")
		}
	})
}

func TestWriterDrainMasksSplitSecretAndWarns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		var warns []string
		w := newTestWriter(&out, testReplacements, func(r *Redactor) {
			r.Warn = func(format string, args ...any) {
				warns = append(warns, fmt.Sprintf(format, args...))
			}
		})
		if _, err := w.Write([]byte("tail hun")); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := w.Drain(); err != nil {
			t.Fatalf("drain: %v", err)
		}
		if got := out.String(); got != "tail [LONG]" {
			// The tail is masked with the first (longest) secret it
			// extends — the scrubbing longest-first contract.
			t.Errorf("output = %q, want %q (partial secret masked)", got, "tail [LONG]")
		}
		if len(warns) != 1 || !strings.Contains(warns[0], "mid-secret") {
			t.Errorf("warnings = %q, want one mid-secret warning", warns)
		}
		// Drain is idempotent.
		if err := w.Drain(); err != nil {
			t.Fatalf("second drain: %v", err)
		}
		if got := out.String(); got != "tail [LONG]" {
			t.Errorf("output after second drain = %q, want unchanged", got)
		}
	})
}

func TestWriterDrainTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		blocking := blockWriter{release: release, once: &once}
		w := newTestWriter(&blocking, testReplacements, func(r *Redactor) {
			r.DrainTimeout = 50 * time.Millisecond
		})
		if _, err := w.Write([]byte("hunter2secret")); err != nil {
			t.Fatalf("write: %v", err)
		}
		err := w.Drain()
		if err == nil || !strings.Contains(err.Error(), "drain timed out") {
			t.Fatalf("drain error = %v, want a timeout error", err)
		}
		// Unblock the flush goroutine so the bubble can finish.
		once.Do(func() { close(release) })
		synctest.Wait()
	})
}

func TestWriterNoSecretsPassThrough(t *testing.T) {
	var out bytes.Buffer
	w := newTestWriter(&out, nil, nil)
	if _, err := w.Write([]byte("hunter2secret")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := out.String(); got != "hunter2secret" {
		t.Errorf("output = %q, want the raw text (no secrets registered)", got)
	}
	if err := w.Drain(); err != nil {
		t.Fatalf("drain: %v", err)
	}
}

func TestWriterSurfacesWriteError(t *testing.T) {
	w := newTestWriter(failWriter{}, testReplacements, nil)
	if n, err := w.Write([]byte("hunter2secret")); err != nil || n != 13 {
		t.Fatalf("write = (%d, %v), want (13, nil) — the error surfaces via Drain", n, err)
	}
	if err := w.Drain(); err == nil {
		t.Error("drain error = nil, want the underlying write error")
	}
	if _, err := w.Write([]byte("more")); err == nil {
		t.Error("write after a failed flush = nil, want the sticky error")
	}
}

func TestWriterLongestFirstMatching(t *testing.T) {
	var out bytes.Buffer
	w := newTestWriter(&out, []Replacement{{Secret: "ab", Text: "<2>"}, {Secret: "abc", Text: "<3>"}}, nil)
	if _, err := w.Write([]byte("xabcy")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Drain(); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if got := out.String(); got != "x<3>y" {
		t.Errorf("output = %q, want %q (longest-first, no fragments)", got, "x<3>y")
	}
}

// blockWriter blocks every Write until release is closed.
type blockWriter struct {
	release chan struct{}
	once    *sync.Once
}

func (b blockWriter) Write(p []byte) (int, error) {
	<-b.release
	return len(p), nil
}

// failWriter fails every Write.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

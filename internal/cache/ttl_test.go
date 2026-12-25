package cache

import (
	"errors"
	"testing"
	"time"
)

// TestParseTTL covers the TTL spec grammar of §7.3: short and long
// unit forms, bare numbers (= ms), case-insensitivity, whitespace and
// "forever".
func TestParseTTL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		spec string
		want time.Duration
	}{
		{"bare number is milliseconds", "500", 500 * time.Millisecond},
		{"bare one is one millisecond", "1", time.Millisecond},
		{"ms short form", "250ms", 250 * time.Millisecond},
		{"millisecond long singular", "1millisecond", time.Millisecond},
		{"milliseconds long plural", "3milliseconds", 3 * time.Millisecond},
		{"s short form", "5s", 5 * time.Second},
		{"seconds long plural", "90seconds", 90 * time.Second},
		{"m is the minute", "30m", 30 * time.Minute},
		{"minutes long plural", "2minutes", 2 * time.Minute},
		{"h short form", "24h", 24 * time.Hour},
		{"hours long plural", "3hours", 3 * time.Hour},
		{"d short form", "7d", 7 * 24 * time.Hour},
		{"day long singular", "1day", 24 * time.Hour},
		{"w short form", "2w", 14 * 24 * time.Hour},
		{"weeks long plural", "1week", 7 * 24 * time.Hour},
		{"unit is case-insensitive", "5S", 5 * time.Second},
		{"long form is case-insensitive", "5SECONDS", 5 * time.Second},
		{"space between number and unit", "5 s", 5 * time.Second},
		{"surrounding whitespace ignored", "  5s  ", 5 * time.Second},
		{"forever is ~100 years", "forever", ForeverTTL},
		{"forever is case-insensitive", "FOREVER", ForeverTTL},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseTTL(tc.spec)
			if err != nil {
				t.Fatalf("ParseTTL(%q) error: %v", tc.spec, err)
			}
			if got != tc.want {
				t.Errorf("ParseTTL(%q) = %s, want %s", tc.spec, got, tc.want)
			}
		})
	}
}

// TestParseTTLErrors covers the rejected specs: empty, 0 (explicitly
// rejected per §7.3), negative, malformed and overflowing values.
func TestParseTTLErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		spec    string
		wantErr error // nil: any error accepted
	}{
		{"empty spec", "", nil},
		{"whitespace only", "   ", nil},
		{"zero rejected", "0", ErrZeroTTL},
		{"zero with unit rejected", "0s", ErrZeroTTL},
		{"zero milliseconds rejected", "0ms", ErrZeroTTL},
		{"zero forever-like spelling rejected", "0forever", nil},
		{"negative with unit", "-1s", nil},
		{"negative bare", "-5", nil},
		{"missing number", "s", nil},
		{"unit without number", "ms", nil},
		{"unknown unit", "5x", nil},
		{"decimal point unsupported", "1.5s", nil},
		{"plus sign unsupported", "+5s", nil},
		{"number overflow", "99999999999999999999", nil},
		{"duration overflow weeks", "20000000w", nil},
		{"duration overflow hours", "10000000000h", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseTTL(tc.spec)
			if err == nil {
				t.Fatalf("ParseTTL(%q) = %s, want error", tc.spec, got)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("ParseTTL(%q) error = %v, want %v", tc.spec, err, tc.wantErr)
			}
		})
	}
}

// FuzzParseTTL pins the parser contract: it never panics, and a
// successful parse always yields a positive duration (0 is rejected).
func FuzzParseTTL(f *testing.F) {
	for _, seed := range []string{"500", "2w", "forever", "0", "-1s", "", "5x", "1.5s", "99999999999999999999s", " 3 m "} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, spec string) {
		d, err := ParseTTL(spec)
		if err == nil && d <= 0 {
			t.Fatalf("ParseTTL(%q) = %s with nil error: a successful parse must be positive", spec, d)
		}
	})
}

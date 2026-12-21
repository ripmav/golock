package sensitivity

import "testing"

func TestMask(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		value string
		opts  Options
		want  string
	}{
		{
			name:  "empty value has no secret content",
			value: "",
			opts:  DefaultOptions(),
			want:  "",
		},
		{
			name:  "one character is fully masked",
			value: "a",
			opts:  DefaultOptions(),
			want:  "▒",
		},
		{
			name:  "two characters cannot keep a prefix (full value)",
			value: "ab",
			opts:  DefaultOptions(),
			want:  "▒▒",
		},
		{
			name:  "short value without allowShortValue is fully masked",
			value: "abc",
			opts:  DefaultOptions(),
			want:  "▒▒▒",
		},
		{
			name:  "short value with allowShortValue keeps the prefix",
			value: "abc",
			opts:  Options{Enabled: true, PreventLeaks: true, Redact: true, AllowShortValue: true},
			want:  "ab▒",
		},
		{
			name:  "value at ShortValueLen keeps the prefix",
			value: "abcdefgh",
			opts:  DefaultOptions(),
			want:  "ab▒▒▒▒▒▒",
		},
		{
			name:  "mysecret keeps my plus one rune per masked character",
			value: "mysecret",
			opts:  DefaultOptions(),
			want:  "my▒▒▒▒▒▒",
		},
		{
			name:  "multi-byte runes are counted as runes",
			value: "mäsecret",
			opts:  DefaultOptions(),
			want:  "mä▒▒▒▒▒▒",
		},
		{
			name:  "composite object becomes [REDACTED]",
			value: `{"api":"key"}`,
			opts:  DefaultOptions(),
			want:  RedactedValue,
		},
		{
			name:  "composite array becomes [REDACTED]",
			value: "[1,2,3]",
			opts:  DefaultOptions(),
			want:  RedactedValue,
		},
		{
			name:  "short composite becomes [REDACTED] (shape wins)",
			value: "{}",
			opts:  Options{Enabled: true, AllowShortValue: true},
			want:  RedactedValue,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Mask(tt.value, tt.opts); got != tt.want {
				t.Errorf("Mask(%q) = %q, want %q", tt.value, got, tt.want)
			}
		})
	}
}

func TestMaskNeverExposesFullValue(t *testing.T) {
	t.Parallel()
	// Acceptance criterion (E4S2): the mask output never contains the
	// full secret — not even for the shortest values or every
	// allowShortValue combination.
	values := []string{"a", "ab", "abc", "hunter2", "mysecret", "x y"}
	for _, value := range values {
		for _, opts := range []Options{
			DefaultOptions(),
			{Enabled: true, PreventLeaks: true, Redact: true, AllowShortValue: true},
		} {
			if got := Mask(value, opts); got == value {
				t.Errorf("Mask(%q) exposes the full value", value)
			}
		}
	}
}

func TestResultRedacts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		res  Result
		want bool
	}{
		{
			name: "sensitive with default options redacts",
			res:  Result{Sensitive: true, Options: DefaultOptions()},
			want: true,
		},
		{
			name: "sensitive with redact=false does not redact",
			res:  Result{Sensitive: true, Options: Options{Enabled: true, Redact: false}},
			want: false,
		},
		{
			name: "non-sensitive never redacts",
			res:  Result{Sensitive: false, Options: DefaultOptions()},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.res.Redacts(); got != tt.want {
				t.Errorf("Result.Redacts() = %v, want %v", got, tt.want)
			}
		})
	}
}

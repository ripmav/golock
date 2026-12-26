package migrate

import (
	"errors"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
)

func TestRenameBuiltinRefs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"simple ref", "$VARLOCK_ENV", "$GOLOCK_ENV"},
		{"braced ref", "${VARLOCK_BRANCH}", "${GOLOCK_BRANCH}"},
		{"braced ref with default", "${VARLOCK_BRANCH:-main}", "${GOLOCK_BRANCH:-main}"},
		{"braced ref dash default", "${VARLOCK_BRANCH-dev}", "${GOLOCK_BRANCH-dev}"},
		{"user config namespace", "${_VARLOCK_X}", "${_GOLOCK_X}"},
		{"internal namespace", "$__VARLOCK_ENV", "$__GOLOCK_ENV"},
		{"ref call", "ref(VARLOCK_ENV)", "ref(GOLOCK_ENV)"},
		{"ref call quoted", `ref("VARLOCK_ENV")`, `ref("GOLOCK_ENV")`},
		{"ref call backtick quoted", "ref(`VARLOCK_ENV`)", "ref(`GOLOCK_ENV`)"},
		{"ref call spaced", "ref( VARLOCK_ENV )", "ref( GOLOCK_ENV )"},
		{"ref in concat argument", `concat("a", $VARLOCK_B)`, `concat("a", $GOLOCK_B)`},
		{"fallback default ref", "${FOO:-$VARLOCK_BAR}", "${FOO:-$GOLOCK_BAR}"},
		{"nested braced default", "${FOO:-${VARLOCK_BAR}}", "${FOO:-${GOLOCK_BAR}}"},
		{"embedded in text", "pre${VARLOCK_ENV}post", "pre${GOLOCK_ENV}post"},
		{"single quoted untouched", "'literal $VARLOCK_X'", "'literal $VARLOCK_X'"},
		{"exec untouched", "$(echo $VARLOCK_X)", "$(echo $VARLOCK_X)"},
		{"escaped dollar untouched", `\$VARLOCK_ENV`, `\$VARLOCK_ENV`},
		{"non-builtin name untouched", "$VARLOCKX", "$VARLOCKX"},
		{"non-builtin prefix untouched", "$FOO_VARLOCK_X", "$FOO_VARLOCK_X"},
		{"plain ref untouched", "$FOO", "$FOO"},
		{"dollar dollar", "$$", "$$"},
		{"lone dollar", "$", "$"},
		{"empty", "", ""},
		{"double quoted argument renamed", `concat("x$VARLOCK_Y")`, `concat("x$GOLOCK_Y")`},
		{"ref call with $ argument falls through", "ref($VARLOCK_X)", "ref($GOLOCK_X)"},
		{"builtin word alone untouched", "VARLOCK_ENV", "VARLOCK_ENV"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := renameBuiltinRefs(tt.raw); got != tt.want {
				t.Errorf("renameBuiltinRefs(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestConvertMultiLineQuoted(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		raw     string
		want    string
		wantOK  bool
		wantErr string
	}{
		{
			name:   "double quoted converts to triple double",
			raw:    "\"line1\nline2\"",
			want:   `"""line1` + "\n" + `line2"""`,
			wantOK: true,
		},
		{
			name:   "backtick quoted converts to backtick triple",
			raw:    "`line1\nline2`",
			want:   "```line1\nline2```",
			wantOK: true,
		},
		{
			name:   "single quoted converts to triple double (no ''' form in golock)",
			raw:    "'line1\nline2'",
			want:   `"""line1` + "\n" + `line2"""`,
			wantOK: true,
		},
		{
			name:    "dollar content is a hard error (expansion)",
			raw:     "\"line1\nline2 $VAR\"",
			wantErr: ".env:1",
		},
		{
			name:    "backslash content is a hard error (escapes)",
			raw:     "\"line1\nline2\\n\"",
			wantErr: ".env:1",
		},
		{
			name:    "closing-triple sequence is a hard error",
			raw:     "\"line1\n\"\"\"\nline2\"",
			wantErr: ".env:1",
		},
		{
			name:   "single-line quoted is not the conversion's shape",
			raw:    "\"one line\"",
			wantOK: false,
		},
		{
			name:   "already triple quoted is untouched",
			raw:    `"""line1` + "\n" + `line2"""`,
			wantOK: false,
		},
		{
			name:   "unquoted multi-line is not the conversion's shape",
			raw:    "line1\nline2",
			wantOK: false,
		},
		{
			name:   "bracket literal is not the conversion's shape",
			raw:    "[\n\"a\",\n\"b\"\n]",
			wantOK: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			it := &envspec.ConfigItem{Key: "KEY", Position: envspec.Position{Line: 1, Column: 1}}
			got, ok, err := convertMultiLineQuoted(".env", it, tt.raw)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("convertMultiLineQuoted(%q) = (%q, %v, nil), want an error", tt.raw, got, ok)
				}
				var synErr *SyntaxError
				if !errors.As(err, &synErr) {
					t.Fatalf("error = %v (%T), want *SyntaxError", err, err)
				}
				if !strings.Contains(synErr.Error(), tt.wantErr) {
					t.Errorf("error = %q, want it to contain %q", synErr.Error(), tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("convertMultiLineQuoted(%q): unexpected error %v", tt.raw, err)
			}
			if ok != tt.wantOK {
				t.Fatalf("convertMultiLineQuoted(%q) ok = %v, want %v", tt.raw, ok, tt.wantOK)
			}
			if tt.wantOK && got != tt.want {
				t.Errorf("convertMultiLineQuoted(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestIsRequired(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		decs []*envspec.Decorator
		want bool
	}{
		{"none", nil, false},
		{"bare required", []*envspec.Decorator{{Name: "required", Kind: envspec.DecoratorBare}}, true},
		{"required true", []*envspec.Decorator{{Name: "required", Kind: envspec.DecoratorValue, Raw: "true"}}, true},
		{"required false", []*envspec.Decorator{{Name: "required", Kind: envspec.DecoratorValue, Raw: "false"}}, false},
		{"required dynamic", []*envspec.Decorator{{Name: "required", Kind: envspec.DecoratorValue, Raw: "forEnv(production)"}}, true},
		{"other decorator", []*envspec.Decorator{{Name: "sensitive", Kind: envspec.DecoratorBare}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := isRequired(tt.decs); got != tt.want {
				t.Errorf("isRequired(%s) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestValidGolockKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		key  string
		want bool
	}{
		{"KEY", true},
		{"_KEY", true},
		{"key_2", true},
		{"MY-KEY", false},
		{"MY.KEY", false},
		{"2KEY", false},
		{"", false},
		{"KEY!", false},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			t.Parallel()
			if got := validGolockKey(tt.key); got != tt.want {
				t.Errorf("validGolockKey(%q) = %v, want %v", tt.key, got, tt.want)
			}
		})
	}
}

func TestUnquoteOuter(t *testing.T) {
	t.Parallel()
	tests := []struct {
		text string
		want string
	}{
		{`"local:x"`, "local:x"},
		{"`local:x`", "local:x"},
		{`'local:x'`, "'local:x'"}, // single quotes arrive de-quoted from Expand
		{"local:x", "local:x"},
		{`"mixed'`, `"mixed'`},
		{`"`, `"`},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.text, func(t *testing.T) {
			t.Parallel()
			if got := unquoteOuter(tt.text); got != tt.want {
				t.Errorf("unquoteOuter(%q) = %q, want %q", tt.text, got, tt.want)
			}
		})
	}
}

func TestIsEncryptedVarlockValue(t *testing.T) {
	t.Parallel()
	tests := []struct {
		raw  string
		want bool
	}{
		{`varlock("local:abc")`, true},
		{"varlock('local:abc')", true},
		{`varlock("prompt")`, false},
		{`golock("local:abc")`, false},
		{`concat("a", varlock("local:x"))`, false}, // nested: not the top-level form
		{"varlock", false},
		{"", false},
		{`varlock(`, false}, // unparseable: the convert pass errors there
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			t.Parallel()
			if got := isEncryptedVarlockValue(tt.raw); got != tt.want {
				t.Errorf("isEncryptedVarlockValue(%q) = %v, want %v", tt.raw, got, tt.want)
			}
		})
	}
}

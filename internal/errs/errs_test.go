package errs

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
)

func TestClassString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		class Class
		want  string
	}{
		{ClassSchema, "schema"},
		{ClassValidation, "validation"},
		{ClassCoercion, "coercion"},
		{ClassResolution, "resolution"},
		{ClassWarning, "warning"},
		{Class(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.class.String(); got != tt.want {
			t.Errorf("Class(%d).String() = %q, want %q", tt.class, got, tt.want)
		}
	}
}

func TestLocationString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		loc  Location
		want string
	}{
		{Location{}, ""},
		{Location{File: ".env"}, ".env"},
		{Location{Line: 12}, ""},
		{Location{File: ".env", Line: 12}, ".env:12"},
		{Location{Item: "DATABASE_URL"}, "DATABASE_URL"},
		{Location{File: ".env", Line: 3, Item: "DATABASE_URL"}, ".env:3 (DATABASE_URL)"},
		{Location{Item: "K", File: "f", Line: 1}, "f:1 (K)"},
	}
	for _, tt := range tests {
		if got := tt.loc.String(); got != tt.want {
			t.Errorf("Location%+v.String() = %q, want %q", tt.loc, got, tt.want)
		}
	}
}

func TestErrorClassesCarryClassMessageLocation(t *testing.T) {
	t.Parallel()
	loc := Location{File: ".env", Line: 7, Item: "DATABASE_URL"}
	tests := []struct {
		name  string
		err   error
		class Class
	}{
		{"schema", NewSchemaError("bad syntax", loc), ClassSchema},
		{"validation", NewValidationError("missing port", loc), ClassValidation},
		{"coercion", NewCoercionError(`cannot coerce "abc" to int`, loc), ClassCoercion},
		{"resolution", NewResolutionError("command failed: pwd", loc), ClassResolution},
		{"warning", NewWarning("unused item", loc), ClassWarning},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var d interface {
				Class() Class
				Message() string
				Location() Location
			}
			var ok bool
			switch e := tt.err.(type) {
			case *SchemaError:
				d, ok = e, true
			case *ValidationError:
				d, ok = e, true
			case *CoercionError:
				d, ok = e, true
			case *ResolutionError:
				d, ok = e, true
			case *Warning:
				d, ok = e, true
			default:
				t.Fatalf("error type %T does not implement diagnostic accessors", tt.err)
			}
			if !ok {
				t.Fatal("unreachable")
			}
			if got := d.Class(); got != tt.class {
				t.Errorf("Class() = %v, want %v", got, tt.class)
			}
			if d.Message() == "" {
				t.Error("Message() is empty")
			}
			if got := d.Location(); got != loc {
				t.Errorf("Location() = %+v, want %+v", got, loc)
			}
			want := tt.class.String() + ": .env:7 (DATABASE_URL): " + d.Message()
			if got := tt.err.Error(); got != want {
				t.Errorf("Error() = %q, want %q", got, want)
			}
		})
	}
}

func TestErrorWithoutLocation(t *testing.T) {
	t.Parallel()
	err := NewSchemaError("broken header", Location{})
	if got, want := err.Error(), "schema: broken header"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestErrorsAsRecovery(t *testing.T) {
	t.Parallel()
	var target *CoercionError
	err := error(NewCoercionError("nope", Location{Item: "PORT"}))
	if !errors.As(err, &target) {
		t.Fatal("errors.As did not recover *CoercionError")
	}
	if target.Location().Item != "PORT" {
		t.Errorf("recovered location = %+v", target.Location())
	}
	if _, ok := errors.AsType[*Warning](error(NewWarning("w", Location{}))); !ok {
		t.Error("errors.As did not recover *Warning")
	}
}

func TestWrapPreservesCause(t *testing.T) {
	t.Parallel()
	cause := errors.New("root cause")
	tests := []struct {
		name string
		err  error
	}{
		{"schema", WrapSchema(cause, "parse failed", Location{File: ".env", Line: 2})},
		{"validation", WrapValidation(cause, "invalid", Location{})},
		{"coercion", WrapCoercion(cause, "bad value", Location{})},
		{"resolution", WrapResolution(cause, "resolve failed", Location{})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if !errors.Is(tt.err, cause) {
				t.Errorf("errors.Is(%v, cause) = false", tt.err)
			}
			if !strings.Contains(tt.err.Error(), "parse failed") &&
				!strings.Contains(tt.err.Error(), "invalid") &&
				!strings.Contains(tt.err.Error(), "bad value") &&
				!strings.Contains(tt.err.Error(), "resolve failed") {
				t.Errorf("Error() = %q lacks message", tt.err)
			}
		})
	}
}

func TestScrubReplacesExactMatches(t *testing.T) {
	t.Parallel()
	s := NewScrubber("hunter2", "topsecret")
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"single", "password=hunter2", "password=***"},
		{"multiple occurrences", "hunter2 and hunter2", "*** and ***"},
		{"second secret", "token: topsecret", "token: ***"},
		{"embedded twice", "hunter2hunter2", "******"},
		{"no match", "clean text", "clean text"},
		{"empty text", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := s.Scrub(tt.in); got != tt.want {
				t.Errorf("Scrub(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestScrubLongestFirstAvoidsOverlap(t *testing.T) {
	t.Parallel()
	// "abcd" must win over "ab" and "bc"; no fragments may survive.
	s := NewScrubber("ab", "abcd", "bc")
	got := s.Scrub("xabcdx")
	if want := "x***x"; got != want {
		t.Errorf("Scrub = %q, want %q", got, want)
	}
	// Adjacent overlapping secrets are replaced left-to-right, longest first.
	got = s.Scrub("abab")
	if want := "******"; got != want {
		t.Errorf("Scrub(abab) = %q, want %q", got, want)
	}
	// A secret must not be matched inside an earlier longer match's region.
	s2 := NewScrubber("secret", "ret")
	if got, want := s2.Scrub("secret"), "***"; got != want {
		t.Errorf("Scrub = %q, want %q", got, want)
	}
}

func TestScrubIgnoresEmptyAndDuplicateSecrets(t *testing.T) {
	t.Parallel()
	s := NewScrubber("", "x", "", "x")
	if got := s.Scrub("axb"); got != "a***b" {
		t.Errorf("Scrub = %q, want %q", got, "a***b")
	}
	empty := NewScrubber()
	if got := empty.Scrub("unchanged"); got != "unchanged" {
		t.Errorf("Scrub with no secrets = %q", got)
	}
	var nilScrub *Scrubber
	if got := nilScrub.Scrub("safe"); got != "safe" {
		t.Errorf("nil Scrubber.Scrub = %q", got)
	}
}

func TestScrubErrPreservesConcreteTypeAndLocation(t *testing.T) {
	t.Parallel()
	secret := "s3cr3t-value"
	s := NewScrubber(secret)
	loc := Location{File: ".env", Line: 4, Item: "API_KEY"}
	tests := []struct {
		name    string
		err     error
		checkAs func(error) bool
	}{
		{
			"schema", NewSchemaError("saw "+secret, loc),
			func(e error) bool { var x *SchemaError; return errors.As(e, &x) },
		},
		{
			"validation", NewValidationError("value "+secret+" invalid", loc),
			func(e error) bool { var x *ValidationError; return errors.As(e, &x) },
		},
		{
			"coercion", NewCoercionError(`cannot coerce "`+secret+`"`, loc),
			func(e error) bool { var x *CoercionError; return errors.As(e, &x) },
		},
		{
			"resolution", NewResolutionError("from "+secret, loc),
			func(e error) bool { var x *ResolutionError; return errors.As(e, &x) },
		},
		{
			"warning", NewWarning(secret+" unused", loc),
			func(e error) bool { var x *Warning; return errors.As(e, &x) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := s.ScrubErr(tt.err)
			if strings.Contains(got.Error(), secret) {
				t.Errorf("scrubbed error still contains secret: %q", got.Error())
			}
			if !strings.Contains(got.Error(), RedactionPlaceholder) {
				t.Errorf("scrubbed error lacks placeholder: %q", got.Error())
			}
			if !tt.checkAs(got) {
				t.Errorf("scrubbed error lost concrete type: %T", got)
			}
			var d interface{ Location() Location }
			if errors.As(got, &d) {
				if gotLoc := d.Location(); gotLoc != loc {
					t.Errorf("location changed: %+v", gotLoc)
				}
			}
			// Original must be untouched (copy semantics).
			if !strings.Contains(tt.err.Error(), secret) {
				t.Error("original error was mutated")
			}
		})
	}
}

func TestScrubErrForeignError(t *testing.T) {
	t.Parallel()
	s := NewScrubber("tok")
	got := s.ScrubErr(fmt.Errorf("foreign failure with tok inside"))
	if strings.Contains(got.Error(), "tok") {
		t.Errorf("foreign error not scrubbed: %q", got.Error())
	}
	if got.Error() != "foreign failure with *** inside" {
		t.Errorf("foreign scrubbed text = %q", got.Error())
	}
	if s.ScrubErr(nil) != nil {
		t.Error("ScrubErr(nil) != nil")
	}
}

// Regression test for bug round 1 (HIGH): ScrubErr must scrub the
// entire cause chain, not just the top-level message, so neither the
// errors.Unwrap path nor errors.As-recovered inner diagnostics can
// leak a secret into error output.
func TestScrubErrScrubbedCauseChainNoLeak(t *testing.T) {
	t.Parallel()
	secret := "sk-live-abc123"
	s := NewScrubber(secret)
	inner := NewValidationError(`invalid "`+secret+`"`, Location{File: ".env", Line: 3})
	outer := WrapSchema(inner, "parse failed", Location{File: ".env", Line: 2})
	got := s.ScrubErr(outer)

	if strings.Contains(got.Error(), secret) {
		t.Errorf("top-level message still contains secret: %q", got.Error())
	}
	// Unwrap path: the cause of the scrubbed error must be scrubbed too.
	var target *ValidationError
	if !errors.As(got, &target) {
		t.Fatalf("errors.As lost the inner *ValidationError: %v", got)
	}
	unwrapped := errors.Unwrap(got)
	if unwrapped == nil {
		t.Fatal("scrubbed error lost its cause")
	}
	if strings.Contains(unwrapped.Error(), secret) {
		t.Errorf("secret leaked via errors.Unwrap: %q", unwrapped.Error())
	}
	if strings.Contains(target.Error(), secret) {
		t.Errorf("secret leaked via errors.As-recovered diagnostic: %q", target.Error())
	}
	// Deeper chain: cause of the inner diagnostic must be scrubbed as well.
	root := NewResolutionError("root cause "+secret, Location{})
	mid := WrapValidation(root, "mid", Location{})
	top := WrapSchema(mid, "top", Location{})
	gotTop := s.ScrubErr(top)
	if strings.Contains(gotTop.Error(), secret) {
		t.Errorf("top leaked: %q", gotTop.Error())
	}
	if strings.Contains(errors.Unwrap(gotTop).Error(), secret) {
		t.Errorf("mid leaked: %q", errors.Unwrap(gotTop).Error())
	}
	var resTarget *ResolutionError
	if !errors.As(gotTop, &resTarget) {
		t.Fatal("errors.As lost the innermost *ResolutionError")
	}
	if strings.Contains(resTarget.Error(), secret) {
		t.Errorf("innermost leaked via errors.As: %q", resTarget.Error())
	}
	// Copy semantics: the original chain is untouched (still leaks pre-scrub).
	if !strings.Contains(inner.Error(), secret) || !strings.Contains(errors.Unwrap(outer).Error(), secret) {
		t.Error("original chain was mutated")
	}
}

// Bug round 1 (LOW): Location.Item is metadata, not a secret, and must
// not be scrubbed (consistent with Location.File).
func TestScrubErrKeepsLocationItemUnscrubbed(t *testing.T) {
	t.Parallel()
	s := NewScrubber("API_KEY")
	loc := Location{File: ".env", Line: 1, Item: "API_KEY"}
	got := s.ScrubErr(NewValidationError("value rejected", loc))
	var d interface{ Location() Location }
	if !errors.As(got, &d) {
		t.Fatalf("errors.As lost location accessor: %v", got)
	}
	if d.Location() != loc {
		t.Errorf("location mutated: %+v, want %+v", d.Location(), loc)
	}
}

func TestSensitiveSecretsFromEnvspec(t *testing.T) {
	t.Parallel()
	src := "# @type=string\n" +
		"PUBLIC_VAR=visible\n" +
		"# @sensitive\n" +
		"SECRET_ONE=hunter2\n" +
		"# @sensitive=true\n" +
		"SECRET_TWO=otherpass\n"
	file, err := envspec.Parse(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	secrets := SensitiveSecrets(file)
	if len(secrets) != 2 || secrets[0] != "hunter2" || secrets[1] != "otherpass" {
		t.Fatalf("SensitiveSecrets = %q, want [hunter2 otherpass]", secrets)
	}
	if got := SensitiveSecrets(nil); got != nil {
		t.Errorf("SensitiveSecrets(nil) = %q", got)
	}
}

func TestNoSensitiveValueLeaksIntoScrubbedErrors(t *testing.T) {
	t.Parallel()
	src := "# @sensitive\nAPI_KEY=sk-live-abc123\n# @sensitive\nDB_PASS=dbpw!\n"
	file, err := envspec.Parse(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	s := NewScrubber(SensitiveSecrets(file)...)
	errs := []error{
		NewValidationError(`invalid value "sk-live-abc123" for API_KEY`, Location{File: ".env", Line: 2, Item: "API_KEY"}),
		NewCoercionError(`coercion of dbpw! failed`, Location{Item: "DB_PASS"}),
		NewResolutionError("lookup failed for sk-live-abc123", Location{}),
		fmt.Errorf("raw failure: dbpw! rejected"),
	}
	for i, err := range errs {
		got := s.ScrubErr(err).Error()
		if strings.Contains(got, "sk-live-abc123") || strings.Contains(got, "dbpw!") {
			t.Errorf("errs[%d]: secret leaked into %q", i, got)
		}
	}
}

package commands

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
)

// redactFixture is the .env input of the E4S2 redaction tests: the
// root `@defaultSensitive=false` (blank line after it → root decorator,
// not bound to an item) keeps bare keys unmasked, so each case
// exercises exactly one decorator form.
const redactFixture = `# @defaultSensitive=false

# @sensitive
REDACT_TOKEN=hunter2
# @sensitive
REDACT_LONG=supersecretvalue123
# @sensitive={redact=false}
REDACT_VISIBLE=openvalue
# @public
REDACT_PUBLIC=x hunter2 y
`

// runRedactFixture executes a golock command through the full CLI
// stack (registry + kong + command) against a temp dir holding the
// redact fixture, and returns exit code, stdout and stderr.
func runRedactFixture(t *testing.T, cmd string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(redactFixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&outBuf, &errBuf))
	reg.Register(NewExplainCommand(&outBuf, &errBuf))
	// load takes the path positionally; explain takes --path.
	var cmdArgs []string
	if cmd == "load" {
		cmdArgs = append([]string{"load", dir}, args...)
	} else {
		cmdArgs = append([]string{cmd, "--path", dir}, args...)
	}
	code = cli.New(reg).Run(cmdArgs, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestRedactSecretsDeterminationsModel(t *testing.T) {
	t.Parallel()
	sensitiveBare := &envspec.Decorator{Name: "sensitive", Kind: envspec.DecoratorBare}
	cfg := &load.Config{Items: map[string]*load.Item{
		"LONG": {Key: "LONG", RawValue: "supersecretvalue123",
			Decorators: []*envspec.Decorator{sensitiveBare}},
		"SHORT": {Key: "SHORT", RawValue: "abc",
			Decorators: []*envspec.Decorator{sensitiveBare}},
		"SHORTOK": {Key: "SHORTOK", RawValue: "xyz",
			Decorators: []*envspec.Decorator{{Name: "sensitive", Kind: envspec.DecoratorCall, Raw: "{allowShortValue=true}"}}},
		"COLLIDE": {Key: "COLLIDE", RawValue: "abcd",
			Decorators: []*envspec.Decorator{sensitiveBare}},
		"COLLIDEOK": {Key: "COLLIDEOK", RawValue: "abcd",
			Decorators: []*envspec.Decorator{{Name: "sensitive", Kind: envspec.DecoratorCall, Raw: "{allowShortValue=true}"}}},
		"NOREDACT": {Key: "NOREDACT", RawValue: "openvalue",
			Decorators: []*envspec.Decorator{{Name: "sensitive", Kind: envspec.DecoratorValue, Raw: "{redact=false}"}}},
		"DISABLED": {Key: "DISABLED", RawValue: "notasecret",
			Decorators: []*envspec.Decorator{{Name: "sensitive", Kind: envspec.DecoratorValue, Raw: "false"}}},
		"COMPOSITE": {Key: "COMPOSITE", RawValue: `{"api":"key"}`,
			Decorators: []*envspec.Decorator{sensitiveBare}},
		"PUBLIC": {Key: "PUBLIC", RawValue: "x openvalue notasecret y",
			Decorators: []*envspec.Decorator{{Name: "public", Kind: envspec.DecoratorBare}}},
	}}
	res := resolve.Result{
		"LONG":      "supersecretvalue123",
		"SHORT":     "abc",
		"SHORTOK":   "xyz",
		"COLLIDE":   "abcd",
		"COLLIDEOK": "abcd",
		"NOREDACT":  "openvalue",
		"DISABLED":  "notasecret",
		"COMPOSITE": `{"api":"key"}`,
		"PUBLIC":    "x openvalue notasecret y",
	}
	got := redactSecrets(cfg, res)
	want := resolve.Result{
		// §6.2 mask: first 2 characters + one ▒ per masked rune.
		"LONG": "su" + "▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒",
		// Short value without allowShortValue: fully masked.
		"SHORT": "▒▒▒",
		// Short value WITH allowShortValue: prefix mask.
		"SHORTOK": "xy▒",
		// Same secret under two option sets: the strictest mask wins
		// (fail-safe) — the full mask beats the prefix mask.
		"COLLIDE":   "▒▒▒▒",
		"COLLIDEOK": "▒▒▒▒",
		// redact=false: deliberately visible (E4S1 option consumed).
		"NOREDACT": "openvalue",
		// @sensitive=false: not sensitive (E4S1 model fixes the E3S2
		// decorator-presence check) — and not registered as a secret,
		// so its value survives inside the public value.
		"DISABLED": "notasecret",
		// Composite (non-string) shape → [REDACTED].
		"COMPOSITE": "[REDACTED]",
		// @public: untouched; the redact=false secret is not scrubbed
		// from it either.
		"PUBLIC": "x openvalue notasecret y",
	}
	for key, wantValue := range want {
		if got[key] != wantValue {
			t.Errorf("redactSecrets[%q] = %q, want %q", key, got[key], wantValue)
		}
	}
	// The input result must not be mutated.
	if res["LONG"] != "supersecretvalue123" {
		t.Errorf("redactSecrets mutated the input result: %q", res["LONG"])
	}
}

func TestRedactSecretsBareItemsAreSensitiveByDefault(t *testing.T) {
	t.Parallel()
	// E4S1 model (§6.1): default is sensitive — a bare item with no
	// decorator is redacted in output routes even without any
	// @sensitive marker (the golden fixture pins this end-to-end).
	cfg := &load.Config{Items: map[string]*load.Item{
		"BARE": {Key: "BARE", RawValue: "defaultsecretvalue"},
	}}
	got := redactSecrets(cfg, resolve.Result{"BARE": "defaultsecretvalue"})
	if want := "de" + "▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒"; got["BARE"] != want {
		t.Errorf("redactSecrets[BARE] = %q, want %q", got["BARE"], want)
	}
}

func TestLoadAgentMasksDefaultSensitiveValues(t *testing.T) {
	// End-to-end (not parallel: runRedactFixture writes temp dirs):
	// with the model default, an undecorated sensitive value is masked
	// in --agent output; @public values keep their shape but embedded
	// secrets are masked.
	code, stdout, stderr := runRedactFixture(t, "load", "--agent")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	for _, secret := range []string{"hunter2", "supersecretvalue123"} {
		if strings.Contains(stdout, secret) {
			t.Errorf("--agent output leaks %q:\n%s", secret, stdout)
		}
	}
	if !strings.Contains(stdout, `"REDACT_VISIBLE": "openvalue"`) {
		t.Errorf("--agent output must keep redact=false values visible:\n%s", stdout)
	}
	if !strings.Contains(stdout, "x ▒▒▒▒▒▒▒ y") {
		t.Errorf("--agent output must mask the embedded secret in the public value:\n%s", stdout)
	}
	if !strings.Contains(stdout, "su▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒") {
		t.Errorf("--agent output lacks the §6.2 prefix mask:\n%s", stdout)
	}
}

func TestExplainRedactsSensitiveValues(t *testing.T) {
	tests := []struct {
		name       string
		key        string
		wantAbsent []string
		wantIn     []string
	}{
		{
			name:       "sensitive key masks raw and resolved value",
			key:        "REDACT_TOKEN",
			wantAbsent: []string{"hunter2"},
			wantIn:     []string{"raw value: ▒▒▒▒▒▒▒", "resolved: ▒▒▒▒▒▒▒"},
		},
		{
			name:       "long sensitive key keeps only the §6.2 prefix",
			key:        "REDACT_LONG",
			wantAbsent: []string{"supersecretvalue123"},
			wantIn:     []string{"su▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒"},
		},
		{
			name:       "redact=false key stays visible",
			key:        "REDACT_VISIBLE",
			wantAbsent: nil,
			wantIn:     []string{"resolved: openvalue"},
		},
		{
			name:       "public key keeps its shape but embedded secrets are masked",
			key:        "REDACT_PUBLIC",
			wantAbsent: []string{"hunter2"},
			wantIn:     []string{"x ▒▒▒▒▒▒▒ y"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runRedactFixture(t, "explain", tt.key)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
			}
			for _, absent := range tt.wantAbsent {
				if strings.Contains(stdout, absent) {
					t.Errorf("explain output leaks %q:\n%s", absent, stdout)
				}
			}
			for _, want := range tt.wantIn {
				if !strings.Contains(stdout, want) {
					t.Errorf("explain output lacks %q:\n%s", want, stdout)
				}
			}
		})
	}
}

func TestResolveErrorScrubbingRemovesSecrets(t *testing.T) {
	// Error-scrubbing route (E4S2 decision): resolve errors may quote
	// raw values; the errs *** placeholder removes them completely.
	// The failing raw value looks like a call with an unquoted-space
	// argument — a callSyntaxError carrying the whole raw value.
	fixture := "# @sensitive\nERR_SECRET=fn(a b)\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&outBuf, &errBuf))
	code := cli.New(reg).Run([]string{"load", dir}, &outBuf, &errBuf)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if strings.Contains(errBuf.String(), "fn(a b)") {
		t.Errorf("error output leaks the sensitive raw value:\n%s", errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "***") {
		t.Errorf("error output lacks the *** placeholder:\n%s", errBuf.String())
	}
	// Item keys are not secrets and stay visible for diagnosis.
	if !strings.Contains(errBuf.String(), "ERR_SECRET") {
		t.Errorf("error output lost the item key:\n%s", errBuf.String())
	}
}

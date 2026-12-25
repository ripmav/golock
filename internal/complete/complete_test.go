package complete

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alecthomas/kong"
)

// The fixture grammar is the representative kong instance of the golden
// tests (WP E12S2 scope 3): a few commands, a nested group with children,
// value flags, bool flags with short forms, a hidden flag, a hidden
// command, and command/flag aliases. The root-level --help/-h flag is
// synthesised by kong itself (extraFlags) and must show up like --version
// does in the real grammar.

// fixtureRoot is the grammar root.
type fixtureRoot struct {
	Verbose bool               `help:"Verbose output."`
	Debug   bool               `short:"D" help:"Debug mode."`
	Load    *fixtureLoadArgs   `cmd:"" help:"Load the schema."`
	Proxy   *fixtureProxyArgs  `cmd:"" help:"Run the proxy." aliases:"px"`
	Hidden  *fixtureHiddenArgs `cmd:"" hidden:""`
}

// fixtureLoadArgs are the flags of `load`: value flags (with an alias),
// a bool flag with a short form, and a hidden flag.
type fixtureLoadArgs struct {
	Path   string `help:"Schema path." default:"."`
	Filter string `help:"Key filter." aliases:"f"`
	All    bool   `short:"a" help:"Include all keys."`
	Secret string `hidden:"" help:"Hidden flag."`
}

// fixtureProxyArgs is the nested group `proxy`.
type fixtureProxyArgs struct {
	Run  *fixtureProxyRunArgs  `cmd:"" help:"Run under the proxy."`
	Stop *fixtureProxyStopArgs `cmd:"" help:"Stop the proxy."`
}

// fixtureProxyRunArgs are the flags of `proxy run` (a value flag).
type fixtureProxyRunArgs struct {
	Sandbox string `name:"sandbox" placeholder:"MODE" help:"Sandbox mode."`
}

// fixtureProxyStopArgs is a leaf command without flags (empty level).
type fixtureProxyStopArgs struct{}

// fixtureHiddenArgs belongs to the hidden command `hidden`.
type fixtureHiddenArgs struct {
	Nope bool `help:"Never completed."`
}

// fixtureKong builds the fixture kong instance (name pinned so the
// generated scripts match the real golock scripts).
func fixtureKong(t *testing.T) *kong.Kong {
	t.Helper()
	k, err := kong.New(&fixtureRoot{}, kong.Name("golock"))
	if err != nil {
		t.Fatalf("build fixture kong: %v", err)
	}
	return k
}

// assertGolden compares got against testdata/name, following the repo's
// golden convention (load_golden_test.go).
func assertGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v", path, err)
	}
	if got != string(want) {
		t.Errorf("output does not match golden %s:\ngot:\n%s\nwant:\n%s", path, got, want)
	}
}

// TestGenerateGolden pins all four generators against the fixture grammar
// (WP E12S2 A2).
func TestGenerateGolden(t *testing.T) {
	t.Parallel()
	k := fixtureKong(t)
	for _, shell := range Shells {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			got, err := Generate(shell, k)
			if err != nil {
				t.Fatalf("Generate(%s): %v", shell, err)
			}
			assertGolden(t, "complete-"+shell+".golden", got)
		})
	}
}

// TestGenerateDeterministic: the same grammar always produces the same
// script (two independent kong instances of the fixture).
func TestGenerateDeterministic(t *testing.T) {
	t.Parallel()
	k1 := fixtureKong(t)
	k2 := fixtureKong(t)
	for _, shell := range Shells {
		got1, err := Generate(shell, k1)
		if err != nil {
			t.Fatalf("Generate(%s): %v", shell, err)
		}
		got2, err := Generate(shell, k2)
		if err != nil {
			t.Fatalf("Generate(%s): %v", shell, err)
		}
		if got1 != got2 {
			t.Errorf("Generate(%s) is not deterministic", shell)
		}
		if !strings.HasSuffix(got1, "\n") {
			t.Errorf("Generate(%s) does not end with a newline", shell)
		}
	}
}

// TestGenerateAttachedValueRule pins the attached-value (--flag=value)
// rule of bug round 1 (finding 2): the walk skips the following word
// only when the RAW token is a value flag — an attached --flag=value
// consumes no following word, so no generator may strip at '='. (The
// pre-round script strips were live in ALL four generators — the bash/zsh
// source line w="${w%%%%=*}" renders to "${w%%=*}" through fmt.Fprintf's
// %% unescaping — and over-skipped the attached form: kong's attached
// form consumes no following word.) The generated scripts must therefore
// contain no strip expression and must document the rule; the behavioural
// pin (a --flag=value token through the real shells) lives in the CI
// smoke job (.github/workflows/test.yml, completion job).
func TestGenerateAttachedValueRule(t *testing.T) {
	t.Parallel()
	k := fixtureKong(t)
	strips := map[string]string{
		Bash:       `w="${w%%=*}"`,
		Zsh:        `w="${w%%=*}"`,
		Fish:       `string replace -r '=.*'`,
		Powershell: `$w.Split('=')[0]`,
	}
	for _, shell := range Shells {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			got, err := Generate(shell, k)
			if err != nil {
				t.Fatalf("Generate(%s): %v", shell, err)
			}
			if strip := strips[shell]; strings.Contains(got, strip) {
				t.Errorf("generated %s script contains an attached-value strip (%s)", shell, strip)
			}
			if !strings.Contains(got, "Attached-value rule") {
				t.Errorf("generated %s script does not document the raw-token attached-value rule", shell)
			}
		})
	}
}

// TestGenerateUnsupportedShell: an invalid shell errors listing the four
// valid values (WP E12S2 A1).
func TestGenerateUnsupportedShell(t *testing.T) {
	t.Parallel()
	k := fixtureKong(t)
	for _, shell := range []string{"tcsh", "", "ZSH", "Bash"} {
		_, err := Generate(shell, k)
		if err == nil {
			t.Fatalf("Generate(%q) did not fail", shell)
		}
		if !strings.Contains(err.Error(), "zsh, bash, fish, powershell") {
			t.Errorf("Generate(%q) error %q does not list the valid shells", shell, err)
		}
	}
}

// TestLevelsFixture pins the grammar walk over the fixture: paths,
// candidate sets (aliases in, hidden out) and value-flag marking.
func TestLevelsFixture(t *testing.T) {
	t.Parallel()
	levels := Levels(fixtureKong(t))
	byPath := map[string]Level{}
	for _, l := range levels {
		if _, dup := byPath[l.Path]; dup {
			t.Fatalf("duplicate level path %q", l.Path)
		}
		byPath[l.Path] = l
	}

	// Root level: the auto --help/-h flag plus the grammar flags, then
	// the visible commands (the alias px in, the hidden command out).
	root := byPath[""]
	for _, want := range []string{"--help", "-h", "--verbose", "--debug", "-D", "load", "proxy", "px"} {
		if !slices.Contains(root.Candidates, want) {
			t.Errorf("root candidates missing %q (got %v)", want, root.Candidates)
		}
	}
	if slices.Contains(root.Candidates, "hidden") {
		t.Errorf("root candidates contain the hidden command")
	}
	if len(root.ValueFlags) != 0 {
		t.Errorf("root value flags = %v, want empty (all root flags are bools)", root.ValueFlags)
	}

	// load: value flags (--path, --filter + the single-rune alias -f)
	// and the bool -a; the hidden flag is excluded.
	load := byPath["load"]
	if got, want := load.Candidates, []string{"--path", "--filter", "-f", "--all", "-a"}; !slices.Equal(got, want) {
		t.Errorf("load candidates = %v, want %v", got, want)
	}
	if got, want := load.ValueFlags, []string{"--path", "--filter", "-f"}; !slices.Equal(got, want) {
		t.Errorf("load value flags = %v, want %v", got, want)
	}

	// proxy: nested children run + stop, no flags.
	proxy := byPath["proxy"]
	if got, want := proxy.Candidates, []string{"run", "stop"}; !slices.Equal(got, want) {
		t.Errorf("proxy candidates = %v, want %v", got, want)
	}

	// proxy run: the value flag --sandbox.
	run := byPath["proxy run"]
	if got, want := run.Candidates, []string{"--sandbox"}; !slices.Equal(got, want) {
		t.Errorf("proxy run candidates = %v, want %v", got, want)
	}
	if got, want := run.ValueFlags, []string{"--sandbox"}; !slices.Equal(got, want) {
		t.Errorf("proxy run value flags = %v, want %v", got, want)
	}

	// proxy stop: an empty level (leaf without flags).
	stop := byPath["proxy stop"]
	if len(stop.Candidates) != 0 || len(stop.ValueFlags) != 0 {
		t.Errorf("proxy stop level = %+v, want empty", stop)
	}

	// The hidden command has no level.
	if _, ok := byPath["hidden"]; ok {
		t.Errorf("hidden command produced a level")
	}
}

// TestLevelsEmptyModel: Levels tolerates a nil/empty kong.
func TestLevelsEmptyModel(t *testing.T) {
	t.Parallel()
	if got := Levels(nil); got != nil {
		t.Errorf("Levels(nil) = %v, want nil", got)
	}
}

func TestIdent(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"golock", "_golock"},
		{"my-app", "_my_app"},
		{"9lives", "_9lives"},
		{"", "_"},
	}
	for _, tt := range tests {
		if got := ident(tt.in); got != tt.want {
			t.Errorf("ident(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestPascalIdent(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"golock", "Golock"},
		{"my-app", "MyApp"},
		{"my_app", "MyApp"},
		{"", "Golock"},
		{"x@y", "Xy"},
	}
	for _, tt := range tests {
		if got := pascalIdent(tt.in); got != tt.want {
			t.Errorf("pascalIdent(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestWrapWords(t *testing.T) {
	t.Parallel()
	words := []string{"alpha", "beta", "gamma", "deltas", "epsilons"}
	// Greedy fill at width 14 with a 4-space indent ("alpha beta" fits
	// exactly; "gamma deltas" does not).
	got := wrapWords(words, 14, "    ")
	want := []string{
		"    alpha beta",
		"    gamma",
		"    deltas",
		"    epsilons",
	}
	if !slices.Equal(got, want) {
		t.Errorf("wrapWords = %q, want %q", got, want)
	}
	for _, line := range got {
		if len([]rune(line)) > 14 {
			t.Errorf("wrapped line exceeds the width: %q (%d runes)", line, len([]rune(line)))
		}
	}
	// Empty input yields no lines; a single oversized word is never split.
	if lines := wrapWords(nil, 10, ""); len(lines) != 0 {
		t.Errorf("wrapWords(nil) = %v, want no lines", lines)
	}
	if lines := wrapWords([]string{"averyveryverylongword"}, 10, ""); len(lines) != 1 || lines[0] != "averyveryverylongword" {
		t.Errorf("wrapWords oversized word = %v, want one unsplit line", lines)
	}
}

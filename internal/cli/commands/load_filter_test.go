package commands

import (
	"strings"
	"testing"
)

// Expected rendered lines of the golden fixture (see goldenFixture /
// testdata/load-env.golden): values keep the literal quotes/backslash
// of the expansion layer and are re-quoted by quoteEnvValue where
// needed. Keys render in sorted order.
const (
	goldenConcat   = `GOLDEN_CONCAT="\"pregolockpost\""`
	goldenDollared = `GOLDEN_DOLLARED="cost\$5"`
	goldenEmpty    = "GOLDEN_EMPTY="
	goldenHashed   = `GOLDEN_HASHED="\"a#b\""`
	goldenLeaked   = "GOLDEN_LEAKED=x hunter2 y"
	// goldenLongToken was added by WP E4S2 (the golden fixture gained
	// a long @sensitive item to exercise the §6.2 prefix mask).
	goldenLongToken = "GOLDEN_LONGTOKEN=supersecretvalue123"
	goldenSimple    = "GOLDEN_SIMPLE=golock"
	goldenToken     = "GOLDEN_TOKEN=hunter2"
)

// TestLoadFilterSelectorCombos exercises the --filter selector language
// (WP E3S5) through the full CLI stack: exact keys, globs, negation,
// decorator selectors, repeated flags and comma-separated lists.
func TestLoadFilterSelectorCombos(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		want string // expected stdout (verbatim lines, sorted)
	}{
		{
			name: "exact key",
			args: []string{"--filter", "GOLDEN_SIMPLE"},
			want: goldenSimple + "\n",
		},
		{
			name: "glob selects all fixture keys",
			args: []string{"--filter", "GOLDEN_*"},
			want: strings.Join([]string{
				goldenConcat, goldenDollared, goldenEmpty,
				goldenHashed, goldenLeaked, goldenLongToken,
				goldenSimple, goldenToken,
			}, "\n") + "\n",
		},
		{
			name: "union of two exact keys (comma list)",
			args: []string{"--filter", "GOLDEN_EMPTY,GOLDEN_SIMPLE"},
			want: goldenEmpty + "\n" + goldenSimple + "\n",
		},
		{
			name: "negation via repeated flag subtracts from glob",
			args: []string{"--filter", "GOLDEN_*", "--filter", "!GOLDEN_TOKEN"},
			want: strings.Join([]string{
				goldenConcat, goldenDollared, goldenEmpty,
				goldenHashed, goldenLeaked, goldenLongToken,
				goldenSimple,
			}, "\n") + "\n",
		},
		{
			name: "comma-separated negation in one flag",
			args: []string{"--filter", "GOLDEN_*,!GOLDEN_TOKEN"},
			want: strings.Join([]string{
				goldenConcat, goldenDollared, goldenEmpty,
				goldenHashed, goldenLeaked, goldenLongToken,
				goldenSimple,
			}, "\n") + "\n",
		},
		{
			name: "decorator selector matches sensitive items",
			args: []string{"--filter", "@sensitive"},
			want: goldenLongToken + "\n" + goldenToken + "\n",
		},
		{
			name: "decorator selector combined with negated key",
			args: []string{"--filter", "@sensitive", "--filter", "!GOLDEN_LEAKED"},
			want: goldenLongToken + "\n" + goldenToken + "\n",
		},
		{
			name: "question-mark glob",
			args: []string{"--filter", "GOLDEN_S?MPLE"},
			want: goldenSimple + "\n",
		},
		{
			name: "negation that matches nothing positive still empties",
			args: []string{"--filter", "GOLDEN_SIMPLE,!GOLDEN_SIMPLE"},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, stdout, stderr := runGoldenLoad(t, tt.args...)
			if code != 0 {
				t.Fatalf("exit code %d, want 0; stderr: %s", code, stderr)
			}
			if stdout != tt.want {
				t.Errorf("stdout =\n%q\nwant\n%q", stdout, tt.want)
			}
		})
	}
}

// TestLoadFilterNoMatch pins the WP E3S5 contract: a filter that
// matches nothing is a warning on stderr, exit code 0, empty stdout.
func TestLoadFilterNoMatch(t *testing.T) {
	t.Parallel()
	code, stdout, stderr := runGoldenLoad(t, "--filter", "NO_SUCH_KEY")
	if code != 0 {
		t.Fatalf("exit code %d, want 0 (warning, not error)", code)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "warning:") || !strings.Contains(stderr, "matched no items") {
		t.Errorf("stderr = %q, want a no-match warning", stderr)
	}
}

// TestLoadFilterInvalid pins that malformed selectors fail the command
// with a non-zero exit code.
func TestLoadFilterInvalid(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"@", "#", "!"} {
		code, stdout, _ := runGoldenLoad(t, "--filter", bad)
		if code == 0 {
			t.Errorf("--filter %q: exit code 0, want non-zero", bad)
		}
		if stdout != "" {
			t.Errorf("--filter %q: stdout = %q, want empty", bad, stdout)
		}
	}
}

// TestLoadFilterScopesResolution pins that the filter is applied to
// load.Config.Items BEFORE resolve: a filtered-in item whose raw value
// references a filtered-OUT key fails with resolve's unknown-reference
// error (transitive dependency inclusion is a documented follow-up,
// see filter.Apply).
func TestLoadFilterScopesResolution(t *testing.T) {
	t.Parallel()
	code, stdout, stderr := runGoldenLoad(t, "--filter", "GOLDEN_CONCAT")
	if code == 0 {
		t.Fatalf("expected non-zero exit for reference to filtered-out key; stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "GOLDEN_SIMPLE") {
		t.Errorf("stderr = %q, want the unknown reference to be named", stderr)
	}
}

// TestLoadFilterDecoratorComputedState pins that decorator selectors
// match the decorator state as merged into load.Config.Items (the
// winning file's decorators), not raw text.
func TestLoadFilterDecoratorComputedState(t *testing.T) {
	t.Parallel()
	code, stdout, _ := runGoldenLoad(t, "--filter", "@sensitive")
	if code != 0 {
		t.Fatalf("exit code %d, want 0", code)
	}
	if strings.TrimSpace(stdout) != goldenLongToken+"\n"+goldenToken {
		t.Errorf("stdout = %q, want only the @sensitive items", stdout)
	}
}

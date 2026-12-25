package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/alecthomas/kong"
)

// runApp executes the CLI with the given registry and args, returning
// exit code, stdout and stderr.
func runApp(t *testing.T, args []string, reg *Registry) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	code = New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestRun(t *testing.T) {
	// Not parallel: the "version from build variable" case mutates the
	// package-level Version, which parallel subtests would race on.

	type echoArgs struct {
		Message string `arg:"" help:"Message to echo."`
	}

	var echoed string

	tests := []struct {
		name       string
		version    string // Version override ("" keeps default)
		args       []string
		register   func(r *Registry)
		wantCode   int
		wantStdout string // substring; "" means stdout must be empty
		wantStderr string // substring
		noStdout   bool
		noStderr   bool
		check      func(t *testing.T, code int, stdout, stderr string)
	}{
		{
			name:       "no args shows usage hint without crashing",
			args:       nil,
			wantCode:   1,
			wantStderr: "missing command",
			noStdout:   true,
		},
		{
			name:       "unknown flag is rejected",
			args:       []string{"--bogus"},
			wantCode:   1,
			wantStderr: "unknown flag --bogus",
			noStdout:   true,
		},
		{
			name:       "unknown subcommand is rejected",
			args:       []string{"nosuchcmd"},
			wantCode:   1,
			wantStderr: "nosuchcmd",
			noStdout:   true,
		},
		{
			name:       "help exits 0 with usage on stdout",
			args:       []string{"--help"},
			wantCode:   0,
			wantStdout: "Usage: golock",
			noStderr:   true,
		},
		{
			name:       "version defaults to dev",
			args:       []string{"--version"},
			wantCode:   0,
			wantStdout: "golock dev\n",
			noStderr:   true,
		},
		{
			name:       "version from build variable",
			version:    "v1.2.3",
			args:       []string{"--version"},
			wantCode:   0,
			wantStdout: "golock v1.2.3\n",
			noStderr:   true,
		},
		{
			name: "lazy plug-in command is dispatched",
			args: []string{"echo", "hello"},
			register: func(r *Registry) {
				echoed = ""
				r.Register(&Command{
					Name: "echo",
					Help: "Echo a message.",
					Args: &echoArgs{},
					Run: func(args any) error {
						echoed = args.(*echoArgs).Message
						return nil
					},
				})
			},
			wantCode: 0,
			check: func(t *testing.T, _ int, _, _ string) {
				if echoed != "hello" {
					t.Errorf("command saw message %q, want %q", echoed, "hello")
				}
			},
		},
		{
			name: "command run error maps to exit 1 on stderr",
			args: []string{"fail"},
			register: func(r *Registry) {
				r.Register(&Command{
					Name: "fail",
					Help: "Always fails.",
					Run:  func(any) error { return errFake },
				})
			},
			wantCode:   1,
			wantStderr: "boom",
			noStdout:   true,
		},
		{
			name: "RunGrammar command receives the kong grammar model",
			args: []string{"gcmd"},
			register: func(r *Registry) {
				r.Register(&Command{
					Name: "gcmd",
					Help: "Grammar-aware command.",
					RunGrammar: func(_ any, k *kong.Kong) error {
						if k == nil || k.Model == nil {
							t.Errorf("RunGrammar received nil kong or nil model")
							return nil
						}
						found := false
						for _, child := range k.Model.Children {
							if child.Name == "gcmd" {
								found = true
							}
						}
						if !found {
							t.Errorf("grammar model has no gcmd node (children: %d)", len(k.Model.Children))
						}
						return nil
					},
				})
			},
			wantCode: 0,
			noStdout: true,
			noStderr: true,
		},
		{
			name: "RunGrammar wins over Run and RunPath (mutual exclusion)",
			args: []string{"excl"},
			register: func(r *Registry) {
				r.Register(&Command{
					Name: "excl",
					Help: "Sets all three run hooks.",
					Run: func(any) error {
						t.Errorf("Run must not be called when RunGrammar is set")
						return nil
					},
					RunPath: func(_ any, _ []string) error {
						t.Errorf("RunPath must not be called when RunGrammar is set")
						return nil
					},
					RunGrammar: func(_ any, _ *kong.Kong) error { return nil },
				})
			},
			wantCode: 0,
			noStdout: true,
			noStderr: true,
		},
		{
			name: "RunGrammar error maps to exit 1 on stderr",
			args: []string{"gfail"},
			register: func(r *Registry) {
				r.Register(&Command{
					Name:       "gfail",
					Help:       "Fails from RunGrammar.",
					RunGrammar: func(any, *kong.Kong) error { return errFake },
				})
			},
			wantCode:   1,
			wantStderr: "boom",
			noStdout:   true,
		},
		{
			name: "command without Run is reported",
			args: []string{"todo"},
			register: func(r *Registry) {
				r.Register(&Command{Name: "todo", Help: "Not implemented."})
			},
			wantCode:   1,
			wantStderr: `command "todo" is not implemented`,
			noStdout:   true,
		},
		{
			name: "panicking command run is reported as error, not a crash",
			args: []string{"boom"},
			register: func(r *Registry) {
				r.Register(&Command{
					Name: "boom",
					Help: "Panics when run.",
					Run: func(any) error {
						var fn func() // deliberately nil: calling it panics,
						fn()          // simulating a bug in a command implementation
						return nil
					},
				})
			},
			wantCode:   1,
			wantStderr: `command "boom" panicked`,
			noStdout:   true,
		},
		{
			name: "panic during parse is reported as error, not a crash",
			args: []string{"hooked"},
			register: func(r *Registry) {
				r.Register(&Command{
					Name: "hooked",
					Help: "Panics while kong applies the grammar.",
					Args: &panickingArgs{},
					Run:  func(any) error { return nil },
				})
			},
			wantCode:   1,
			wantStderr: "parse panicked",
			noStdout:   true,
		},
		{
			name: "registered command appears in help",
			args: []string{"--help"},
			register: func(r *Registry) {
				r.Register(&Command{Name: "echo", Help: "Echo a message."})
			},
			wantCode:   0,
			wantStdout: "echo",
			noStderr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.version != "" {
				old := Version
				Version = tt.version
				t.Cleanup(func() { Version = old })
			}
			reg := NewRegistry()
			if tt.register != nil {
				tt.register(reg)
			}
			code, stdout, stderr := runApp(t, tt.args, reg)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %q)", code, tt.wantCode, stderr)
			}
			if tt.wantStdout != "" && !strings.Contains(stdout, tt.wantStdout) {
				t.Errorf("stdout = %q, want substring %q", stdout, tt.wantStdout)
			}
			if tt.noStdout && stdout != "" {
				t.Errorf("stdout = %q, want empty", stdout)
			}
			if tt.wantStderr != "" && !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("stderr = %q, want substring %q", stderr, tt.wantStderr)
			}
			if tt.noStderr && stderr != "" {
				t.Errorf("stderr = %q, want empty", stderr)
			}
			if tt.check != nil {
				tt.check(t, code, stdout, stderr)
			}
		})
	}
}

// panickingArgs is a command args struct whose BeforeApply hook panics
// during k.Parse with a non-exitSignal value, simulating a panic inside
// kong parsing (e.g. a broken mapper or hook in a future command).
type panickingArgs struct{}

// BeforeApply panics while kong applies the grammar. The *kong.Context
// parameter is a bindable hook parameter (see kong callbacks).
func (panickingArgs) BeforeApply(*kong.Context) error { panic("parse boom") }

type fakeError struct{}

func (fakeError) Error() string { return "boom" }

var errFake = fakeError{}

func TestRegistryOrder(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	if got := len(reg.Commands()); got != 0 {
		t.Fatalf("new registry has %d commands, want 0", got)
	}
	reg.Register(&Command{Name: "a", Help: "A."})
	reg.Register(&Command{Name: "b", Help: "B."})
	got := reg.Commands()
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "b" {
		t.Fatalf("Commands() = %v, want [a b]", got)
	}
}

package commands

import (
	"fmt"
	"io"
	"strings"

	"github.com/alecthomas/kong"
	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/complete"
)

// CompleteArgs are the arguments of the complete command: the target
// shell. Optional so that a missing shell reaches the command's own
// validation (which lists the valid shells) instead of kong's generic
// missing-argument error.
type CompleteArgs struct {
	// Shell is the shell to generate the completion script for.
	Shell string `arg:"" optional:"" help:"Shell to generate the completion script for: zsh, bash, fish or powershell."`
}

// NewCompleteCommand returns the complete command (WP E12S2):
// `golock complete <shell>` prints the shell completion script for the
// current CLI grammar — subcommands incl. nested groups and aliases,
// static flags long+short, hidden entries excluded; value flags complete
// the flag name only. The grammar reaches the command through the
// RunGrammar hook (kong.Context embeds *kong.Kong). An invalid or
// missing shell is an error listing the four valid shells (the CLI error
// route maps it to stderr + exit 1).
func NewCompleteCommand(stdout io.Writer) *cli.Command {
	return &cli.Command{
		Name: "complete",
		Help: "Print a shell completion script (zsh, bash, fish, powershell).",
		Args: &CompleteArgs{},
		RunGrammar: func(args any, k *kong.Kong) error {
			ca, _ := args.(*CompleteArgs)
			if ca == nil || ca.Shell == "" {
				return fmt.Errorf("missing shell: expected one of %s", strings.Join(complete.Shells, ", "))
			}
			script, err := complete.Generate(ca.Shell, k)
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(stdout, script)
			return err
		},
	}
}

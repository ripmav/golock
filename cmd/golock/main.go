// Command golock is the thin entry point of the golock CLI (WP E3S1).
//
// All CLI logic lives in internal/cli; this main only wires the command
// registry and forwards the exit code to the OS. The version string is
// injected at build time:
//
//	go build -ldflags "-X github.com/ripmav/golock/internal/cli.Version=vX.Y.Z"
package main

import (
	"os"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/cli/commands"
)

func main() {
	registry := cli.NewRegistry()
	// WP E3S2: the load command (lazy registration via the E3S1
	// registry). E3S3-E3S6 register run/printenv/explain/init here.
	registry.Register(commands.NewLoadCommand(os.Stdout, os.Stderr))
	// WP E3S3: the run command (child process with injected variables).
	registry.Register(commands.NewRunCommand(os.Stdout, os.Stderr))
	// WP E3S4: the printenv and explain diagnostic commands.
	registry.Register(commands.NewPrintenvCommand(os.Stdout, os.Stderr))
	registry.Register(commands.NewExplainCommand(os.Stdout, os.Stderr))
	// WP E3S6: the init command (onboarding + .env.schema generation).
	registry.Register(commands.NewInitCommand(os.Stdout, os.Stderr))
	// WP E5S2: the key-management commands (file backend, ADR 0005).
	registry.Register(commands.NewGenerateKeyCommand(os.Stdout, os.Stderr))
	registry.Register(commands.NewListKeyCommand(os.Stdout, os.Stderr))
	registry.Register(commands.NewDeleteKeyCommand(os.Stdout, os.Stderr))
	// WP E5S4: the encryption commands (encrypt/reveal/lock).
	registry.Register(commands.NewEncryptCommand(os.Stdout, os.Stderr))
	registry.Register(commands.NewRevealCommand(os.Stdout, os.Stderr))
	registry.Register(commands.NewLockCommand(os.Stdout, os.Stderr))
	// WP E6S2: the freeze command (build-time frozen env artifact).
	registry.Register(commands.NewFreezeCommand(os.Stdout, os.Stderr))
	// WP E7S1: the scan command (leak prevention: resolved sensitive
	// values as substrings in the project files).
	registry.Register(commands.NewScanCommand(os.Stdout, os.Stderr))
	// WP E7S3: the audit command (code-vs-schema drift: env-var
	// references in the source code vs the schema keys).
	registry.Register(commands.NewAuditCommand(os.Stdout, os.Stderr))
	// WP E8S1: the flatten command (structural @import-graph flatten
	// into one directory; no value resolution, no plugin execution).
	registry.Register(commands.NewFlattenCommand(os.Stdout, os.Stderr))
	// WP E8S2: the codegen command (codegen decorators + built-in
	// emitters; @generateGoEnv). WP E8S3: the full documented emitter
	// set + the deprecated typegen alias command.
	registry.Register(commands.NewCodegenCommand(os.Stdout, os.Stderr))
	// WP E8S3: the deprecated typegen alias of the codegen command.
	registry.Register(commands.NewTypegenCommand(os.Stdout, os.Stderr))
	// WP E9S3: the cache command (status/clear/browser over the disk
	// cache of the current cache key).
	registry.Register(commands.NewCacheCommand(os.Stdout, os.Stderr))
	// WP E11S1: the proxy command group (credential-broker MITM proxy;
	// only the `run` subcommand exists in this story).
	registry.Register(commands.NewProxyCommand(os.Stdout, os.Stderr))
	// WP E12S2: the complete command (shell completion scripts from the
	// kong grammar model, via the RunGrammar hook).
	registry.Register(commands.NewCompleteCommand(os.Stdout))
	// WP E13S1: the migrate command (varlock → golock one-time conversion).
	registry.Register(commands.NewMigrateCommand(os.Stdout, os.Stderr))
	os.Exit(cli.New(registry).Run(os.Args[1:], os.Stdout, os.Stderr))
}

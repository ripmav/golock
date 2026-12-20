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
)

func main() {
	registry := cli.NewRegistry()
	// E3S2-E3S6 register functional commands here (load, run,
	// printenv, explain, init); E3S1 registers none.
	os.Exit(cli.New(registry).Run(os.Args[1:], os.Stdout, os.Stderr))
}

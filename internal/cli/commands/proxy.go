package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/proxy"
	"github.com/ripmav/golock/internal/resolve"
)

// ProxyCAEnvVar carries the ephemeral proxy CA certificate (PEM) to
// the child (D9 naming: GOLOCK_*). The child trusts this CA to
// validate the proxy's per-host certificates; the CA private key never
// leaves the proxy (secrets/certs stay in memory).
const ProxyCAEnvVar = "GOLOCK_PROXY_CA_PEM"

// ProxyArgs are the flags of the proxy command group (WP E11S1). Only
// the `run` subcommand exists in E11S1; start/rules/env/token/status/
// audit/reload/stop/prune are later stories (E11S2+).
type ProxyArgs struct {
	Run *ProxyRunArgs `cmd:"" help:"Run a command with credential-broker proxying (placeholders instead of secrets)."`
}

// ProxyRunArgs are the flags of `proxy run`.
type ProxyRunArgs struct {
	// Path is the data-source path (--path); empty selects the working
	// directory.
	Path string `name:"path" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// Env is the --env fallback for @currentEnv selection.
	Env string `name:"env" placeholder:"ENV" help:"Current environment (fallback for @currentEnv)."`
	// Redact selects the child-output redaction mode (same semantics
	// as run --redact): auto (TTY raw, pipe/redirect scrubbed,
	// _GOLOCK_REDACT_STDOUT may override stdout), force or off.
	Redact string `name:"redact" placeholder:"MODE" default:"auto" enum:"auto,force,off" help:"Child-output redaction: auto (TTY raw, pipes scrubbed), force, or off."`
	// Cmd is the child command with its arguments (kong passthrough).
	Cmd []string `arg:"" passthrough:"" required:"" placeholder:"CMD" help:"Command to run with the proxy wired in."`
}

// NewProxyCommand returns the proxy command (WP E11S1): a command
// group whose only subcommand in this story is `run`. `proxy run`
// loads and resolves the env-spec config, starts an ephemeral
// MITM credential-broker proxy (in-memory CA, per-host certificates)
// and starts the child with HTTP(S)_PROXY/NO_PROXY plus the CA wired
// in. Sensitive items reach the child as PLACEHOLDERS; the real values
// are injected only at the network boundary into verified public TLS
// hosts (see internal/proxy). The child's stdout/stderr pass through
// streamredaction pipes (defense in depth). The child exit code is
// propagated via cli.ExitError.
//
// Not in E11S1 scope (later stories): frozen-env loading, the other
// proxy subcommands, approvals, transforms, sandboxing.
func NewProxyCommand(stdout, stderr io.Writer) *cli.Command {
	return newProxyCommand(stdout, stderr, defaultIsTTY)
}

func newProxyCommand(stdout, stderr io.Writer, isTTY func(io.Writer) bool) *cli.Command {
	return &cli.Command{
		Name: "proxy",
		Help: "Credential-broker proxy for untrusted child processes.",
		Args: &ProxyArgs{},
		Run: func(args any) error {
			pa, ok := args.(*ProxyArgs)
			if !ok || pa.Run == nil {
				return fmt.Errorf("usage: golock proxy run [flags] -- <cmd> [args...]")
			}
			return runProxyRun(pa.Run, stdout, stderr, isTTY)
		},
	}
}

// runProxyRun is the `proxy run` implementation.
func runProxyRun(ra *ProxyRunArgs, stdout, stderr io.Writer, isTTY func(io.Writer) bool) error {
	cmdArgs := childArgs(ra.Cmd)
	if len(cmdArgs) == 0 {
		return fmt.Errorf("no command given (usage: golock proxy run [flags] -- <cmd> [args...])")
	}
	path := ra.Path
	if path == "" {
		path = "."
	}
	cfg, err := load.Load(path, load.LoadOptions{Env: ra.Env})
	if err != nil {
		return err
	}
	warn := func(format string, args ...any) {
		_, _ = fmt.Fprintf(stderr, "warning: "+format+"\n", args...)
	}
	for _, warning := range cfg.Warnings {
		warn("%s", warning)
	}
	res, err := resolve.NewEngine(newLockOption(stderr)).Resolve(cfg)
	if err != nil {
		// Resolve errors can quote raw values — scrub secrets.
		return scrubbedError(cfg, nil, err)
	}

	// Compile the proxy policy (rules, placeholders, egress modes).
	policy, err := proxy.NewPolicy(cfg, warn)
	if err != nil {
		return err
	}

	// Start the ephemeral broker proxy on a loopback port. Secrets are
	// handed to the server in memory only.
	server, err := proxy.NewServer(proxy.ServerOptions{
		Policy:  policy,
		Secrets: res,
		Warn:    warn,
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("proxy: listening: %w", err)
	}
	proxyURL := "http://" + ln.Addr().String()
	go func() { _ = server.Serve(ln) }()
	// The proxy shuts down with the command (the explicit close after
	// child.Run is the normal path; this defer covers early returns).
	defer func() { _ = server.Close() }()

	// Child wiring: PROXY/NO_PROXY + CA env; sensitive values are
	// replaced by their placeholders.
	childEnv := proxyChildEnv(res, policy, proxyURL, server.CA().PEM())

	stdoutW, drainStdout := newStreamWriter(cfg, res, ra.Redact, stdout, os.Getenv(RunRedactEnvVar), warn, isTTY)
	stderrW, drainStderr := newStreamWriter(cfg, res, ra.Redact, stderr, "", warn, isTTY)

	// shortcut: context.Background — no timeout/cancellation wiring;
	// signal forwarding is a documented follow-up (as in run).
	child := exec.CommandContext(context.Background(), cmdArgs[0], cmdArgs[1:]...)
	child.Env = childEnv
	child.Stdout = stdoutW
	child.Stderr = stderrW
	// shortcut: child stdin is not wired (as in run).

	err = child.Run()
	// The broker proxy shuts down with the child: no request may be
	// in flight after it exited.
	_ = server.Close()
	if err != nil {
		_, isExit := errors.AsType[*exec.ExitError](err)
		if drainErr := drainStreams(drainStdout, drainStderr); drainErr != nil && !isExit {
			return drainErr
		}
		if isExit {
			return &cli.ExitError{Code: childExitCode(child.ProcessState)}
		}
		return err
	}
	if err := drainStreams(drainStdout, drainStderr); err != nil {
		return err
	}
	return nil
}

// proxyChildEnv builds the child environment: the ambient environment
// plus the resolved values with the proxy wiring applied — sensitive
// items become their placeholders, omitted items are dropped,
// passthrough items keep their real value — plus HTTP(S)_PROXY,
// NO_PROXY and the CA certificate env var. Keys are sorted for
// deterministic output (as in run).
func proxyChildEnv(res resolve.Result, policy *proxy.Policy, proxyURL string, caPEM []byte) []string {
	env := make(map[string]string, len(os.Environ())+len(res)+8)
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			env[key] = value
		}
	}
	for key, value := range res {
		ip := policy.Item(key)
		if ip == nil {
			env[key] = value
			continue
		}
		switch {
		case ip.Internal:
			// Internal items are excluded from the child.
			continue
		case ip.Mode == envspec.ProxyModeOmit:
			continue
		case ip.Mode == envspec.ProxyModePassthrough:
			env[key] = value
		case ip.Sensitive && ip.Placeholder != "":
			// The child never sees the secret — only the placeholder.
			env[key] = ip.Placeholder
		default:
			env[key] = value
		}
	}
	// Proxy wiring (upper + lower case for broad tool compatibility).
	env["HTTP_PROXY"] = proxyURL
	env["HTTPS_PROXY"] = proxyURL
	env["http_proxy"] = proxyURL
	env["https_proxy"] = proxyURL
	env["NO_PROXY"] = "localhost,127.0.0.1,::1"
	env["no_proxy"] = env["NO_PROXY"]
	env[ProxyCAEnvVar] = string(caPEM)
	env[RunEnvMarker] = "1"
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(env))
	for _, key := range keys {
		out = append(out, key+"="+env[key])
	}
	return out
}

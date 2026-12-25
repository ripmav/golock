package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/proxy"
	"github.com/ripmav/golock/internal/resolve"
)

// ProxyCAEnvVar carries the ephemeral proxy CA certificate (PEM) to
// the child (D9 naming: GOLOCK_*). The child trusts this CA to
// validate the proxy's per-host certificates; the CA private key never
// leaves the proxy (secrets stay in memory; the daemon publishes only
// the CA certificate PEM, 0600, for attaching children).
const ProxyCAEnvVar = "GOLOCK_PROXY_CA_PEM"

// ProxyArgs are the flags of the proxy command group. E11S1 added
// `run`; E11S2 adds the session/daemon surface: `start`, `stop`,
// `status`, `audit`, `reload`, `grant` and the internal `daemon`
// (the foreground process `proxy start` spawns). E11S3 adds `schemes`
// (the transform scheme registry listing); transforms are
// schema-driven (`transform={scheme=…}` on a rule — no run flags).
// `token` and the data-plane tunnel are E11S4.
type ProxyArgs struct {
	Run     *ProxyRunArgs     `cmd:"" help:"Run a command with credential-broker proxying (placeholders instead of secrets); attaches to a running daemon when one exists for the directory."`
	Start   *ProxyStartArgs   `cmd:"" help:"Start the background proxy daemon for a directory."`
	Stop    *ProxyStopArgs    `cmd:"" help:"Stop the proxy daemon for a directory."`
	Status  *ProxyStatusArgs  `cmd:"" help:"Show the proxy session and daemon status for a directory."`
	Audit   *ProxyAuditArgs   `cmd:"" help:"Show the session audit log (coordinates and decisions, never values)."`
	Reload  *ProxyReloadArgs  `cmd:"" help:"Hot reload the running daemon (human terminal only; agent reloads are refused and logged)."`
	Grant   *ProxyGrantArgs   `cmd:"" help:"Manage standing approval grants (persistent approvals)."`
	Schemes *ProxySchemesArgs `cmd:"" help:"List the registered transform schemes (transform={scheme=…})."`
	Daemon  *ProxyDaemonArgs  `cmd:"" help:"Internal: run the proxy daemon in the foreground (spawned by proxy start)."`
}

// proxyPathArgs are the flags shared by the directory-scoped proxy
// subcommands.
type proxyPathArgs struct {
	// Path is the data-source path (--path); empty selects the working
	// directory.
	Path string `name:"path" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// Env is the --env fallback for @currentEnv selection.
	Env string `name:"env" placeholder:"ENV" help:"Current environment (fallback for @currentEnv)."`
	// StateDir overrides the proxy state root (sessions, audit,
	// grants); default $GOLOCK_PROXY_STATE_DIR, else
	// $XDG_STATE_HOME/golock/proxy (else ~/.local/state/golock/proxy).
	StateDir string `name:"state-dir" placeholder:"DIR" help:"Proxy state root (default $GOLOCK_PROXY_STATE_DIR or $XDG_STATE_HOME/golock/proxy)."`
}

// ProxyRunArgs are the flags of `proxy run`.
type ProxyRunArgs struct {
	proxyPathArgs
	// Redact selects the child-output redaction mode (same semantics
	// as run --redact): auto (TTY raw, pipe/redirect scrubbed,
	// _GOLOCK_REDACT_STDOUT may override stdout), force or off.
	Redact string `name:"redact" placeholder:"MODE" default:"auto" enum:"auto,force,off" help:"Child-output redaction: auto (TTY raw, pipes scrubbed), force, or off."`
	// Cmd is the child command with its arguments (kong passthrough).
	Cmd []string `arg:"" passthrough:"" required:"" placeholder:"CMD" help:"Command to run with the proxy wired in."`
}

// ProxyStartArgs are the flags of `proxy start`.
type ProxyStartArgs struct {
	proxyPathArgs
}

// ProxyStopArgs are the flags of `proxy stop`.
type ProxyStopArgs struct {
	proxyPathArgs
}

// ProxyStatusArgs are the flags of `proxy status`.
type ProxyStatusArgs struct {
	proxyPathArgs
}

// ProxyAuditArgs are the flags of `proxy audit`.
type ProxyAuditArgs struct {
	proxyPathArgs
	// Tail bounds the shown entries (newest first on screen: the last
	// N entries in file order).
	Tail int `name:"tail" default:"20" help:"Show the last N audit entries."`
	// JSON prints the raw NDJSON entries instead of the table.
	JSON bool `name:"json" help:"Print raw NDJSON entries."`
}

// ProxyReloadArgs are the flags of `proxy reload`.
type ProxyReloadArgs struct {
	proxyPathArgs
}

// ProxyGrantArgs is the `proxy grant` group (add/list/revoke).
type ProxyGrantArgs struct {
	Add    *ProxyGrantAddArgs    `cmd:"" help:"Create a standing grant (persistent approval)."`
	List   *ProxyGrantListArgs   `cmd:"" help:"List the standing grants."`
	Revoke *ProxyGrantRevokeArgs `cmd:"" help:"Revoke a standing grant by key."`
}

// ProxyGrantAddArgs are the flags of `proxy grant add`. The endpoint
// path scope is --url-path (not --path, which names the project data
// source — documented CLI decision).
type ProxyGrantAddArgs struct {
	proxyPathArgs
	// Rule is the approving rule's stable ID (from `proxy status`
	// rules or the schema; grant keys are anchored on it).
	Rule string `name:"rule" placeholder:"ID" required:"" help:"Approving rule ID (see the schema's @proxy rule)."`
	// Each is the grant granularity (host/endpoint/request).
	Each string `name:"each" placeholder:"GRANULARITY" default:"host" enum:"host,endpoint,request" help:"Grant granularity: host, endpoint or request."`
	// Host scopes the grant.
	Host string `name:"host" placeholder:"HOST" required:"" help:"Host the grant covers."`
	// URLPath scopes endpoint/request grants (the canonicalized
	// request path).
	URLPath string `name:"url-path" placeholder:"PATH" help:"Request path scope (endpoint/request grants)."`
	// Method scopes request grants.
	Method string `name:"method" placeholder:"METHOD" help:"Method scope (request grants)."`
	// BodyHash scopes request grants (hex SHA-256 of the body).
	BodyHash string `name:"body-hash" placeholder:"HASH" help:"Body-hash scope (request grants)."`
	// Lifetime is the grant lifetime.
	Lifetime string `name:"lifetime" placeholder:"LIFETIME" default:"session" enum:"once,session,duration" help:"Grant lifetime: once, session or duration."`
	// Duration is the requested duration (duration lifetime).
	Duration string `name:"duration" placeholder:"DURATION" help:"Duration (duration lifetime, e.g. 30m; capped by the rule's maxDuration)."`
	// SessionID binds session-lifetime grants (default: the live
	// daemon's session).
	SessionID string `name:"session" placeholder:"ID" help:"Session ID for session-lifetime grants (default: the live daemon's session)."`
}

// ProxyGrantListArgs are the flags of `proxy grant list`.
type ProxyGrantListArgs struct {
	proxyPathArgs
}

// ProxyGrantRevokeArgs are the flags of `proxy grant revoke`.
type ProxyGrantRevokeArgs struct {
	proxyPathArgs
	// Key is the grant key to revoke.
	Key string `name:"key" placeholder:"KEY" required:"" help:"Grant key to revoke (see proxy grant list)."`
}

// ProxyDaemonArgs are the flags of the internal `proxy daemon`.
type ProxyDaemonArgs struct {
	proxyPathArgs
}

// ProxySchemesArgs are the flags of `proxy schemes` (no flags: the
// listing reads the in-process scheme registry).
type ProxySchemesArgs struct{}

// NewProxyCommand returns the proxy command (WP E11S1/E11S2/E11S3).
func NewProxyCommand(stdout, stderr io.Writer) *cli.Command {
	return newProxyCommand(stdout, stderr, defaultIsTTY, humanTerminal, sendSIGHUP)
}

func newProxyCommand(stdout, stderr io.Writer, isTTY func(io.Writer) bool, humanTTY func(io.Writer) bool, sighup func(pid int) error) *cli.Command {
	// RunPath dispatches on the SELECTED nested command: kong
	// pre-allocates every pointer cmd field of ProxyArgs, so the
	// fields themselves cannot reveal the selection (documented CLI
	// decision, docs/tasks/E11S2.log.md).
	return &cli.Command{
		Name: "proxy",
		Help: "Credential-broker proxy for untrusted child processes.",
		Args: &ProxyArgs{},
		RunPath: func(args any, selected []string) error {
			pa, ok := args.(*ProxyArgs)
			if !ok || len(selected) == 0 {
				return fmt.Errorf("usage: golock proxy <run|start|stop|status|audit|reload|grant|schemes>")
			}
			if len(selected) == 1 {
				switch selected[0] {
				case "run":
					return runProxyRun(pa.Run, stdout, stderr, isTTY)
				case "start":
					return runProxyStart(pa.Start, stdout, stderr)
				case "stop":
					return runProxyStop(pa.Stop, stdout)
				case "status":
					return runProxyStatus(pa.Status, stdout)
				case "audit":
					return runProxyAudit(pa.Audit, stdout)
				case "reload":
					return runProxyReload(pa.Reload, stdout, stderr, humanTTY, sighup)
				case "grant":
					return fmt.Errorf("usage: golock proxy grant <add|list|revoke>")
				case "schemes":
					return runProxySchemes(pa.Schemes, stdout)
				case "daemon":
					return runProxyDaemon(pa.Daemon, stderr)
				}
			}
			if len(selected) == 2 && selected[0] == "grant" {
				switch selected[1] {
				case "add":
					return runProxyGrantAdd(pa.Grant.Add, stdout)
				case "list":
					return runProxyGrantList(pa.Grant.List, stdout)
				case "revoke":
					return runProxyGrantRevoke(pa.Grant.Revoke, stdout)
				}
			}
			return fmt.Errorf("usage: golock proxy <run|start|stop|status|audit|reload|grant|schemes>")
		},
	}
}

// proxyStateRoot resolves the state root: the --state-dir flag wins,
// else the default root.
func proxyStateRoot(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	return proxy.DefaultStateRoot()
}

// openProxyStore opens the session store for the data source path
// under the state root (flag or default).
func openProxyStore(path, stateDir string) (*proxy.SessionStore, error) {
	root, err := proxyStateRoot(stateDir)
	if err != nil {
		return nil, err
	}
	if path == "" {
		path = "."
	}
	return proxy.NewSessionStore(root, path)
}

// loadProxySource loads and resolves the data source (shared by run,
// start and daemon).
func loadProxySource(pa proxyPathArgs, stderr io.Writer, warn func(format string, args ...any)) (*load.Config, resolve.Result, error) {
	path := pa.Path
	if path == "" {
		path = "."
	}
	cfg, err := load.Load(path, load.LoadOptions{Env: pa.Env})
	if err != nil {
		return nil, nil, err
	}
	for _, warning := range cfg.Warnings {
		warn("%s", warning)
	}
	res, err := resolve.NewEngine(newLockOption(stderr)).Resolve(cfg)
	if err != nil {
		// Resolve errors can quote raw values — scrub secrets.
		return nil, nil, scrubbedError(cfg, nil, err)
	}
	return cfg, res, nil
}

// runProxyRun is the `proxy run` implementation: it attaches to a
// live daemon for the directory when one runs (E11S2), else it starts
// an inline broker proxy with a durable session record, the per-session
// audit log and the standing grants.
func runProxyRun(ra *ProxyRunArgs, stdout, stderr io.Writer, isTTY func(io.Writer) bool) error {
	cmdArgs := childArgs(ra.Cmd)
	if len(cmdArgs) == 0 {
		return fmt.Errorf("no command given (usage: golock proxy run [flags] -- <cmd> [args...])")
	}
	warn := func(format string, args ...any) {
		_, _ = fmt.Fprintf(stderr, "warning: "+format+"\n", args...)
	}
	cfg, res, err := loadProxySource(ra.proxyPathArgs, stderr, warn)
	if err != nil {
		return err
	}

	// State (session/audit/grants): best effort for inline runs — an
	// unwritable state root degrades to a warning (the broker still
	// runs; approvals stay fail-closed without a grant store).
	store, storeErr := openProxyStore(ra.Path, ra.StateDir)
	if storeErr != nil {
		warn("proxy state unavailable (%v); running without session record and audit log", storeErr)
		store = nil
	}

	// Attach to a live daemon for this directory, when one runs — and
	// only when the daemon's session shows NO schema drift. The schema
	// fingerprint is suffix-dependent (generic placeholders embed the
	// per-run suffix), so the comparison recompiles the current schema
	// with the daemon's run suffix — the same mechanism hot reload
	// uses. Equal fingerprints mean the daemon's rules and
	// child-visible surface still describe the current schema. On drift
	// (or an unreadable session record) the attach is refused and the
	// run continues inline with a freshly compiled policy: attaching to
	// a drifted daemon would hand the child the REAL values of items
	// the session record does not know (proxyChildEnvAttach falls
	// through to the raw value) or the wrong decisions for the rest.
	// daemonLive records that a live daemon owns this directory's state
	// directory: the inline fallback below must then leave the daemon's
	// session record untouched (overwriting it would let a later run
	// silently attach to the daemon with a record the daemon's policy
	// cannot serve).
	daemonLive := false
	if store != nil {
		if info, err := store.LiveDaemon(context.Background()); err != nil {
			warn("daemon probe failed: %v", err)
		} else if info != nil {
			daemonLive = true
			sess, serr := store.LoadSession()
			if serr != nil {
				warn("daemon session record unreadable (%v); running inline", serr)
			} else if sess.ID != info.SessionID {
				// The record does not belong to the live daemon (a
				// stale or foreign record): attaching would wire the
				// child to a daemon whose policy the record does not
				// describe. Refuse regardless of the fingerprint.
				warn("daemon session record (%s) does not belong to the live daemon (%s): attach refused, running inline; restart the daemon (proxy stop + proxy start) to reconcile",
					sess.ID, info.SessionID)
			} else if drift, derr := sessionDrift(sess, cfg); derr != nil {
				warn("daemon comparison policy unusable (%v); running inline", derr)
			} else if drift {
				warn("daemon schema drift (session fingerprint %s): attach refused, running inline; restart the daemon (proxy stop + proxy start) to apply the schema changes",
					shortFP(sess.Fingerprint))
			} else {
				return runProxyAttach(ra, store, info, sess, cfg, res, stdout, stderr, isTTY, warn)
			}
		}
	}

	// Compile the proxy policy for the inline run (rules, placeholders,
	// egress modes): a fresh placeholder suffix — this run mints its
	// own placeholders.
	policy, err := proxy.NewPolicy(cfg, warn)
	if err != nil {
		return err
	}

	// Durable session record + audit log for this run.
	var (
		audit   *proxy.AuditLogger
		sessID  string
		grants  *proxy.GrantStore
		cleanup []func()
	)
	if store != nil {
		if daemonLive {
			// A live daemon owns this directory's session record: the
			// inline fallback must NOT overwrite it (a later run's
			// attach gate and drift check compare against it) and
			// must not end it. The standing grants are shared per rule
			// ID and stay open; this run carries no session record,
			// hence no session audit lifecycle.
			if gs, err := proxy.NewGrantStore(store.GrantsFile()); err != nil {
				warn("grant store: %v", err)
			} else {
				grants = gs
			}
		} else {
			sess := proxy.SessionFromPolicy(uuid.NewString(), store.Dir(), policy)
			if err := store.SaveSession(sess); err != nil {
				warn("session record: %v", err)
			} else {
				sessID = sess.ID
				a, err := proxy.NewAuditLogger(store.AuditFile(), sess.ID)
				if err != nil {
					warn("audit log: %v", err)
				} else {
					audit = a
					_ = a.Log(proxy.AuditEntry{Decision: proxy.AuditSessionStart, Reason: "inline run"})
					cleanup = append(cleanup, func() {
						_ = a.Log(proxy.AuditEntry{Decision: proxy.AuditSessionEnd, Reason: "run exit"})
						_ = a.Close()
					})
				}
				if gs, err := proxy.NewGrantStore(store.GrantsFile()); err != nil {
					warn("grant store: %v", err)
				} else {
					grants = gs
				}
				cleanup = append(cleanup, func() { _ = store.EndSession() })
			}
		}
	}

	// Start the ephemeral broker proxy on a loopback port. Secrets are
	// handed to the server in memory only.
	server, err := proxy.NewServer(proxy.ServerOptions{
		Policy:    policy,
		Secrets:   res,
		Warn:      warn,
		Audit:     audit,
		SessionID: sessID,
		Grants:    grants,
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
	defer func() {
		_ = server.Close()
		for _, c := range slices.Backward(cleanup) {
			c()
		}
	}()

	// Child wiring: PROXY/NO_PROXY + CA env; sensitive values are
	// replaced by their placeholders.
	childEnv := proxyChildEnv(res, policy, proxyURL, server.CA().PEM())
	return runChildWithEnv(childEnv, ra, cfg, res, stdout, stderr, isTTY, warn)
}

// runProxyAttach wires the child to a live daemon for the directory:
// the daemon's proxy URL and its published CA certificate; the
// child-visible placeholder surface comes from the daemon's durable
// session record (the daemon substitutes with ITS secrets at the
// network boundary). The caller has already verified that the session
// fingerprint matches the freshly compiled policy (no schema drift),
// so every resolved item is known to the session record.
func runProxyAttach(ra *ProxyRunArgs, store *proxy.SessionStore, info *proxy.DaemonInfo, sess *proxy.Session, cfg *load.Config, res resolve.Result, stdout, stderr io.Writer, isTTY func(io.Writer) bool, warn func(format string, args ...any)) error {
	caPEM, err := os.ReadFile(store.CAFile())
	if err != nil {
		return fmt.Errorf("proxy: reading the daemon CA certificate: %w", err)
	}
	proxyURL := fmt.Sprintf("http://%s:%d", info.Host, info.Port)
	childEnv := proxyChildEnvAttach(res, sess, proxyURL, caPEM)
	return runChildWithEnv(childEnv, ra, cfg, res, stdout, stderr, isTTY, warn)
}

// runChildWithEnv starts the child with the given environment,
// stream redaction and exit-code propagation (shared by the inline
// and the attach paths).
func runChildWithEnv(childEnv []string, ra *ProxyRunArgs, cfg *load.Config, res resolve.Result, stdout, stderr io.Writer, isTTY func(io.Writer) bool, warn func(format string, args ...any)) error {
	cmdArgs := childArgs(ra.Cmd)
	stdoutW, drainStdout := newStreamWriter(cfg, res, ra.Redact, stdout, os.Getenv(RunRedactEnvVar), warn, isTTY)
	stderrW, drainStderr := newStreamWriter(cfg, res, ra.Redact, stderr, "", warn, isTTY)

	// shortcut: context.Background — no timeout/cancellation wiring;
	// signal forwarding is a documented follow-up (as in run).
	child := exec.CommandContext(context.Background(), cmdArgs[0], cmdArgs[1:]...)
	child.Env = childEnv
	child.Stdout = stdoutW
	child.Stderr = stderrW
	// shortcut: child stdin is not wired (as in run).

	err := child.Run()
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

// runProxyStart spawns the daemon for the directory and waits until it
// is live.
func runProxyStart(args *ProxyStartArgs, stdout, stderr io.Writer) error {
	store, err := openProxyStore(args.Path, args.StateDir)
	if err != nil {
		return err
	}
	warn := func(format string, args ...any) {
		_, _ = fmt.Fprintf(stderr, "warning: "+format+"\n", args...)
	}
	// NOTE (documented limitation, E11S2 bug review round 1): the
	// check-then-spawn below is racy — two concurrent `proxy start`
	// calls can both pass the probe and spawn daemons; the loser's
	// daemon.json/ca.pem is overwritten and the orphan serves with
	// secrets, unrecorded. A lockfile (flock) around the spawn would
	// close it; deferred (narrow operator-error window, E11S4 owns the
	// daemon security surface) — see docs/tasks/E11S2.log.md.
	if live, err := store.LiveDaemon(context.Background()); err == nil && live != nil {
		return fmt.Errorf("proxy: a daemon already runs for %s (session %s, http://%s:%d)", store.Dir(), live.SessionID, live.Host, live.Port)
	}
	// Validate the schema BEFORE daemonizing (a broken schema must
	// not spawn a dying daemon).
	if _, _, err := loadProxySource(args.proxyPathArgs, stderr, warn); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("proxy: locating the golock executable: %w", err)
	}
	logFile, err := os.OpenFile(store.DaemonLogFile(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("proxy: opening the daemon log: %w", err)
	}
	defer func() { _ = logFile.Close() }()
	daemonArgs := []string{"proxy", "daemon", "--path", store.Dir()}
	if args.Env != "" {
		daemonArgs = append(daemonArgs, "--env", args.Env)
	}
	if args.StateDir != "" {
		daemonArgs = append(daemonArgs, "--state-dir", args.StateDir)
	}
	cmd := exec.Command(exe, daemonArgs...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	cmd.Env = os.Environ()
	setDetached(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("proxy: starting the daemon: %w", err)
	}
	// Wait until the daemon is live (it writes its coordinates once
	// the port is known).
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		info, err := store.LiveDaemon(context.Background())
		if err != nil {
			return err
		}
		if info != nil {
			_, _ = fmt.Fprintf(stdout, "proxy daemon started: session %s, proxy http://%s:%d, log %s\n",
				info.SessionID, info.Host, info.Port, store.DaemonLogFile())
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("proxy: the daemon did not become live within 10s (see %s)", store.DaemonLogFile())
}

// runProxyStop signals the daemon for the directory and waits for it
// to disappear.
func runProxyStop(args *ProxyStopArgs, stdout io.Writer) error {
	store, err := openProxyStore(args.Path, args.StateDir)
	if err != nil {
		return err
	}
	info, err := store.LiveDaemon(context.Background())
	if err != nil {
		return err
	}
	if info == nil {
		_, _ = fmt.Fprintf(stdout, "no proxy daemon running for %s\n", store.Dir())
		return nil
	}
	if err := terminatePID(info.PID); err != nil {
		return err
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		live, err := store.LiveDaemon(context.Background())
		if err != nil {
			return err
		}
		if live == nil {
			_, _ = fmt.Fprintf(stdout, "proxy daemon stopped (was session %s)\n", info.SessionID)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("proxy: the daemon (pid %d) did not stop within 5s", info.PID)
}

// runProxyStatus prints the session/daemon status of the directory.
func runProxyStatus(args *ProxyStatusArgs, stdout io.Writer) error {
	store, err := openProxyStore(args.Path, args.StateDir)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "directory: %s\nstate:     %s\n", store.Dir(), store.StateDir())
	info, err := store.LiveDaemon(context.Background())
	if err != nil {
		return err
	}
	if info == nil {
		_, _ = fmt.Fprintf(stdout, "daemon:    not running\n")
		if sess, serr := store.LoadSession(); serr == nil {
			state := "ended"
			if sess.EndedAt.IsZero() {
				state = "open (no daemon)"
			}
			_, _ = fmt.Fprintf(stdout, "session:   %s (%s, started %s)\n", sess.ID, state, sess.StartedAt.Format(time.RFC3339))
		}
		return nil
	}
	sess, serr := store.LoadSession()
	_, _ = fmt.Fprintf(stdout, "daemon:    running (pid %d, http://%s:%d, started %s)\n",
		info.PID, info.Host, info.Port, info.StartedAt.Format(time.RFC3339))
	if serr == nil {
		_, _ = fmt.Fprintf(stdout, "session:   %s\negress:    %s\nreload:    %s\nfingerprint: %s\n",
			sess.ID, sess.Egress, sess.Reload, sess.Fingerprint)
	}
	return nil
}

// runProxyAudit prints the audit log tail (table or raw NDJSON). The
// log carries coordinates and decisions only — never values.
func runProxyAudit(args *ProxyAuditArgs, stdout io.Writer) error {
	store, err := openProxyStore(args.Path, args.StateDir)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(store.AuditFile())
	if err != nil {
		if os.IsNotExist(err) {
			_, _ = fmt.Fprintf(stdout, "no audit log for %s\n", store.Dir())
			return nil
		}
		return err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	tail := args.Tail
	if tail <= 0 {
		tail = 20
	}
	if len(lines) > tail {
		lines = lines[len(lines)-tail:]
	}
	for _, line := range lines {
		if line == "" {
			continue
		}
		if args.JSON {
			_, _ = fmt.Fprintln(stdout, line)
			continue
		}
		e, err := proxy.ParseAuditEntry(line)
		if err != nil {
			// Unparseable line: show it raw (the log is append-only;
			// never hide data).
			_, _ = fmt.Fprintln(stdout, line)
			continue
		}
		keys := strings.Join(e.Keys, ",")
		_, _ = fmt.Fprintf(stdout, "%s  %-16s %-6s %-24s host=%s rule=%s keys=%s %s\n",
			e.Time.Local().Format("2006-01-02 15:04:05"), e.Decision, e.Method, e.Path,
			e.Host, e.Rule, keys, e.Reason)
	}
	return nil
}

// runProxyReload hot reloads the daemon. The reload is HUMAN-TERMINAL
// ONLY: a reload from a non-terminal (agent) context is refused and
// logged to the session audit log (§7.2). The gate is a REAL terminal
// check (humanTerminal), not the coarse char-device approximation
// (defaultIsTTY): /dev/null stdin (systemd, nohup, CI) is refused. The
// daemon then re-validates the reload mode and the schema fingerprint
// (CheckReload); a drift refuses the reload and is logged there too.
func runProxyReload(args *ProxyReloadArgs, stdout, stderr io.Writer, humanTTY func(io.Writer) bool, sighup func(pid int) error) error {
	store, err := openProxyStore(args.Path, args.StateDir)
	if err != nil {
		return err
	}
	// The terminal gate comes FIRST: an agent-initiated reload is
	// refused and logged, daemon or no daemon.
	if !humanTTY(os.Stdin) {
		logReloadRefusal(store, "agent-initiated reload refused (not a human terminal)")
		return fmt.Errorf("proxy: reload refused: not a human terminal (agent reloads are refused and logged)")
	}
	info, err := store.LiveDaemon(context.Background())
	if err != nil {
		return err
	}
	if info == nil {
		return fmt.Errorf("proxy: no daemon running for %s (nothing to reload)", store.Dir())
	}
	if err := sighup(info.PID); err != nil {
		return fmt.Errorf("proxy: signalling the daemon: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "reload signal sent to daemon (pid %d); the daemon validates the reload mode and the schema fingerprint\n", info.PID)
	return nil
}

// logReloadRefusal appends a refusal entry to the session audit log
// (best effort: a missing state root only warns).
func logReloadRefusal(store *proxy.SessionStore, reason string) {
	sess, err := store.LoadSession()
	if err != nil {
		return
	}
	a, err := proxy.NewAuditLogger(store.AuditFile(), sess.ID)
	if err != nil {
		return
	}
	defer func() { _ = a.Close() }()
	_ = a.Log(proxy.AuditEntry{Decision: proxy.AuditReloadRefused, Reason: reason})
}

// runProxyGrantAdd creates a standing grant. The rule must exist in
// the schema (its maxDuration caps duration grants); session grants
// bind to the live daemon's session unless --session is given.
func runProxyGrantAdd(args *ProxyGrantAddArgs, stdout io.Writer) error {
	store, err := openProxyStore(args.Path, args.StateDir)
	if err != nil {
		return err
	}
	lifetime, err := proxy.ParseApprovalLifetime(args.Lifetime)
	if err != nil {
		return err
	}
	// The rule's schema maxDuration caps duration grants: resolve the
	// rule from the schema.
	warn := func(format string, a ...any) {}
	cfg, _, err := loadProxySource(args.proxyPathArgs, io.Discard, warn)
	if err != nil {
		return err
	}
	policy, err := proxy.NewPolicy(cfg, warn)
	if err != nil {
		return err
	}
	var maxDuration time.Duration
	var found bool
	for _, r := range policy.Rules() {
		if r.ID == args.Rule {
			found = true
			if r.Approval != nil {
				maxDuration = r.Approval.MaxDuration
			}
			break
		}
	}
	if !found {
		return fmt.Errorf("proxy: rule %q not found in the schema (grant keys are anchored on compiled rule IDs)", args.Rule)
	}
	sessionID := args.SessionID
	if lifetime == proxy.ApprovalSession && sessionID == "" {
		if info, err := store.LiveDaemon(context.Background()); err == nil && info != nil {
			sessionID = info.SessionID
		}
	}
	var duration time.Duration
	if lifetime == proxy.ApprovalDuration {
		if args.Duration == "" {
			return fmt.Errorf("proxy: duration grants require --duration")
		}
		if duration, err = time.ParseDuration(args.Duration); err != nil {
			return fmt.Errorf("proxy: invalid --duration %q", args.Duration)
		}
	}
	gs, err := proxy.NewGrantStore(store.GrantsFile())
	if err != nil {
		return err
	}
	g, err := gs.Grant(proxy.GrantSpec{
		RuleID:      args.Rule,
		Each:        args.Each,
		Host:        args.Host,
		Path:        args.URLPath,
		Method:      args.Method,
		BodyHash:    args.BodyHash,
		Lifetime:    lifetime,
		SessionID:   sessionID,
		Duration:    duration,
		MaxDuration: maxDuration,
	}, time.Now())
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "grant created: %s\n", g.Key)
	return nil
}

// runProxyGrantList lists the standing grants.
func runProxyGrantList(args *ProxyGrantListArgs, stdout io.Writer) error {
	store, err := openProxyStore(args.Path, args.StateDir)
	if err != nil {
		return err
	}
	gs, err := proxy.NewGrantStore(store.GrantsFile())
	if err != nil {
		return err
	}
	grants := gs.List()
	if len(grants) == 0 {
		_, _ = fmt.Fprintf(stdout, "no standing grants for %s\n", store.Dir())
		return nil
	}
	_, _ = fmt.Fprintf(stdout, "%-48s %-16s %-8s %-22s %s\n", "KEY", "RULE", "EACH", "LIFETIME", "SCOPE")
	for _, g := range grants {
		scope := g.Host
		if g.Path != "" {
			scope += " " + g.Path
		}
		if g.Method != "" {
			scope += " " + g.Method
		}
		if g.BodyHash != "" {
			scope += " body=" + g.BodyHash
		}
		if g.Lifetime == proxy.ApprovalDuration && !g.ExpiresAt.IsZero() {
			scope += " until=" + g.ExpiresAt.Format(time.RFC3339)
		}
		if g.Used {
			scope += " [used]"
		}
		_, _ = fmt.Fprintf(stdout, "%-48s %-16s %-8s %-22s %s\n", g.Key, g.RuleID, g.Each, g.Lifetime.String(), scope)
	}
	return nil
}

// runProxyGrantRevoke removes a standing grant.
func runProxyGrantRevoke(args *ProxyGrantRevokeArgs, stdout io.Writer) error {
	store, err := openProxyStore(args.Path, args.StateDir)
	if err != nil {
		return err
	}
	gs, err := proxy.NewGrantStore(store.GrantsFile())
	if err != nil {
		return err
	}
	found, err := gs.Revoke(args.Key)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("proxy: no grant with key %q", args.Key)
	}
	_, _ = fmt.Fprintf(stdout, "grant revoked: %s\n", args.Key)
	return nil
}

// runProxySchemes lists the registered transform schemes (E11S3): the
// built-ins plus anything a plugin registered through
// RegisterProxyTransformScheme at startup. Transform selection itself
// is schema-driven (`transform={scheme=…}` on a @proxy rule) — the
// CLI only surfaces the registry for discovery.
func runProxySchemes(_ *ProxySchemesArgs, stdout io.Writer) error {
	schemes := proxy.ProxyTransformSchemes()
	if len(schemes) == 0 {
		_, _ = fmt.Fprintf(stdout, "no transform schemes registered\n")
		return nil
	}
	_, _ = fmt.Fprintf(stdout, "%-16s %s\n", "SCHEME", "DESCRIPTION")
	for _, s := range schemes {
		_, _ = fmt.Fprintf(stdout, "%-16s %s\n", s.Name, s.Description)
	}
	return nil
}

// runProxyDaemon runs the daemon in the foreground (spawned by
// `proxy start`): it owns the session, the audit log, the standing
// grants and the proxy; SIGHUP triggers a (gated) hot reload,
// SIGINT/SIGTERM stop it.
func runProxyDaemon(args *ProxyDaemonArgs, stderr io.Writer) error {
	warn := func(format string, a ...any) {
		_, _ = fmt.Fprintf(stderr, "warning: "+format+"\n", a...)
	}
	store, err := openProxyStore(args.Path, args.StateDir)
	if err != nil {
		return err
	}
	cfg, res, err := loadProxySource(args.proxyPathArgs, stderr, warn)
	if err != nil {
		return err
	}
	policy, err := proxy.NewPolicy(cfg, warn)
	if err != nil {
		return err
	}
	// The reload function re-loads + re-resolves and recompiles with
	// the RUNNING run suffix (the children hold the old placeholders:
	// a reload must not mint new ones).
	reloadFn := func(context.Context) (*proxy.Policy, map[string]string, error) {
		cfg2, res2, err := loadProxySource(args.proxyPathArgs, stderr, warn)
		if err != nil {
			return nil, nil, err
		}
		p2, err := proxy.NewPolicyWithOptions(cfg2, warn, proxy.NewPolicyOptions{RunSuffix: policy.RunSuffix()})
		if err != nil {
			return nil, nil, err
		}
		return p2, res2, nil
	}
	// Automatic reloads (reload="auto") poll the data source for
	// changes; the fingerprint check still gates every swap.
	autoInterval := time.Duration(0)
	if policy.Reload() == envspec.ReloadAuto {
		autoInterval = 5 * time.Second
	}
	d, err := proxy.StartDaemon(proxy.DaemonOptions{
		Store:              store,
		Policy:             policy,
		Secrets:            res,
		Reload:             reloadFn,
		Warn:               warn,
		AutoReloadInterval: autoInterval,
		SchemaChanged:      dataSourceChanged(args.proxyPathArgs),
	})
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	// Serve until Stop (signals) or a listener error.
	serveErr := make(chan error, 1)
	go func() { serveErr <- d.Serve() }()
	go d.AutoReload(ctx)

	hup := waitForSIGHUP()
	term := waitForTerminate()
	if hup == nil {
		warn("SIGHUP is unavailable on this platform; reload via restart")
	}
	for {
		select {
		case err := <-serveErr:
			_ = d.Stop()
			if err != nil {
				return err
			}
			return nil
		case <-hup:
			if err := d.Reload(ctx); err != nil {
				warn("%v", err)
			}
		case <-term:
			_ = d.Stop()
			return nil
		}
	}
}

// dataSourceChanged returns a SchemaChanged function polling the data
// source for modifications (the max mtime of the source files); nil
// when the source cannot be polled.
func dataSourceChanged(pa proxyPathArgs) func() (bool, error) {
	path := pa.Path
	if path == "" {
		path = "."
	}
	var last time.Time
	var initialized bool
	return func() (bool, error) {
		latest, err := newestSourceMTime(path)
		if err != nil {
			return false, err
		}
		if !initialized {
			last = latest
			initialized = true
			return false, nil
		}
		if latest.After(last) {
			last = latest
			return true, nil
		}
		return false, nil
	}
}

// newestSourceMTime returns the newest modification time of the data
// source (a file, or the regular files of a directory, non-recursive).
func newestSourceMTime(path string) (time.Time, error) {
	st, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	if !st.IsDir() {
		return st.ModTime(), nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return time.Time{}, err
	}
	var latest time.Time
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		st, err := e.Info()
		if err != nil {
			continue
		}
		if st.ModTime().After(latest) {
			latest = st.ModTime()
		}
	}
	return latest, nil
}

// proxyChildEnv builds the child environment: the ambient environment
// plus the resolved values with the proxy wiring applied — sensitive
// items become their placeholders, omitted items are dropped,
// passthrough items keep their real value — plus HTTP(S)_PROXY,
// NO_PROXY and the CA certificate env var. Keys are sorted for
// deterministic output (as in run).
func proxyChildEnv(res resolve.Result, policy *proxy.Policy, proxyURL string, caPEM []byte) []string {
	return buildChildEnv(res, func(key string) (envspec.ProxyMode, bool, bool, string) {
		ip := policy.Item(key)
		if ip == nil {
			return envspec.ProxyModeNone, false, false, ""
		}
		return ip.Mode, ip.Sensitive, ip.Internal, ip.Placeholder
	}, proxyURL, caPEM)
}

// proxyChildEnvAttach builds the child environment for the daemon
// ATTACH path: the placeholder/mode surface comes from the daemon's
// durable session record (the daemon holds the matching secrets).
func proxyChildEnvAttach(res resolve.Result, sess *proxy.Session, proxyURL string, caPEM []byte) []string {
	return buildChildEnv(res, func(key string) (envspec.ProxyMode, bool, bool, string) {
		item, ok := sess.Items[key]
		if !ok {
			return envspec.ProxyModeNone, false, false, ""
		}
		return parseProxyMode(item.Mode), item.Sensitive, item.Internal, item.Placeholder
	}, proxyURL, caPEM)
}

// sessionDrift reports whether the current schema (cfg) has drifted
// from the daemon's session record: the schema is recompiled with the
// session's run suffix (the fingerprint is suffix-dependent — generic
// placeholders embed it) and compared with the recorded fingerprint.
// Equal fingerprints mean the daemon's rules and child-visible surface
// still describe the current schema; any difference is drift (the
// daemon's record would misdescribe the child environment). A legacy
// record without the suffix compares against a fresh random suffix and
// therefore always reports drift (fail-safe: attach refused, run
// inline).
func sessionDrift(sess *proxy.Session, cfg *load.Config) (bool, error) {
	cmpPolicy, err := proxy.NewPolicyWithOptions(cfg, nil, proxy.NewPolicyOptions{RunSuffix: sess.RunSuffix})
	if err != nil {
		return true, err
	}
	return cmpPolicy.Fingerprint() != sess.Fingerprint, nil
}

// shortFP renders the first 12 characters of a schema fingerprint
// (warning messages).
func shortFP(sum string) string {
	if len(sum) > 12 {
		return sum[:12]
	}
	return sum
}

// parseProxyMode parses a session-record mode name.
func parseProxyMode(s string) envspec.ProxyMode {
	switch s {
	case "passthrough":
		return envspec.ProxyModePassthrough
	case "omit":
		return envspec.ProxyModeOmit
	default:
		return envspec.ProxyModeNone
	}
}

// buildChildEnv assembles the child environment from a resolved-value
// map and a per-key proxy decision function, plus the proxy wiring.
func buildChildEnv(res resolve.Result, decide func(key string) (mode envspec.ProxyMode, sensitive, internal bool, placeholder string), proxyURL string, caPEM []byte) []string {
	env := make(map[string]string, len(os.Environ())+len(res)+8)
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			env[key] = value
		}
	}
	for key, value := range res {
		mode, sensitive, internal, placeholder := decide(key)
		switch {
		case internal:
			// Internal items are excluded from the child.
			continue
		case mode == envspec.ProxyModeOmit:
			continue
		case mode == envspec.ProxyModePassthrough:
			env[key] = value
		case sensitive && placeholder != "":
			// The child never sees the secret — only the placeholder.
			env[key] = placeholder
		default:
			env[key] = value
		}
	}
	wireProxyEnv(env, proxyURL, caPEM)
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

// wireProxyEnv adds the proxy wiring (upper + lower case for broad
// tool compatibility) and the run marker.
func wireProxyEnv(env map[string]string, proxyURL string, caPEM []byte) {
	env["HTTP_PROXY"] = proxyURL
	env["HTTPS_PROXY"] = proxyURL
	env["http_proxy"] = proxyURL
	env["https_proxy"] = proxyURL
	env["NO_PROXY"] = "localhost,127.0.0.1,::1"
	env["no_proxy"] = env["NO_PROXY"]
	env[ProxyCAEnvVar] = string(caPEM)
	env[RunEnvMarker] = "1"
}

// Package keepass implements the KeePass first-party plugin
// (WP E10S3): keepass(<entry-path>/<field>) references resolve from a
// KDBX database through keepassxc-cli — read-only surface, stdlib only
// (T1), clean-room (ADR 0002: varlock's KeePass plugin is behavioral
// inspiration only — functional analysis §7.5). Direct KDBX parsing is
// out of scope (the binary-format + KDF effort; WP decision 3).
//
// The last slash-separated component of a reference is the entry field
// (an attribute name — password, username or a custom attribute);
// everything before it is the entry path (group chain + entry name —
// keepassxc's own path model, resolved by the CLI). The field is
// required (the bitwarden precedent — no implicit password default).
//
// Auth: db= (the database path, required) plus password=$ITEM and/or
// keyfile=$ITEM (at least one required at declaration; $ prefix
// enforced, never inline). The CLI surface is fixture-pinned against
// keepassxc's public docs (keepassxc-cli is not installed on the dev
// host): `keepassxc-cli show --attributes <field> [--key-file <path>]
// [--no-password] <database> <entry-path>`. The database password
// travels via the CLI's stdin mechanism — never argv (argv is
// world-visible in the process list); the key file path rides the
// documented --key-file flag (a path is not the secret; the key file
// contents are never read by the plugin — the CLI loads them from the
// path). --no-password is passed when no password is configured: the
// CLI's composite key hashes every key it holds, so an extra password
// key would corrupt key-file-only auth.
//
// keepassxc-cli has no persistent-session or bulk-value mode — every
// invocation re-opens the database (the CLI's nature; documented).
// Reads are bounded per the predecessors' precedent: one cached
// invocation per UNIQUE reference (entry path + field) — duplicates are
// deduped by the scoped cache, never one spawn per value. The password
// rides via stdin on every invocation: no re-prompting.
//
// Registration is explicit through the contrib registry (no init()
// magic): [Register] adds the plugin identity ("keepass"), the
// @initKeepass init decorator (db=, password=, keyfile=, id=) and the
// keepass resolver. The resolver reads the load's activation through
// the registry — the generic E10S3 activation seam ([(*plugin.Registry).SetActivation] /
// [(*plugin.Registry).Activation]): a keepass() call without an
// activation fails loudly.
package keepass

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"unicode/utf8"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/resolve"
)

const (
	// pluginName is the plugin's registry name; the package identifier
	// is keepass (decision 2).
	pluginName = "keepass"

	// initDecoratorName is the @initKeepass init decorator.
	initDecoratorName = "initKeepass"

	// resolverName is the keepass resolver
	// (keepass(<entry-path>/<field>)).
	resolverName = "keepass"

	// init argument keys (decision 5).
	dbArgKey       = "db"
	passwordArgKey = "password"
	keyfileArgKey  = "keyfile"

	// idArgKey names the instance on a resolver call
	// (keepass(<ref>, id=<instance>)); the same word the E10S2
	// lifecycle uses for the init decorator's instance id.
	idArgKey = "id"

	// keepassxcCLI is the external command this plugin execs.
	keepassxcCLI = "keepassxc-cli"

	// show subcommand flags (verified against keepassxc's public docs:
	// the show command reference and upstream sources — see
	// docs/plugins/keepass.md).
	attributesFlag = "--attributes"
	keyFileFlag    = "--key-file"
	noPasswordFlag = "--no-password"

	// pluginVersion is informational (E10S1: no version enforcement).
	pluginVersion = "1.0.0"

	// forEnvPrefix marks the lifecycle's environment-gated argument
	// form (the gated flag value is "true", never a plugin value).
	forEnvPrefix = "forEnv("

	// redactedPassword stands in for a database-password occurrence
	// inside clipped CLI diagnostics: the password travels via stdin
	// and must never surface in an error even if the CLI's own stderr
	// echoed it.
	redactedPassword = "[redacted]"
)

// snapshotTTL is the plugin cache TTL for every cached value: one load
// resolves one snapshot of the backend, so the values live for the
// process (the pass plugin's show TTL precedent).
const snapshotTTL = "forever"

// keepassExecTimeout caps one keepassxc-cli invocation (the engine
// execResolver precedent: resolve.DefaultExecTimeout); without
// WaitDelay a pipe-holding grandchild can still extend the wait (the
// engine carries the same residual). An unexported var so tests can
// shrink it.
var keepassExecTimeout = resolve.DefaultExecTimeout

// Register registers the keepass plugin (identity, @initKeepass init
// decorator, keepass resolver) into reg. The resolver reads the load's
// activation through reg — the load wiring records it via
// (*plugin.Registry).SetActivation after instantiation. On error the
// registration may be partial (the steps run in order); a fresh
// registry with this plugin's first-party contribs cannot fail after
// the first step — the error paths are misuse.
func Register(reg *plugin.Registry) error {
	if reg == nil {
		return errors.New("keepass: nil registry")
	}
	if err := reg.Register(plugin.Plugin{Name: pluginName, Version: pluginVersion}); err != nil {
		return err
	}
	if err := reg.RegisterRootDecorator(pluginName, initDecoratorName, validateInitDecorator); err != nil {
		return err
	}
	if err := reg.RegisterResolver(pluginName, resolverName, resolver{reg: reg}); err != nil {
		return err
	}
	return nil
}

// validateInitDecorator is the @initKeepass argument policy: the
// allowed arguments are db= (the database path — required, explicit,
// no implicit discovery), password= (the database password — sensitive:
// a $ITEM reference, never an inline literal or forEnv(...)), keyfile=
// (the key file path — same enforcement) and id= (the E10S2 lifecycle's
// instance id). At least one of password=/keyfile= is required (the
// auth matrix: password-only, keyfile-only or both — the CLI's
// composite key needs at least one key). Anything else is an error; a
// malformed argument is left to the generic init-argument parser (the
// proton-pass precedent).
func validateInitDecorator(d *envspec.Decorator) error {
	var hasDB, hasPassword, hasKeyfile bool
	malformed := false
	for part := range strings.SplitSeq(d.Raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue // tolerate an empty trailing slot ("a=1,") and no arguments
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			malformed = true // the generic init-argument parser reports the malformed argument
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case dbArgKey:
			hasDB = true
		case passwordArgKey, keyfileArgKey:
			if strings.HasPrefix(value, forEnvPrefix) {
				return fmt.Errorf("@%s: argument %s=forEnv(...) is not supported: the gated value is %q, never a database credential; pass %s=$ITEM",
					initDecoratorName, key, "true", key)
			}
			if !strings.HasPrefix(value, "$") {
				return fmt.Errorf("@%s: argument %s is sensitive; pass a $ITEM reference, not an inline literal", initDecoratorName, key)
			}
			if key == passwordArgKey {
				hasPassword = true
			} else {
				hasKeyfile = true
			}
		case idArgKey:
		default:
			return fmt.Errorf("@%s: unknown argument %q (allowed: %s, %s, %s, %s)",
				initDecoratorName, key, dbArgKey, passwordArgKey, keyfileArgKey, idArgKey)
		}
	}
	if malformed {
		return nil
	}
	if !hasDB {
		return fmt.Errorf("@%s: the database path %s= is required (point it at the .kdbx file; no implicit discovery)", initDecoratorName, dbArgKey)
	}
	if !hasPassword && !hasKeyfile {
		return fmt.Errorf("@%s: at least one database credential is required: %s=$ITEM (the database password) or %s=$ITEM (the key file path)",
			initDecoratorName, passwordArgKey, keyfileArgKey)
	}
	return nil
}

// resolver is the keepass resolver contribution:
// keepass(<entry-path>/<field>[, id=<instance>]).
type resolver struct {
	reg *plugin.Registry
}

// Process statically validates the call shape (no value access):
// exactly one positional reference argument plus at most one named id=
// argument; a literal reference is checked for the entry-path/field
// shape outright (an expansion resolves first, so its shape is checked
// at resolve time). References inside the arguments are declared as
// item dependencies — the engine's graph orders them before this call
// (collectRefs does not walk into call arguments; addDep is the
// contribution seam for exactly this).
func (r resolver) Process(_ string, ex envspec.Expr, addDep func(string)) error {
	if err := validateCallShape(ex); err != nil {
		return err
	}
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprLiteral {
			if _, _, err := splitRef(arg.Text); err != nil {
				return err
			}
		}
		addExprRefs(arg, addDep)
	}
	return nil
}

// validateCallShape enforces the keepass(…) call grammar.
func validateCallShape(ex envspec.Expr) error {
	var positional, ids int
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprObject {
			// Named arguments are single-entry objects (the parser's
			// representation); a positional single-entry object is
			// indistinguishable from one — the E1S6 parser limitation.
			if len(arg.Entries) != 1 || arg.Entries[0].Key != idArgKey {
				return fmt.Errorf("keepass: only the named argument %s= is allowed", idArgKey)
			}
			ids++
			if ids > 1 {
				return fmt.Errorf("keepass: duplicate %s= argument", idArgKey)
			}
			continue
		}
		positional++
		if positional > 1 {
			return errors.New("keepass: takes exactly one reference argument")
		}
	}
	if positional == 0 {
		return errors.New("keepass(<entry-path>/<field>) requires a reference, e.g. keepass(Email/Google/google@example.com/password)")
	}
	return nil
}

// addExprRefs declares every $-reference inside ex as an item
// dependency (addDep). The walker mirrors pass's and proton-pass's (the
// internal/resolve and plugin copies are unexported — the
// wiring-seam rule keeps those packages untouched).
func addExprRefs(ex envspec.Expr, addDep func(string)) {
	switch ex.Kind {
	case envspec.ExprRef:
		addDep(ex.Text)
	case envspec.ExprConcat:
		for _, p := range ex.Parts {
			addExprRefs(p, addDep)
		}
	case envspec.ExprFallback:
		if ex.Ref != nil {
			addExprRefs(*ex.Ref, addDep)
		}
		if ex.Default != nil {
			addExprRefs(*ex.Default, addDep)
		}
	case envspec.ExprCall:
		for _, arg := range ex.Args {
			addExprRefs(arg, addDep)
		}
	case envspec.ExprObject:
		for _, entry := range ex.Entries {
			addExprRefs(entry.Value, addDep)
		}
	case envspec.ExprArray:
		for _, el := range ex.Elements {
			addExprRefs(el, addDep)
		}
	}
}

// Resolve produces the reference's secret: instance selection, auth
// assembly, reference evaluation and the cached read.
func (r resolver) Resolve(s *resolve.Scope, ex envspec.Expr, depth int) (string, error) {
	act := r.reg.Activation()
	if act == nil {
		return "", errors.New("keepass: no activation (the load wiring must instantiate the plugin before resolving)")
	}
	id := ""
	var refExpr envspec.Expr
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprObject {
			v, err := s.Eval(arg.Entries[0].Value, depth+1)
			if err != nil {
				return "", err
			}
			id = v
			continue
		}
		refExpr = arg
	}
	// validateCallShape ran in Process: exactly one positional argument.
	inst, err := instanceFor(act, id)
	if err != nil {
		return "", err
	}
	auth, err := dbAuthOf(inst)
	if err != nil {
		return "", err
	}
	dbPath, err := databasePath(inst)
	if err != nil {
		return "", err
	}
	ref, err := s.Eval(refExpr, depth+1)
	if err != nil {
		return "", err
	}
	entryPath, field, err := splitRef(ref)
	if err != nil {
		return "", err
	}
	value, err := cachedRead(inst, auth, dbPath, entryPath, field)
	if err != nil {
		// Every step past the reference names the reference (decision 9);
		// the engine's item key adds the location.
		return "", fmt.Errorf("keepass: %q: %w", ref, err)
	}
	return value, nil
}

// instanceFor selects the plugin instance: by id (explicit) or by the
// deterministic current-environment default (the E10S2 lifecycle).
func instanceFor(act *plugin.Activation, id string) (*plugin.Instance, error) {
	if id != "" {
		return act.Instance(pluginName, id)
	}
	return act.DefaultInstance(pluginName)
}

// dbAuth is the instance's database auth: the password (present when
// the password= argument is configured — an empty value is a legitimate
// empty database password) and the key file path (non-empty when the
// keyfile= argument is configured).
type dbAuth struct {
	password    string
	hasPassword bool
	keyfile     string
}

// dbAuthOf reads the instance's auth arguments. The key file path must
// be non-empty when keyfile= is configured: an empty path would make
// the CLI skip the key file silently instead of failing. An empty
// database password is passed through — KeePassXC supports databases
// without a password key.
func dbAuthOf(inst *plugin.Instance) (dbAuth, error) {
	var auth dbAuth
	if pw, ok := inst.Get(passwordArgKey); ok {
		auth.password = pw
		auth.hasPassword = true
	}
	if kf, ok := inst.Get(keyfileArgKey); ok {
		if kf == "" {
			return dbAuth{}, fmt.Errorf("keepass: instance %q: the key file path %s=$ITEM resolved to an empty value", inst.ID, keyfileArgKey)
		}
		auth.keyfile = kf
	}
	return auth, nil
}

// databasePath reads the instance's db= argument (required at
// declaration; an empty resolution is a loud error).
func databasePath(inst *plugin.Instance) (string, error) {
	db, _ := inst.Get(dbArgKey)
	if db == "" {
		return "", fmt.Errorf("keepass: instance %q: the database path %s= resolved to an empty value", inst.ID, dbArgKey)
	}
	return db, nil
}

// splitRef splits a reference into its entry-path and field halves at
// the LAST "/" (the field is the last slash-separated component —
// decision 4; group names and entry names form the path before it): a
// missing field part or an empty half is a loud error naming the
// reference. The entry path reaches the CLI verbatim — keepassxc's own
// findEntryByPath defines its resolution semantics.
func splitRef(ref string) (entryPath, field string, err error) {
	i := strings.LastIndex(ref, "/")
	if i < 0 {
		return "", "", fmt.Errorf("keepass: %q is missing the field part: the syntax is keepass(<entry-path>/<field>) with the last component the entry field (password, username or a custom attribute name)", ref)
	}
	entryPath, field = ref[:i], ref[i+1:]
	if entryPath == "" || field == "" {
		return "", "", fmt.Errorf("keepass: %q has an empty component: the syntax is keepass(<entry-path>/<field>)", ref)
	}
	return entryPath, field, nil
}

// cachedRead returns one reference's secret: one cached invocation per
// (instance, entry path, field) per resolve pass (decision 8 — bounded
// bulk: N unique references = N invocations, duplicates deduped by the
// scoped cache; the password rides via stdin per invocation, no
// re-prompting). `show --attributes <field>` prints the field value
// with a single trailing newline (the CLI's endl shape); exactly one
// trailing newline is trimmed, so a secret's own trailing newline
// survives byte-exact.
func cachedRead(inst *plugin.Instance, auth dbAuth, dbPath, entryPath, field string) (string, error) {
	return inst.Cache().GetOrSet(readCacheKey(inst.ID, entryPath, field), snapshotTTL, func() (string, error) {
		out, err := runKeepassXC(auth, dbPath, entryPath, field)
		if err != nil {
			return "", err
		}
		return strings.TrimSuffix(out, "\n"), nil
	})
}

func readCacheKey(id, entryPath, field string) string {
	return "read:" + lp(id) + ":" + lp(entryPath) + ":" + lp(field)
}

// lp length-prefixes a cache-key component: the plugin cache is shared
// by every instance and component values may contain the separator
// (the bitwarden cache-key precedent — ':' alone cannot separate
// components without a wrong-secret collision).
func lp(s string) string {
	return fmt.Sprintf("%d:%s", len(s), s)
}

// runKeepassXC execs the keepassxc-cli CLI: exec.LookPath at call time
// (a missing keepassxc-cli is a loud located error at resolve time),
// every argument a single argv entry (never shell-interpolated; the
// entry path and the field are each one argv entry). The database
// password travels via the CLI's stdin mechanism — never argv (argv is
// world-visible in the process list); --no-password is passed when no
// password is configured (the CLI's composite key hashes every key it
// holds — an extra password key would corrupt key-file-only auth). The
// child environment is the process environment untouched: keepassxc-cli
// has no auth env mechanism (verified against its public sources — the
// only password env read belongs to AFL fuzz builds, not the shipped
// CLI), so there is no ambient auth to strip. stdin closes after the
// password line: the CLI reads exactly one line. The invocation's
// process is killed at keepassExecTimeout. The failing command's stderr
// is redacted of any database-password occurrence and clipped into the
// error (the CLI diagnostics; a failing read produces no secret — the
// key file contents are never read by the plugin, so they cannot
// surface from it).
func runKeepassXC(auth dbAuth, dbPath, entryPath, field string) (string, error) {
	bin, err := exec.LookPath(keepassxcCLI)
	if err != nil {
		return "", fmt.Errorf("the %q CLI was not found on PATH (install KeePassXC or adjust PATH): %w", keepassxcCLI, err)
	}
	args := []string{"show", attributesFlag, field}
	if auth.keyfile != "" {
		args = append(args, keyFileFlag, auth.keyfile)
	}
	if !auth.hasPassword {
		args = append(args, noPasswordFlag)
	}
	args = append(args, dbPath, entryPath)
	ctx := context.Background()
	if keepassExecTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, keepassExecTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if auth.hasPassword {
		cmd.Stdin = strings.NewReader(auth.password + "\n")
	}
	out, err := cmd.Output()
	if err != nil {
		desc := keepassxcCLI + " " + strings.Join(args, " ")
		if ctx.Err() != nil {
			// The timeout fired (the process was killed); the
			// ExitError branch below would report a misleading
			// "exit -1".
			return "", fmt.Errorf("%q timed out after %s: %w", desc, keepassExecTimeout, ctx.Err())
		}
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			// Redact before clip: the clip boundary can split the password, and a
			// split password escapes the full-password replace.
			return "", fmt.Errorf("%q failed (exit %d): %s", desc, ee.ExitCode(), clipStderr([]byte(redactPassword(string(ee.Stderr), auth.password))))
		}
		return "", fmt.Errorf("%q failed: %w", desc, err)
	}
	return string(out), nil
}

// redactPassword replaces every occurrence of the database password
// inside CLI diagnostics: the password must never surface in an error
// even if the CLI's own stderr echoed it.
func redactPassword(s, password string) string {
	if password == "" {
		return s
	}
	return strings.ReplaceAll(s, password, redactedPassword)
}

// clipStderr shortens command stderr for error messages: at most ~200
// bytes, cut at a UTF-8 rune boundary, with a trailing ellipsis when
// truncated (the internal/resolve exec precedent — that copy and the
// pass/bitwarden/onepassword/proton-pass copies are unexported).
func clipStderr(stderr []byte) string {
	const maxLen = 200
	if len(stderr) == 0 {
		return ""
	}
	s := string(stderr)
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

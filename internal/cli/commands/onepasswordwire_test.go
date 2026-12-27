package commands

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/plugins/onepassword"
)

// The E10S3 1password pipeline tests (WP E10S3 decision 8): the plugin
// through the REAL load/resolve path — envspec → activate → resolve —
// with a fake op CLI fixture on PATH (the fake-CLI pattern of
// passwire_test.go / bitwardenwire_test.go: argv + auth-env recording,
// exit-code knobs, no real 1Password, no real op, no network). Every
// test here is serial: the fake op fixture puts itself on PATH via
// t.Setenv.

const (
	opWireToken    = "op-sa-wire-token-xyz"
	opWireDBSecret = "s3cr3t-wire-db"
	// opWireKeySecret ends with a newline: the value contract must
	// carry it byte-exact (op read --no-newline — no trimming).
	opWireKeySecret = "s3cr3t-wire-key-\n"
	// opWireConnectHost/Token are ambient Connect overrides the app
	// path must strip (op documents them taking precedence over the
	// service token).
	opWireConnectHost  = "https://connect.wire.example"
	opWireConnectToken = "connect-token-wire"
)

func newOpRegistry(t *testing.T) *plugin.Registry {
	t.Helper()
	r := plugin.NewRegistry()
	if err := onepassword.Register(r); err != nil {
		t.Fatalf("onepassword.Register: %v", err)
	}
	return r
}

// opSchema builds the schema source: the plugin declaration, the init
// decorator with the given arguments and the given items.
func opSchema(initArgs, items string) string {
	return "# @plugin(1password)\n# @init1password(" + initArgs + ")\n\n" + items
}

// opSecrets is the fake op's fixture manifest: op reference → secret.
func opSecrets() map[string]string {
	return map[string]string{
		"op://vault/db/password":         opWireDBSecret,
		"op://vault/cache/password":      "s3cr3t-wire-cache",
		"op://vault/queue/password":      "s3cr3t-wire-queue",
		"op://vault/item/key":            opWireKeySecret,
		"op://vault/work email/password": "s3cr3t-wire-spaced",
		"op://Work/work email/username":  "wire-user-work",
		"op://vault/missing/placeholder": "must-not-appear",
	}
}

// --- acceptance: both auth paths through the real load path --------------------

func TestOpWireAppResolution(t *testing.T) {
	op := newFakeOp(t, opSecrets())
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("",
			"EMAIL=op(op://vault/db/password)\n"+
				"REDIS=op(op://vault/cache/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"EMAIL=" + opWireDBSecret, "REDIS=s3cr3t-wire-cache"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	want := []string{
		"read\t--no-newline\top://vault/db/password",
		"read\t--no-newline\top://vault/cache/password",
	}
	if got := op.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
	// The app path sends no auth env to the child (one envrec line per
	// invocation — both reads).
	if got := op.envrec(t); len(got) != 2 || got[0] != "-\t-\t-" || got[1] != "-\t-\t-" {
		t.Errorf("envrec = %q, want one line per call, each with no auth env", got)
	}
	for _, secret := range []string{opWireDBSecret, "s3cr3t-wire-cache"} {
		if strings.Contains(stderr, secret) {
			t.Errorf("stderr = %q, must not carry the resolved secret %q", stderr, secret)
		}
	}
}

func TestOpWireServiceAccountResolution(t *testing.T) {
	t.Setenv("OP_SA_TOKEN", opWireToken)
	op := newFakeOp(t, opSecrets())
	schema := opSchema("auth=service-account, token=$OP_SA_TOKEN",
		"EMAIL=op(op://vault/db/password)\n")
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": schema,
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+opWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	// The $ITEM handoff resolved: the instance received the token
	// value and passed it to the op child through the env var.
	if got := op.envrec(t); len(got) != 1 || got[0] != opWireToken+"\t-\t-" {
		t.Errorf("envrec = %q, want one call carrying the token via env", got)
	}
	// The token never travels in argv (world-visible in the process
	// list) — fixture-asserted.
	for _, line := range op.invocations(t) {
		if strings.Contains(line, opWireToken) {
			t.Errorf("argv record = %q, must not carry the service token", line)
		}
	}
	// The schema holds the reference, not the literal; no output
	// channel carries the token.
	if !strings.Contains(schema, "$OP_SA_TOKEN") || strings.Contains(schema, opWireToken) {
		t.Errorf("schema = %q, want the $OP_SA_TOKEN reference and no literal", schema)
	}
	if strings.Contains(stdout, opWireToken) {
		t.Errorf("stdout = %q, must not carry the service token", stdout)
	}
	for _, leak := range []string{opWireToken, opWireDBSecret} {
		if strings.Contains(stderr, leak) {
			t.Errorf("stderr = %q, must not carry %q", stderr, leak)
		}
	}
}

// TestOpWireAppStripsAmbientAuthEnv: the app path (the default) strips
// every ambient 1Password auth variable — an ambient service token
// would override the desktop-app path, and op documents the Connect
// vars taking precedence over the service token. The selected path
// must be the path op uses.
func TestOpWireAppStripsAmbientAuthEnv(t *testing.T) {
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", opWireToken)
	t.Setenv("OP_CONNECT_HOST", opWireConnectHost)
	t.Setenv("OP_CONNECT_TOKEN", opWireConnectToken)
	op := newFakeOp(t, opSecrets())
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("", "EMAIL=op(op://vault/db/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+opWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	if got := op.envrec(t); len(got) != 1 || got[0] != "-\t-\t-" {
		t.Errorf("envrec = %q, want the ambient auth env stripped (app path)", got)
	}
	for _, leak := range []string{opWireToken, opWireConnectHost, opWireConnectToken} {
		if strings.Contains(stdout, leak) || strings.Contains(stderr, leak) {
			t.Errorf("output = %q / %q, must not carry the ambient value %q", stdout, stderr, leak)
		}
	}
}

// --- acceptance: bounded bulk ----------------------------------------------------

// TestOpWireBulkBounded: D repeats A's reference — the cached read
// serves it without a second invocation. N unique references = N
// invocations, duplicates deduped (decision 5, Option B — the pass
// decision-7 bounded shape).
func TestOpWireBulkBounded(t *testing.T) {
	op := newFakeOp(t, opSecrets())
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("",
			"A=op(op://vault/db/password)\n"+
				"B=op(op://vault/cache/password)\n"+
				"C=op(op://vault/queue/password)\n"+
				"D=op(op://vault/db/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"A=" + opWireDBSecret, "B=s3cr3t-wire-cache", "C=s3cr3t-wire-queue", "D=" + opWireDBSecret} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	want := []string{
		"read\t--no-newline\top://vault/db/password",
		"read\t--no-newline\top://vault/cache/password",
		"read\t--no-newline\top://vault/queue/password",
	}
	if got := op.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (one read per distinct reference)", got, want)
	}
}

// TestOpWireExactValueKeepsTrailingNewline: op read --no-newline prints
// the secret byte-exact and the plugin does not trim — a secret's own
// trailing newline survives into the value contract (the quoted+escaped
// env render; a trimmed render would lose it).
func TestOpWireExactValueKeepsTrailingNewline(t *testing.T) {
	newFakeOp(t, opSecrets())
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("", "KEY=op(op://vault/item/key)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, `KEY="s3cr3t-wire-key-\n"`) {
		t.Errorf("stdout = %q, want the quoted+escaped byte-exact value", stdout)
	}
	if strings.Contains(stdout, "KEY=s3cr3t-wire-key-\n") {
		t.Errorf("stdout = %q, must not carry the trimmed (newline-lost) render", stdout)
	}
}

// --- acceptance: parse errors + op failures ---------------------------------------

func TestOpWireParseErrors(t *testing.T) {
	tests := []struct {
		name    string
		ref     string
		wantErr []string
	}{
		{name: "missing scheme", ref: "vault/db/password", wantErr: []string{"expected the op:// scheme"}},
		{name: "missing field component", ref: "op://vault/db", wantErr: []string{"missing components"}},
		{name: "empty vault", ref: "op:///db/password", wantErr: []string{"empty component"}},
		{name: "empty item", ref: "op://vault//password", wantErr: []string{"empty component"}},
		{name: "empty field", ref: "op://vault/db/", wantErr: []string{"empty component"}},
		{name: "too many components", ref: "op://vault/db/section/password", wantErr: []string{"too many components"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newFakeOp(t, opSecrets())
			code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
				".env.schema": opSchema("", "EMAIL=op("+tt.ref+")\n"),
			})
			if code == 0 {
				t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
			}
			for _, want := range append(tt.wantErr, tt.ref, "EMAIL") {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr = %q, want it to contain %q", stderr, want)
				}
			}
		})
	}
}

// TestOpWireOpFailure: a failing op read surfaces as a located error
// naming the reference (decision 6) — the op diagnostic (clipped) and
// the item key, never a secret.
func TestOpWireOpFailure(t *testing.T) {
	op := newFakeOp(t, opSecrets())
	op.setKnob(t, "read_exit", "1")
	op.setKnob(t, "read_msg", "could not find item")
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("", "EMAIL=op(op://vault/missing/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"could not find item", "op://vault/missing/password", "EMAIL", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	for _, secret := range opSecrets() {
		if secret != "" && strings.Contains(stderr, secret) {
			t.Errorf("stderr = %q, must not carry the resolved secret %q", stderr, secret)
		}
	}
}

// TestOpWireStdoutDiscardedOnFailure: a failing op read that emitted
// partial stdout — every error branch of runOp discards the command's
// stdout; it must never surface in any output channel.
func TestOpWireStdoutDiscardedOnFailure(t *testing.T) {
	const partial = "partial-stdout-must-not-surface"
	op := newFakeOp(t, opSecrets())
	op.setKnob(t, "read_stdout_partial", partial)
	op.setKnob(t, "read_exit", "1")
	op.setKnob(t, "read_msg", "could not find item")
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("", "EMAIL=op(op://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"could not find item", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	for _, leak := range []string{partial, opWireDBSecret} {
		if strings.Contains(stdout, leak) || strings.Contains(stderr, leak) {
			t.Errorf("output = %q / %q, must not carry %q (stdout is discarded on failure)", stdout, stderr, leak)
		}
	}
}

// TestOpWireTokenRedactedFromFailures: even when op's own stderr echoes
// the service token, the error channel stays clean — the plugin
// redacts every token occurrence from the clipped diagnostics (the
// token travels via env; it must never surface).
func TestOpWireTokenRedactedFromFailures(t *testing.T) {
	t.Setenv("OP_SA_TOKEN", opWireToken)
	op := newFakeOp(t, opSecrets())
	op.setKnob(t, "read_exit", "1")
	op.setKnob(t, "read_msg", "authentication failed for token "+opWireToken)
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("auth=service-account, token=$OP_SA_TOKEN",
			"EMAIL=op(op://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "authentication failed") {
		t.Errorf("stderr = %q, want the op diagnostic to survive", stderr)
	}
	if !strings.Contains(stderr, "[redacted]") {
		t.Errorf("stderr = %q, want the token occurrence redacted", stderr)
	}
	if strings.Contains(stderr, opWireToken) || strings.Contains(stdout, opWireToken) {
		t.Errorf("output = %q / %q, must not carry the service token", stdout, stderr)
	}
}

// TestOpWireTokenRedactedAcrossClipBoundary: a token straddling the
// 200-byte clip boundary must still be fully redacted — redaction runs
// BEFORE clipping, so the cut cannot leave a token prefix in the error
// channel (a clip-then-redact order leaks the pre-cut prefix: the
// full-token match no longer finds the split token).
func TestOpWireTokenRedactedAcrossClipBoundary(t *testing.T) {
	t.Setenv("OP_SA_TOKEN", opWireToken)
	op := newFakeOp(t, opSecrets())
	op.setKnob(t, "read_exit", "1")
	// Geometry: 190 filler bytes, then the 20-byte token — it starts
	// at byte 190 and straddles the 200-byte cut; the pre-cut fraction
	// is the token's first 10 bytes.
	const fillerLen = 190
	op.setKnob(t, "read_msg", strings.Repeat("x", fillerLen)+opWireToken+" trailing diagnostics")
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("auth=service-account, token=$OP_SA_TOKEN",
			"EMAIL=op(op://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "[redacted]") {
		t.Errorf("stderr = %q, want the token redacted across the clip boundary", stderr)
	}
	cutPrefix := opWireToken[:200-fillerLen]
	for _, leak := range []string{opWireToken, cutPrefix} {
		if strings.Contains(stderr, leak) || strings.Contains(stdout, leak) {
			t.Errorf("output = %q / %q, must not carry the service token (or its clip-boundary prefix %q)", stdout, stderr, leak)
		}
	}
}

// --- acceptance: selected-but-unavailable ------------------------------------------

func TestOpWireMissingCLI(t *testing.T) {
	// An empty PATH dir hides any system op: LookPath fails at resolve
	// time (decision 4 — not at load).
	t.Setenv("PATH", t.TempDir())
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("", "EMAIL=op(op://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"op", "not found on PATH", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
}

// TestOpWireServiceAccountMissingToken: the service-account path
// without token= — rejected at declaration (the validator), loudly,
// naming the argument; no op invocation happens.
func TestOpWireServiceAccountMissingToken(t *testing.T) {
	op := newFakeOp(t, opSecrets())
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("auth=service-account",
			"EMAIL=op(op://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"init1password", "token", "service-account"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := op.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none (the declaration fails before any exec)", got)
	}
}

// TestOpWireServiceAccountEmptyToken: token=$ITEM resolving to an
// empty value — a loud located error at resolve time (decision 4), no
// op invocation.
func TestOpWireServiceAccountEmptyToken(t *testing.T) {
	t.Setenv("OP_SA_EMPTY", "")
	op := newFakeOp(t, opSecrets())
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("auth=service-account, token=$OP_SA_EMPTY",
			"EMAIL=op(op://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"empty value", "service-account", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := op.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none (the token check precedes any exec)", got)
	}
}

// TestOpWireUnknownAuthViaReference: an indirect auth=$ITEM that
// resolves to an unknown name — rejected at resolve time, loudly,
// naming the value and the allowed ones.
func TestOpWireUnknownAuthViaReference(t *testing.T) {
	t.Setenv("OP_SA_TOKEN", opWireToken)
	t.Setenv("AUTH_BAD", "vpn")
	op := newFakeOp(t, opSecrets())
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("auth=$AUTH_BAD, token=$OP_SA_TOKEN",
			"EMAIL=op(op://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"unknown auth", "vpn", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := op.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none", got)
	}
}

// --- instance selection -------------------------------------------------------------

func TestOpWireInstanceSelection(t *testing.T) {
	t.Setenv("OP_SA_TOKEN", opWireToken)
	op := newFakeOp(t, opSecrets())
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": "# @plugin(1password)\n" +
			"# @init1password(id=dev)\n" +
			"# @init1password(id=prod, auth=service-account, token=$OP_SA_TOKEN)\n" +
			"\n" +
			"DEV=op(op://vault/db/password, id=dev)\n" +
			"PROD=op(op://vault/cache/password, id=prod)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"DEV=" + opWireDBSecret, "PROD=s3cr3t-wire-cache"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	// Each instance reads through its own auth path: the app instance
	// sees no auth env, the service-account instance its token.
	envrec := op.envrec(t)
	slices.Sort(envrec)
	if want := []string{"-\t-\t-", opWireToken + "\t-\t-"}; !slices.Equal(envrec, want) {
		t.Errorf("envrec = %q, want one app call and one service-account call", envrec)
	}
	want := []string{
		"read\t--no-newline\top://vault/db/password",
		"read\t--no-newline\top://vault/cache/password",
	}
	if got := op.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (instance-scoped caches)", got, want)
	}
}

// --- CLI single argv + stdin closed ---------------------------------------------------

// TestOpWireSingleArgv: an item name containing whitespace (op supports
// it — "work email" from op's own docs examples) arrives as ONE argv
// entry (a shell-interpolated call would split it).
func TestOpWireSingleArgv(t *testing.T) {
	op := newFakeOp(t, opSecrets())
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("",
			"REF_S=op://vault/work email/password\n"+
				"EMAIL=op($REF_S)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL=s3cr3t-wire-spaced") {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	want := []string{"read\t--no-newline\top://vault/work email/password"}
	if got := op.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (the reference is one argv entry)", got, want)
	}
}

// TestOpWireStdinClosed: op runs with stdin closed — an op that would
// prompt fails loudly instead of hanging the load (the fake fails every
// invocation when the stdin probe reads EOF).
func TestOpWireStdinClosed(t *testing.T) {
	op := newFakeOp(t, opSecrets())
	op.setKnob(t, "stdin_probe", "1")
	code, stdout, stderr := runPassWireLoad(t, newOpRegistry(t), map[string]string{
		".env.schema": opSchema("", "EMAIL=op(op://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if !strings.Contains(stderr, "stdin closed") {
		t.Errorf("stderr = %q, want the probe's stdin-closed diagnostic (op never prompts)", stderr)
	}
	if strings.Contains(stderr, opWireDBSecret) {
		t.Errorf("stderr = %q, must not carry the secret", stderr)
	}
}

// --- the compiled-in registry -----------------------------------------------------------

// TestOpWireBuiltinRegistry exercises the production path: the real
// builtinPlugins registry (NewLoadCommand, no injection) — the plugin's
// ONE registration line in newBuiltinPlugins.
func TestOpWireBuiltinRegistry(t *testing.T) {
	newFakeOp(t, opSecrets())
	dir := t.TempDir()
	schema := opSchema("", "EMAIL=op(op://vault/db/password)\n")
	if err := os.WriteFile(filepath.Join(dir, ".env.schema"), []byte(schema), 0o644); err != nil {
		t.Fatalf("write schema: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&outBuf, &errBuf))
	code := cli.New(reg).Run([]string{"load", dir}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "EMAIL="+opWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret via builtinPlugins", outBuf.String())
	}
	if strings.Contains(errBuf.String(), opWireDBSecret) {
		t.Errorf("stderr = %q, must not carry the resolved secret", errBuf.String())
	}
}

// --- the fake op CLI fixture -------------------------------------------------------------

// fakeOp is a fake op CLI fixture: a shell script that records every
// invocation (argv — tab-separated — and the auth env vars, one line
// per call) and serves `read` from one-file-per-ref fixtures.
type fakeOp struct{ root string }

// fakeOpScript is the fixture script; @ROOT@ is replaced with the
// fixture root at generation time.
const fakeOpScript = `#!/bin/sh
# Fake op CLI (test fixture): records every invocation (argv —
# tab-separated — and the auth env vars) and serves the read
# subcommand from one-file-per-ref fixtures under @ROOT@/refs
# (first line: the reference; the rest: the value, byte-exact —
# op read --no-newline prints the secret without a trailing
# newline). Knobs: read_exit (+ read_msg diagnostic on stderr) fails
# the read; read_stdout_partial emits partial stdout before the
# failure (the stdout-discard-on-error regression mode).
root="@ROOT@"
{
	first=1
	for a in "$@"; do
		[ "$first" -eq 1 ] || printf '\t'
		printf '%s' "$a"
		first=0
	done
	printf '\n'
} >> "$root/record"
sa=-
ch=-
ct=-
[ -n "$OP_SERVICE_ACCOUNT_TOKEN" ] && sa="$OP_SERVICE_ACCOUNT_TOKEN"
[ -n "$OP_CONNECT_HOST" ] && ch="$OP_CONNECT_HOST"
[ -n "$OP_CONNECT_TOKEN" ] && ct="$OP_CONNECT_TOKEN"
printf '%s\t%s\t%s\n' "$sa" "$ch" "$ct" >> "$root/envrec"
if [ -f "$root/stdin_probe" ]; then
	if read -r probe; then
		printf 'stdin was open\n' >&2
		exit 8
	fi
	printf 'stdin closed\n' >&2
	exit 7
fi
if [ "$1" = "read" ]; then
	shift
	ref=
	for a in "$@"; do
		case "$a" in
		-*) ;;
		*) ref="$a"; break ;;
		esac
	done
	if [ -f "$root/read_stdout_partial" ]; then
		cat "$root/read_stdout_partial"
	fi
	if [ -f "$root/read_exit" ]; then
		[ -f "$root/read_msg" ] && cat "$root/read_msg" >&2
		exit "$(cat "$root/read_exit")"
	fi
	for f in "$root"/refs/*; do
		[ -f "$f" ] || continue
		IFS= read -r fref < "$f"
		if [ "$fref" = "$ref" ]; then
			tail -n +2 "$f"
			exit 0
		fi
	done
	printf 'op: cannot find item for %s\n' "$ref" >&2
	exit 1
fi
printf 'fake op: unsupported subcommand: %s\n' "$1" >&2
exit 64
`

func newFakeOp(t *testing.T, secrets map[string]string) *fakeOp {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake op CLI is a POSIX shell script")
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "refs"), 0o755); err != nil {
		t.Fatalf("mkdir refs: %v", err)
	}
	i := 0
	for ref, value := range secrets {
		data := ref + "\n" + value
		if err := os.WriteFile(filepath.Join(root, "refs", fmt.Sprintf("ref%d", i)), []byte(data), 0o644); err != nil {
			t.Fatalf("write ref fixture: %v", err)
		}
		i++
	}
	script := strings.ReplaceAll(fakeOpScript, "@ROOT@", root)
	if err := os.WriteFile(filepath.Join(root, "op"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake op: %v", err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Prime the exec: a freshly written script can hit a transient
	// ETXTBSY under load (the fake bw precedent); the priming call
	// lands in the record files, which we truncate afterwards.
	for attempt := 1; ; attempt++ {
		_, primeErr := runFakeOpPrime(root)
		if primeErr == nil || !errors.Is(primeErr, syscall.ETXTBSY) {
			break
		}
		if attempt >= 20 {
			t.Fatalf("fake op priming after %d attempts: %v", attempt, primeErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, name := range []string{"record", "envrec"} {
		if err := os.Truncate(filepath.Join(root, name), 0); err != nil {
			t.Fatalf("truncate %s: %v", name, err)
		}
	}
	return &fakeOp{root: root}
}

func runFakeOpPrime(root string) (string, error) {
	out, err := exec.Command(filepath.Join(root, "op"), "fake-prime").Output()
	return string(out), err
}

func (f *fakeOp) setKnob(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// invocations returns the recorded invocations (one line per call:
// argv — tab-separated), in order.
func (f *fakeOp) invocations(t *testing.T) []string {
	t.Helper()
	return recordLines(t, filepath.Join(f.root, "record"))
}

// envrec returns the recorded auth env per invocation (one line per
// call: the service token, the Connect host and the Connect token —
// each the value or "-", tab-separated), in order.
func (f *fakeOp) envrec(t *testing.T) []string {
	t.Helper()
	return recordLines(t, filepath.Join(f.root, "envrec"))
}

func recordLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		t.Fatalf("read record: %v", err)
	}
	s := strings.TrimRight(string(data), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

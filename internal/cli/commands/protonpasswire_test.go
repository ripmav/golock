package commands

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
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
	"github.com/ripmav/golock/internal/plugins/protonpass"
)

// The E10S3 proton-pass pipeline tests (WP E10S3 decision 9): the
// plugin through the REAL load/resolve path — envspec → activate →
// resolve — with a fake pass-cli fixture on PATH (the fake-CLI pattern
// of passwire_test.go / bitwardenwire_test.go / onepasswordwire_test.go:
// argv + auth-env recording, exit-code knobs, no real Proton Pass, no
// real pass-cli, no network). Every test here is serial: the fake
// pass-cli fixture puts itself on PATH via t.Setenv.

const (
	ppWireToken    = "pst_wire_tok_xyz::KEY"
	ppWireDevToken = "pst_dev_tok::KEY"
	// ppWireDBSecret is the default vault fixture secret.
	ppWireDBSecret = "s3cr3t-wire-db"
	// ppWireKeySecret ends with a newline: the value contract must
	// carry it byte-exact (item view prints the value plus one
	// newline; the plugin trims exactly one — the secret's own
	// trailing newline survives).
	ppWireKeySecret = "s3cr3t-wire-key-\n"
)

func newProtonPassRegistry(t *testing.T) *plugin.Registry {
	t.Helper()
	r := plugin.NewRegistry()
	if err := protonpass.Register(r); err != nil {
		t.Fatalf("protonpass.Register: %v", err)
	}
	return r
}

// ppSchema builds the schema source: the plugin declaration, the init
// decorator with the given arguments and the given items.
func ppSchema(initArgs, items string) string {
	return "# @plugin(proton-pass)\n# @initProtonPass(" + initArgs + ")\n\n" + items
}

// ppSecrets is the fake pass-cli's fixture manifest: canonical
// pass:// reference → secret.
func ppSecrets() map[string]string {
	return map[string]string{
		"pass://vault/db/password":         ppWireDBSecret,
		"pass://vault/cache/password":      "s3cr3t-wire-cache",
		"pass://vault/queue/password":      "s3cr3t-wire-queue",
		"pass://vault/item/key":            ppWireKeySecret,
		"pass://vault/work email/password": "s3cr3t-wire-spaced",
		"pass://Work/work email/username":  "wire-user-work",
		"pass://vault/missing/placeholder": "must-not-appear",
	}
}

// --- acceptance: resolution through the real load path -------------------------

func TestProtonPassWireResolution(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(pass://vault/db/password)\n"+
				"REDIS=protonpass(pass://vault/cache/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"EMAIL=" + ppWireDBSecret, "REDIS=s3cr3t-wire-cache"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	// One cached login per load, then one item view per unique
	// reference — the reference reaches the CLI as the canonical
	// pass:// URI in a single argv entry.
	want := []string{
		"login",
		"item\tview\tpass://vault/db/password",
		"item\tview\tpass://vault/cache/password",
	}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
	// The PAT rides the login invocation's env; the reads carry no
	// PAT (login is the CLI's only consumer) — every invocation runs
	// against one scoped session directory.
	envrec := fx.envrec(t)
	if len(envrec) != 3 {
		t.Fatalf("envrec = %q, want one line per invocation", envrec)
	}
	tok, dir, ok := strings.Cut(envrec[0], "\t")
	if !ok || tok != ppWireToken || dir == "-" || !strings.HasPrefix(dir, string(os.PathSeparator)) {
		t.Errorf("envrec login line = %q, want the PAT via env and a scoped session directory", envrec[0])
	}
	for _, line := range envrec[1:] {
		if line != "-\t"+dir {
			t.Errorf("envrec read line = %q, want no PAT and the same scoped session directory %q", line, dir)
		}
	}
	for _, secret := range []string{ppWireDBSecret, "s3cr3t-wire-cache"} {
		if strings.Contains(stderr, secret) {
			t.Errorf("stderr = %q, must not carry the resolved secret %q", stderr, secret)
		}
	}
}

// TestProtonPassWireBareRefCanonicalized: the pass:// scheme is
// optional sugar — a bare vault/item/field reference resolves through
// the CLI as the canonical pass:// URI.
func TestProtonPassWireBareRefCanonicalized(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(vault/db/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+ppWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	want := []string{"login", "item\tview\tpass://vault/db/password"}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (the bare reference canonicalized)", got, want)
	}
}

// TestProtonPassWirePATArrivesViaEnvNeverArgv: the $ITEM handoff
// resolved (the instance received the token value) and the token
// reached the CLI through its documented env mechanism — never argv
// (world-visible in the process list), fixture-asserted.
func TestProtonPassWirePATArrivesViaEnvNeverArgv(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if got := fx.invocations(t); len(got) == 0 {
		t.Fatal("invocations: got none, want the login + read calls")
	}
	for _, line := range fx.invocations(t) {
		if strings.Contains(line, ppWireToken) {
			t.Errorf("argv record = %q, must not carry the PAT", line)
		}
	}
	envrec := fx.envrec(t)
	if len(envrec) == 0 || !strings.HasPrefix(envrec[0], ppWireToken+"\t") {
		t.Errorf("envrec = %q, want the login invocation carrying the PAT via env", envrec)
	}
	// The schema holds the reference, not the literal; no output
	// channel carries the token.
	if strings.Contains(stdout, ppWireToken) {
		t.Errorf("stdout = %q, must not carry the PAT", stdout)
	}
	if strings.Contains(stderr, ppWireToken) {
		t.Errorf("stderr = %q, must not carry the PAT", stderr)
	}
}

// --- acceptance: bounded bulk ----------------------------------------------------

// TestProtonPassWireBulkBounded: D repeats A's reference — the cached
// read serves it without a second invocation. N unique references =
// N item view invocations + one cached login, duplicates deduped
// (decision 6 — the pass decision-7 / 1password Option B shape).
func TestProtonPassWireBulkBounded(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"A=protonpass(pass://vault/db/password)\n"+
				"B=protonpass(pass://vault/cache/password)\n"+
				"C=protonpass(pass://vault/queue/password)\n"+
				"D=protonpass(pass://vault/db/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"A=" + ppWireDBSecret, "B=s3cr3t-wire-cache", "C=s3cr3t-wire-queue", "D=" + ppWireDBSecret} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	want := []string{
		"login",
		"item\tview\tpass://vault/db/password",
		"item\tview\tpass://vault/cache/password",
		"item\tview\tpass://vault/queue/password",
	}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (one login + one read per distinct reference)", got, want)
	}
}

// TestProtonPassWireExactValueKeepsTrailingNewline: item view prints
// the field value plus one newline; the plugin trims exactly one — a
// secret's own trailing newline survives into the value contract
// (the quoted+escaped env render; a trimmed render would lose it).
func TestProtonPassWireExactValueKeepsTrailingNewline(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN", "KEY=protonpass(pass://vault/item/key)\n"),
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

// --- acceptance: parse errors + CLI failures ---------------------------------------

func TestProtonPassWireParseErrors(t *testing.T) {
	tests := []struct {
		name    string
		ref     string
		wantErr []string
	}{
		{name: "missing field component", ref: "vault/db", wantErr: []string{"missing components"}},
		{name: "missing components with scheme", ref: "pass://vault/db", wantErr: []string{"missing components"}},
		{name: "empty vault", ref: "pass:///db/password", wantErr: []string{"empty component"}},
		{name: "empty item", ref: "pass://vault//password", wantErr: []string{"empty component"}},
		{name: "empty field (trailing slash)", ref: "pass://vault/db/", wantErr: []string{"empty component"}},
		{name: "too many components", ref: "pass://vault/db/section/password", wantErr: []string{"too many components"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PP_WIRE_TOKEN", ppWireToken)
			fx := newFakePassCLI(t, ppSecrets())
			code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
				".env.schema": ppSchema("token=$PP_WIRE_TOKEN", "EMAIL=protonpass("+tt.ref+")\n"),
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
			if got := fx.invocations(t); len(got) != 0 {
				t.Errorf("invocations = %q, want none (the parse error precedes any exec)", got)
			}
		})
	}
}

// TestProtonPassWireUnknownItem: a failing item view (unknown vault /
// item / field) surfaces as a located error naming the reference
// (decision 6) — the CLI diagnostic (clipped) and the item key, never
// a secret.
func TestProtonPassWireUnknownItem(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	fx.setKnob(t, "view_exit", "1")
	fx.setKnob(t, "view_msg", "Error retrieving item: cannot find item")
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(pass://vault/missing/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"Error retrieving item", "pass://vault/missing/password", "EMAIL", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	for _, secret := range ppSecrets() {
		if secret != "" && strings.Contains(stderr, secret) {
			t.Errorf("stderr = %q, must not carry the resolved secret %q", stderr, secret)
		}
	}
}

// TestProtonPassWireLoginFailure: a failing login surfaces as a
// located error naming the reference; no item view runs (the login
// precedes the reads).
func TestProtonPassWireLoginFailure(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	fx.setKnob(t, "login_exit", "1")
	fx.setKnob(t, "login_msg", "Personal access token invalid or expired")
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"Personal access token invalid or expired", "pass://vault/db/password", "EMAIL", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	want := []string{"login"}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (the reads never run)", got, want)
	}
}

// TestProtonPassWireStdoutDiscardedOnFailure: a failing item view that
// emitted partial stdout — every error branch of runPassCLI discards
// the command's stdout; it must never surface in any output channel.
func TestProtonPassWireStdoutDiscardedOnFailure(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	const partial = "partial-stdout-must-not-surface"
	fx := newFakePassCLI(t, ppSecrets())
	fx.setKnob(t, "view_stdout_partial", partial)
	fx.setKnob(t, "view_exit", "1")
	fx.setKnob(t, "view_msg", "Error retrieving item")
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"Error retrieving item", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	for _, leak := range []string{partial, ppWireDBSecret} {
		if strings.Contains(stdout, leak) || strings.Contains(stderr, leak) {
			t.Errorf("output = %q / %q, must not carry %q (stdout is discarded on failure)", stdout, stderr, leak)
		}
	}
}

// TestProtonPassWireTokenRedactedFromFailures: even when the CLI's own
// stderr echoes the PAT, the error channel stays clean — the plugin
// redacts every token occurrence from the clipped diagnostics (the
// login invocation carries the PAT via env; it must never surface).
func TestProtonPassWireTokenRedactedFromFailures(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	fx.setKnob(t, "login_exit", "1")
	fx.setKnob(t, "login_msg", "authentication failed for token "+ppWireToken)
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "authentication failed") {
		t.Errorf("stderr = %q, want the CLI diagnostic to survive", stderr)
	}
	if !strings.Contains(stderr, "[redacted]") {
		t.Errorf("stderr = %q, want the token occurrence redacted", stderr)
	}
	if strings.Contains(stderr, ppWireToken) || strings.Contains(stdout, ppWireToken) {
		t.Errorf("output = %q / %q, must not carry the PAT", stdout, stderr)
	}
}

// TestProtonPassWireTokenRedactedAcrossClipBoundary: a token straddling
// the 200-byte clip boundary must still be fully redacted — redaction
// runs BEFORE clipping, so the cut cannot leave a token prefix in the
// error channel (a clip-then-redact order leaks the pre-cut prefix:
// the full-token match no longer finds the split token).
func TestProtonPassWireTokenRedactedAcrossClipBoundary(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	fx.setKnob(t, "login_exit", "1")
	// Geometry: 190 filler bytes, then the token — it starts at byte
	// 190 and straddles the 200-byte cut; the pre-cut fraction is the
	// token's first 10 bytes.
	const fillerLen = 190
	fx.setKnob(t, "login_msg", strings.Repeat("x", fillerLen)+ppWireToken+" trailing diagnostics")
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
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
	cutPrefix := ppWireToken[:200-fillerLen]
	for _, leak := range []string{ppWireToken, cutPrefix} {
		if strings.Contains(stderr, leak) || strings.Contains(stdout, leak) {
			t.Errorf("output = %q / %q, must not carry the PAT (or its clip-boundary prefix %q)", stdout, stderr, leak)
		}
	}
}

// --- acceptance: selected-but-unavailable ------------------------------------------

func TestProtonPassWireMissingCLI(t *testing.T) {
	// An empty PATH dir hides any system pass-cli: LookPath fails at
	// resolve time (decision 4 — not at load).
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	newFakePassCLI(t, ppSecrets()) // TMPDIR containment for the session dir
	t.Setenv("PATH", t.TempDir())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"pass-cli", "not found on PATH", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
}

// TestProtonPassWireMissingTokenArg: the init decorator without token=
// — rejected at declaration (the validator), loudly, naming the
// argument; no pass-cli invocation happens.
func TestProtonPassWireMissingTokenArg(t *testing.T) {
	fx := newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"initProtonPass", "token", "required"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none (the declaration fails before any exec)", got)
	}
}

// TestProtonPassWireLiteralTokenRejected: an inline literal token= is
// rejected at declaration (the sensitive-argument policy); no
// pass-cli invocation happens.
func TestProtonPassWireLiteralTokenRejected(t *testing.T) {
	fx := newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=pst_literal_rejected::KEY",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "sensitive") {
		t.Errorf("stderr = %q, want the sensitive-argument rejection", stderr)
	}
	if strings.Contains(stderr, "pst_literal_rejected") {
		t.Errorf("stderr = %q, must not echo the rejected literal", stderr)
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none", got)
	}
}

// TestProtonPassWireEmptyToken: token=$ITEM resolving to an empty
// value — a loud located error at resolve time (decision 4), no
// pass-cli invocation.
func TestProtonPassWireEmptyToken(t *testing.T) {
	t.Setenv("PP_EMPTY", "")
	fx := newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_EMPTY",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"empty value", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none (the token check precedes any exec)", got)
	}
}

// --- ambient-auth stripping ---------------------------------------------------------

// TestProtonPassWireAmbientAuthStripped: ambient PROTON_PASS auth
// variables never reach the child — an ambient PAT or session directory
// would replace the selected auth; the child sees exactly the
// instance PAT and the plugin's scoped session directory.
func TestProtonPassWireAmbientAuthStripped(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	t.Setenv("PROTON_PASS_PERSONAL_ACCESS_TOKEN", "ambient-pat-wire")
	t.Setenv("PROTON_PASS_SESSION_DIR", "/ambient/wire/session")
	fx := newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+ppWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	envrec := fx.envrec(t)
	if len(envrec) == 0 {
		t.Fatal("envrec: got none, want one line per invocation")
	}
	for _, line := range envrec {
		tok, dir, _ := strings.Cut(line, "\t")
		if tok == "ambient-pat-wire" {
			t.Errorf("envrec line = %q, the ambient PAT must not reach the child", line)
		}
		if dir == "/ambient/wire/session" {
			t.Errorf("envrec line = %q, the ambient session directory must not reach the child", line)
		}
	}
	if !strings.HasPrefix(envrec[0], ppWireToken+"\t") {
		t.Errorf("envrec = %q, want the instance PAT on the login invocation", envrec)
	}
}

// --- instance selection -------------------------------------------------------------

func TestProtonPassWireInstanceSelection(t *testing.T) {
	t.Setenv("PP_DEV_TOKEN", ppWireDevToken)
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": "# @plugin(proton-pass)\n" +
			"# @initProtonPass(id=dev, token=$PP_DEV_TOKEN)\n" +
			"# @initProtonPass(id=prod, token=$PP_WIRE_TOKEN)\n" +
			"\n" +
			"DEV=protonpass(pass://vault/db/password, id=dev)\n" +
			"PROD=protonpass(pass://vault/cache/password, id=prod)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"DEV=" + ppWireDBSecret, "PROD=s3cr3t-wire-cache"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	// Each instance logs in with its own PAT against its own session
	// directory (instance-scoped caches and sessions): two logins, two
	// views, two distinct session directories.
	envrec := fx.envrec(t)
	if len(envrec) != 4 {
		t.Fatalf("envrec = %q, want one line per invocation (2 logins + 2 views)", envrec)
	}
	byDir := map[string][]string{}
	for _, line := range envrec {
		tok, dir, _ := strings.Cut(line, "\t")
		if dir == "-" {
			t.Errorf("envrec line = %q, want a scoped session directory", line)
			continue
		}
		byDir[dir] = append(byDir[dir], tok)
	}
	if len(byDir) != 2 {
		t.Errorf("envrec = %q, want two distinct session directories (one per instance)", envrec)
	}
	for dir, toks := range byDir {
		slices.Sort(toks)
		switch {
		case slices.Equal(toks, []string{"-", ppWireDevToken}):
		case slices.Equal(toks, []string{"-", ppWireToken}):
		default:
			t.Errorf("session dir %s: tokens = %q, want one PAT login and one PAT-free read", dir, toks)
		}
	}
	// The instances resolve in schema order: each logs in with its own
	// PAT (instance-scoped caches), then reads its reference.
	want := []string{
		"login",
		"item\tview\tpass://vault/db/password",
		"login",
		"item\tview\tpass://vault/cache/password",
	}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (instance-scoped caches)", got, want)
	}
}

// --- CLI single argv + stdin closed ---------------------------------------------------

// TestProtonPassWireSingleArgv: a vault/item name containing whitespace
// (pass-cli's secret references support names with spaces) arrives as
// ONE argv entry (a shell-interpolated call would split it).
func TestProtonPassWireSingleArgv(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"REF_S=pass://vault/work email/password\n"+
				"EMAIL=protonpass($REF_S)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL=s3cr3t-wire-spaced") {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	want := []string{"login", "item\tview\tpass://vault/work email/password"}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (the reference is one argv entry)", got, want)
	}
}

// TestProtonPassWireStdinClosed: pass-cli runs with stdin closed — a
// CLI that would prompt fails loudly instead of hanging the load (the
// fake fails every invocation when the stdin probe reads EOF).
func TestProtonPassWireStdinClosed(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	fx := newFakePassCLI(t, ppSecrets())
	fx.setKnob(t, "stdin_probe", "1")
	code, stdout, stderr := runPassWireLoad(t, newProtonPassRegistry(t), map[string]string{
		".env.schema": ppSchema("token=$PP_WIRE_TOKEN",
			"EMAIL=protonpass(pass://vault/db/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if !strings.Contains(stderr, "stdin closed") {
		t.Errorf("stderr = %q, want the probe's stdin-closed diagnostic (pass-cli never prompts)", stderr)
	}
	if strings.Contains(stderr, ppWireDBSecret) {
		t.Errorf("stderr = %q, must not carry the secret", stderr)
	}
}

// --- the compiled-in registry -----------------------------------------------------------

// TestProtonPassWireBuiltinRegistry exercises the production path: the
// real builtinPlugins registry (NewLoadCommand, no injection) — the
// plugin's ONE registration line in newBuiltinPlugins.
func TestProtonPassWireBuiltinRegistry(t *testing.T) {
	t.Setenv("PP_WIRE_TOKEN", ppWireToken)
	newFakePassCLI(t, ppSecrets())
	dir := t.TempDir()
	schema := ppSchema("token=$PP_WIRE_TOKEN", "EMAIL=protonpass(pass://vault/db/password)\n")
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
	if !strings.Contains(outBuf.String(), "EMAIL="+ppWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret via builtinPlugins", outBuf.String())
	}
	if strings.Contains(errBuf.String(), ppWireDBSecret) {
		t.Errorf("stderr = %q, must not carry the resolved secret", errBuf.String())
	}
}

// --- the fake pass-cli fixture -------------------------------------------------------------

// fakePassCLI is a fake pass-cli fixture: a shell script that records
// every invocation (argv — tab-separated — and the auth env: the PAT
// and the session directory, one line per call) and serves `item view`
// from one-file-per-ref fixtures.
type fakePassCLI struct{ root string }

// fakePassCLIScript is the fixture script; @ROOT@ is replaced with the
// fixture root at generation time. The value fixtures hold the base64
// of the value on line 2 — the fake prints the decoded value plus
// exactly one newline, the println! shape of the real CLI's field
// output (a value's own trailing newline survives the round trip).
const fakePassCLIScript = `#!/bin/sh
# Fake pass-cli (test fixture): records every invocation (argv —
# tab-separated — and the auth env: the PAT and the session
# directory) and serves "item view" from one-file-per-ref fixtures
# under @ROOT@/refs (line 1: the reference; line 2: the base64 of the
# value). Knobs: login_exit / view_exit (+ the _msg diagnostic on
# stderr) fail the command; view_stdout_partial emits partial stdout
# before the failure (the stdout-discard-on-error regression mode);
# stdin_probe fails every invocation whose stdin reads open.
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
pt=-
sd=-
[ -n "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" ] && pt="$PROTON_PASS_PERSONAL_ACCESS_TOKEN"
[ -n "$PROTON_PASS_SESSION_DIR" ] && sd="$PROTON_PASS_SESSION_DIR"
printf '%s\t%s\n' "$pt" "$sd" >> "$root/envrec"
if [ -f "$root/stdin_probe" ]; then
	if read -r probe; then
		printf 'stdin was open\n' >&2
		exit 8
	fi
	printf 'stdin closed\n' >&2
	exit 7
fi
case "$1" in
login)
	if [ -f "$root/login_exit" ]; then
		[ -f "$root/login_msg" ] && cat "$root/login_msg" >&2
		exit "$(cat "$root/login_exit")"
	fi
	if [ -z "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" ]; then
		printf 'Personal access token not found. Set PROTON_PASS_PERSONAL_ACCESS_TOKEN environment variable\n' >&2
		exit 1
	fi
	printf 'fake login ok\n'
	exit 0
;;
item)
	if [ "$2" = "view" ]; then
		shift 2
		ref=
		for a in "$@"; do
			case "$a" in
			-*) ;;
			*) ref="$a"; break ;;
			esac
		done
		if [ -f "$root/view_stdout_partial" ]; then
			cat "$root/view_stdout_partial"
		fi
		if [ -f "$root/view_exit" ]; then
			[ -f "$root/view_msg" ] && cat "$root/view_msg" >&2
			exit "$(cat "$root/view_exit")"
		fi
		for f in "$root"/refs/*; do
			[ -f "$f" ] || continue
			IFS= read -r fref < "$f"
			if [ "$fref" = "$ref" ]; then
				tail -n +2 "$f" | base64 -d
				printf '\n'
				exit 0
			fi
		done
		printf 'Error retrieving item: cannot find item for %s\n' "$ref" >&2
		exit 1
	fi
	printf 'fake pass-cli: unsupported subcommand: %s %s\n' "$1" "$2" >&2
	exit 64
;;
*)
	printf 'fake pass-cli: unsupported subcommand: %s\n' "$1" >&2
	exit 64
;;
esac
`

func newFakePassCLI(t *testing.T, secrets map[string]string) *fakePassCLI {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake pass-cli is a POSIX shell script")
	}
	root := t.TempDir()
	// Contain the plugin's scoped session directories (created under
	// the system temp dir) inside the test's temp tree — they are
	// reclaimed with it (the plugin has no teardown seam).
	tmpDir := filepath.Join(root, "tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		t.Fatalf("mkdir tmp: %v", err)
	}
	t.Setenv("TMPDIR", tmpDir)
	if err := os.Mkdir(filepath.Join(root, "refs"), 0o755); err != nil {
		t.Fatalf("mkdir refs: %v", err)
	}
	i := 0
	for ref, value := range secrets {
		data := ref + "\n" + base64.StdEncoding.EncodeToString([]byte(value)) + "\n"
		if err := os.WriteFile(filepath.Join(root, "refs", fmt.Sprintf("ref%d", i)), []byte(data), 0o644); err != nil {
			t.Fatalf("write ref fixture: %v", err)
		}
		i++
	}
	script := strings.ReplaceAll(fakePassCLIScript, "@ROOT@", root)
	if err := os.WriteFile(filepath.Join(root, "pass-cli"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake pass-cli: %v", err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Prime the exec: a freshly written script can hit a transient
	// ETXTBSY under load (the fake bw/op precedent); the priming call
	// lands in the record files, which we truncate afterwards.
	for attempt := 1; ; attempt++ {
		_, primeErr := runFakePassCLIPrime(root)
		if primeErr == nil || !errors.Is(primeErr, syscall.ETXTBSY) {
			break
		}
		if attempt >= 20 {
			t.Fatalf("fake pass-cli priming after %d attempts: %v", attempt, primeErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, name := range []string{"record", "envrec"} {
		if err := os.Truncate(filepath.Join(root, name), 0); err != nil {
			t.Fatalf("truncate %s: %v", name, err)
		}
	}
	return &fakePassCLI{root: root}
}

func runFakePassCLIPrime(root string) (string, error) {
	out, err := exec.Command(filepath.Join(root, "pass-cli"), "fake-prime").Output()
	return string(out), err
}

func (f *fakePassCLI) setKnob(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// invocations returns the recorded invocations (one line per call:
// argv — tab-separated), in order.
func (f *fakePassCLI) invocations(t *testing.T) []string {
	t.Helper()
	return recordLines(t, filepath.Join(f.root, "record"))
}

// envrec returns the recorded auth env per invocation (one line per
// call: the PAT and the session directory — each the value or "-",
// tab-separated), in order.
func (f *fakePassCLI) envrec(t *testing.T) []string {
	t.Helper()
	return recordLines(t, filepath.Join(f.root, "envrec"))
}

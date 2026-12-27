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
	"github.com/ripmav/golock/internal/plugins/dashlane"
)

// The E10S3 dashlane pipeline tests (WP E10S3 decision 9): the plugin
// through the REAL load/resolve path — envspec → activate → resolve —
// with a fake dcli fixture on PATH (the fake-CLI pattern of
// protonpasswire_test.go / keepasswire_test.go: argv + auth-env
// recording, exit-code knobs, no real Dashlane, no real dcli, no
// network). Every test here is serial: the fake dcli fixture puts
// itself on PATH via t.Setenv.

const (
	// dlWireDeviceKey is the fixture service device key — the dls_…
	// shape `dcli devices register` prints; never a real credential.
	dlWireDeviceKey = "dls_WIRE_ACCESS_KEY_WIRE_DEVICE_SECRET::KEY"
	// dlWireDevDeviceKey is the second instance's fixture key.
	dlWireDevDeviceKey = "dls_WIRE_DEV_ACCESS_KEY_WIRE_DEV_SECRET::KEY"
	// dlWireDBSecret is the default fixture secret.
	dlWireDBSecret = "s3cr3t-wire-db"
	// dlWireKeySecret ends with a newline: the value contract must
	// carry it byte-exact (read prints the value plus one newline; the
	// plugin trims exactly one — the secret's own trailing newline
	// survives).
	dlWireKeySecret = "s3cr3t-wire-key-\n"
)

func newDashlaneRegistry(t *testing.T) *plugin.Registry {
	t.Helper()
	r := plugin.NewRegistry()
	if err := dashlane.Register(r); err != nil {
		t.Fatalf("dashlane.Register: %v", err)
	}
	return r
}

// dlSchema builds the schema source: the plugin declaration, the init
// decorator with the given arguments and the given items.
func dlSchema(initArgs, items string) string {
	return "# @plugin(dashlane)\n# @initDashlane(" + initArgs + ")\n\n" + items
}

// dlSecrets is the fake dcli's fixture manifest: dl:// reference →
// secret. The reference keys are the EXACT URIs the CLI receives (the
// identifier is the secret's ID or title; the field is optional; the
// transformer query rides through).
func dlSecrets() map[string]string {
	return map[string]string{
		"dl://DLWIREID/password":         dlWireDBSecret,
		"dl://DLWIRECACHE/password":      "s3cr3t-wire-cache",
		"dl://DLWIREQUEUE/password":      "s3cr3t-wire-queue",
		"dl://DLWIREID/username":         "wire-user",
		"dl://work email/password":       "s3cr3t-wire-spaced",
		"dl://DLWIREID/key":              dlWireKeySecret,
		"dl://DLWIREID/password?otp":     "123456",
		"dl://DLWIREJSON":                `{"id":"DLWIREJSON","password":"s3cr3t-wire-json"}`,
		"dl://DLWIREMISSING/placeholder": "must-not-appear",
	}
}

// --- acceptance: resolution through the real load path -------------------------

func TestDashlaneWireResolution(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"EMAIL=dl(dl://DLWIREID/password)\n"+
				"REDIS=dl(dl://DLWIRECACHE/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"EMAIL=" + dlWireDBSecret, "REDIS=s3cr3t-wire-cache"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	// One cached read per unique reference — no login/session step
	// (dcli reads the env credentials at every startup).
	want := []string{
		"read\tdl://DLWIREID/password",
		"read\tdl://DLWIRECACHE/password",
	}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
	// The device key rides every invocation's env (the CLI reads it at
	// startup — there is no login that consumes it once).
	for _, line := range fx.envrec(t) {
		if line != dlWireDeviceKey {
			t.Errorf("envrec = %q, want the instance device key on every invocation", line)
		}
	}
	for _, secret := range []string{dlWireDBSecret, "s3cr3t-wire-cache"} {
		if strings.Contains(stderr, secret) {
			t.Errorf("stderr = %q, must not carry the resolved secret %q", stderr, secret)
		}
	}
}

// TestDashlaneWireWholeSecretReference: the field is optional in the
// verified dcli shape — a reference without a field reaches the CLI
// unchanged and resolves the whole secret (the CLI's JSON form).
func TestDashlaneWireWholeSecretReference(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"ITEM=dl(dl://DLWIREJSON)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "s3cr3t-wire-json") {
		t.Errorf("stdout = %q, want the whole-secret JSON value", stdout)
	}
	want := []string{"read\tdl://DLWIREJSON"}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (the field-less reference reaches the CLI unchanged)", got, want)
	}
	if strings.Contains(stderr, "s3cr3t-wire-json") {
		t.Errorf("stderr = %q, must not carry the resolved secret", stderr)
	}
}

// TestDashlaneWireTransformerPassthrough: the optional ?transformer
// query rides through to the CLI unchanged (the CLI owns the
// transformer grammar — ?otp resolves a one-time password).
func TestDashlaneWireTransformerPassthrough(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"OTP=dl(dl://DLWIREID/password?otp)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "OTP=123456") {
		t.Errorf("stdout = %q, want the transformed value", stdout)
	}
	want := []string{"read\tdl://DLWIREID/password?otp"}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (the transformer query rides through)", got, want)
	}
}

// --- acceptance: the device key via env, never argv ------------------------------

// TestDashlaneWireDeviceKeyViaEnvNeverArgv: the $ITEM handoff resolved
// (the instance received the device key value) and the key reached the
// CLI through its documented DASHLANE_SERVICE_DEVICE_KEYS env mechanism
// — never argv (world-visible in the process list), fixture-asserted.
func TestDashlaneWireDeviceKeyViaEnvNeverArgv(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if got := fx.invocations(t); len(got) == 0 {
		t.Fatal("invocations: got none, want the read call")
	}
	for _, line := range fx.invocations(t) {
		if strings.Contains(line, dlWireDeviceKey) {
			t.Errorf("argv record = %q, must not carry the device key", line)
		}
	}
	envrec := fx.envrec(t)
	if len(envrec) == 0 || envrec[0] != dlWireDeviceKey {
		t.Errorf("envrec = %q, want the device key via the documented env mechanism", envrec)
	}
	// The schema holds the reference, not the literal; no output
	// channel carries the device key.
	if strings.Contains(stdout, dlWireDeviceKey) {
		t.Errorf("stdout = %q, must not carry the device key", stdout)
	}
	if strings.Contains(stderr, dlWireDeviceKey) {
		t.Errorf("stderr = %q, must not carry the device key", stderr)
	}
}

// TestDashlaneWireAmbientDeviceKeyStripped: an ambient
// DASHLANE_SERVICE_DEVICE_KEYS never reaches the child — an ambient
// device key would replace the selected auth; the child sees exactly
// the instance key.
func TestDashlaneWireAmbientDeviceKeyStripped(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	t.Setenv("DASHLANE_SERVICE_DEVICE_KEYS", "ambient-wire-device-key")
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+dlWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	envrec := fx.envrec(t)
	if len(envrec) == 0 {
		t.Fatal("envrec: got none, want one line per invocation")
	}
	for _, line := range envrec {
		if line == "ambient-wire-device-key" {
			t.Errorf("envrec line = %q, the ambient device key must not reach the child", line)
		}
		if line != dlWireDeviceKey {
			t.Errorf("envrec line = %q, want the instance device key", line)
		}
	}
}

// TestDashlaneWireInteractiveNoDeviceKey: the interactive path — an
// @initDashlane() without device_key= is a valid instance (the CLI's
// own local credential store authenticates); no service-device-key env
// reaches the child, and an ambient one is stripped, not passed through.
func TestDashlaneWireInteractiveNoDeviceKey(t *testing.T) {
	t.Setenv("DASHLANE_SERVICE_DEVICE_KEYS", "ambient-wire-device-key")
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+dlWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	envrec := fx.envrec(t)
	if len(envrec) == 0 {
		t.Fatal("envrec: got none, want one line per invocation")
	}
	for _, line := range envrec {
		if line != "-" {
			t.Errorf("envrec line = %q, want no service device key (ambient stripped, none configured)", line)
		}
	}
}

// --- acceptance: bounded bulk ----------------------------------------------------

// TestDashlaneWireBulkBounded: D repeats A's reference — the cached
// read serves it without a second invocation. N unique references =
// N read invocations, duplicates deduped (decision 6 — the pass
// decision-7 / 1password Option B / proton-pass decision-6 shape).
func TestDashlaneWireBulkBounded(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"A=dl(dl://DLWIREID/password)\n"+
				"B=dl(dl://DLWIRECACHE/password)\n"+
				"C=dl(dl://DLWIREQUEUE/password)\n"+
				"D=dl(dl://DLWIREID/password)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"A=" + dlWireDBSecret, "B=s3cr3t-wire-cache", "C=s3cr3t-wire-queue", "D=" + dlWireDBSecret} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	want := []string{
		"read\tdl://DLWIREID/password",
		"read\tdl://DLWIRECACHE/password",
		"read\tdl://DLWIREQUEUE/password",
	}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (one read per distinct reference)", got, want)
	}
}

// TestDashlaneWireExactValueKeepsTrailingNewline: read prints the value
// plus one newline; the plugin trims exactly one — a secret's own
// trailing newline survives into the value contract (the quoted+escaped
// env render; a trimmed render would lose it).
func TestDashlaneWireExactValueKeepsTrailingNewline(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY", "KEY=dl(dl://DLWIREID/key)\n"),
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

func TestDashlaneWireParseErrors(t *testing.T) {
	tests := []struct {
		name    string
		ref     string
		wantErr []string
	}{
		{name: "missing scheme", ref: "DLWIREID/password", wantErr: []string{"missing the dl:// scheme"}},
		{name: "https scheme", ref: "https://DLWIREID/password", wantErr: []string{"missing the dl:// scheme"}},
		{name: "empty identifier", ref: "dl:///password", wantErr: []string{"empty component"}},
		{name: "empty field (trailing slash)", ref: "dl://DLWIREID/", wantErr: []string{"empty component"}},
		{name: "too many components", ref: "dl://a/b/c", wantErr: []string{"too many components"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
			fx := newFakeDcli(t, dlSecrets())
			code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
				".env.schema": dlSchema("device_key=$DL_WIRE_KEY", "EMAIL=dl("+tt.ref+")\n"),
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

// TestDashlaneWireUnknownItem: a reference the CLI cannot find surfaces
// as a located error naming the reference (decision 7) — the CLI
// diagnostic (clipped) and the item key, never a secret.
func TestDashlaneWireUnknownItem(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"EMAIL=dl(dl://DLWIREGONE/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"No matching item found", "dl://DLWIREGONE/password", "EMAIL", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	for _, secret := range dlSecrets() {
		if secret != "" && strings.Contains(stderr, secret) {
			t.Errorf("stderr = %q, must not carry the resolved secret %q", stderr, secret)
		}
	}
}

// TestDashlaneWireStdoutDiscardedOnFailure: a failing read that emitted
// partial stdout — every error branch of runDcli discards the command's
// stdout; it must never surface in any output channel.
func TestDashlaneWireStdoutDiscardedOnFailure(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	const partial = "partial-stdout-must-not-surface"
	fx := newFakeDcli(t, dlSecrets())
	fx.setKnob(t, "read_stdout_partial", partial)
	fx.setKnob(t, "read_exit", "1")
	fx.setKnob(t, "read_msg", "No matching field found")
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"No matching field found", "failed (exit 1)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	for _, leak := range []string{partial, dlWireDBSecret} {
		if strings.Contains(stdout, leak) || strings.Contains(stderr, leak) {
			t.Errorf("output = %q / %q, must not carry %q (stdout is discarded on failure)", stdout, stderr, leak)
		}
	}
}

// --- acceptance: device-key redaction ------------------------------------------------

// TestDashlaneWireDeviceKeyRedactedFromFailures: even when the CLI's own
// stderr echoes the device key, the error channel stays clean — the
// plugin redacts every device-key occurrence from the clipped
// diagnostics (the key rides the invocation env; it must never surface).
func TestDashlaneWireDeviceKeyRedactedFromFailures(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	fx := newFakeDcli(t, dlSecrets())
	fx.setKnob(t, "read_exit", "1")
	fx.setKnob(t, "read_msg", "Device credentials has a wrong format for "+dlWireDeviceKey)
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "Device credentials has a wrong format") {
		t.Errorf("stderr = %q, want the CLI diagnostic to survive", stderr)
	}
	if !strings.Contains(stderr, "[redacted]") {
		t.Errorf("stderr = %q, want the device-key occurrence redacted", stderr)
	}
	if strings.Contains(stderr, dlWireDeviceKey) || strings.Contains(stdout, dlWireDeviceKey) {
		t.Errorf("output = %q / %q, must not carry the device key", stdout, stderr)
	}
}

// TestDashlaneWireDeviceKeyRedactedAcrossClipBoundary: a device key
// straddling the 200-byte clip boundary must still be fully redacted —
// redaction runs BEFORE clipping, so the cut cannot leave a key prefix
// in the error channel (a clip-then-redact order leaks the pre-cut
// prefix: the full-key match no longer finds the split key).
func TestDashlaneWireDeviceKeyRedactedAcrossClipBoundary(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	fx := newFakeDcli(t, dlSecrets())
	fx.setKnob(t, "read_exit", "1")
	// Geometry: 190 filler bytes, then the key — it starts at byte 190
	// and straddles the 200-byte cut; the pre-cut fraction is the key's
	// first 10 bytes.
	const fillerLen = 190
	fx.setKnob(t, "read_msg", strings.Repeat("x", fillerLen)+dlWireDeviceKey+" trailing diagnostics")
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "[redacted]") {
		t.Errorf("stderr = %q, want the device key redacted across the clip boundary", stderr)
	}
	cutPrefix := dlWireDeviceKey[:200-fillerLen]
	for _, leak := range []string{dlWireDeviceKey, cutPrefix} {
		if strings.Contains(stderr, leak) || strings.Contains(stdout, leak) {
			t.Errorf("output = %q / %q, must not carry the device key (or its clip-boundary prefix %q)", stdout, stderr, leak)
		}
	}
}

// --- acceptance: selected-but-unavailable ------------------------------------------

func TestDashlaneWireMissingCLI(t *testing.T) {
	// An empty PATH dir hides any system dcli: LookPath fails at resolve
	// time (decision 4 — not at load).
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	t.Setenv("PATH", t.TempDir())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"dcli", "not found on PATH", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
}

// TestDashlaneWireLiteralDeviceKeyRejected: an inline literal device
// key is rejected at declaration (the sensitive-argument policy); no
// dcli invocation happens.
func TestDashlaneWireLiteralDeviceKeyRejected(t *testing.T) {
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=dls_literal_rejected::KEY",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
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
	if strings.Contains(stderr, "dls_literal_rejected") {
		t.Errorf("stderr = %q, must not echo the rejected literal", stderr)
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none", got)
	}
}

// TestDashlaneWireForEnvDeviceKeyRejected: device_key=forEnv(...) is
// rejected at declaration with the dedicated message (the gated value
// is the "true" flag, never a credential); no dcli invocation happens.
func TestDashlaneWireForEnvDeviceKeyRejected(t *testing.T) {
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=forEnv(ci)",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"not supported", "device_key"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none", got)
	}
}

// TestDashlaneWireHyphenatedArgPointedAtDeviceKey: the handout's
// "device-key" wording hits the E10S2 init-argument grammar (no
// hyphens) — the rejection points at the workable device_key= name
// instead of a bare "unknown argument".
func TestDashlaneWireHyphenatedArgPointedAtDeviceKey(t *testing.T) {
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device-key=$DL_WIRE_KEY",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"hyphens", "device_key="} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none", got)
	}
}

// TestDashlaneWireUnknownArgRejected: an unknown init argument is
// rejected at declaration; no dcli invocation happens.
func TestDashlaneWireUnknownArgRejected(t *testing.T) {
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY, device_id=$DL_DEV_ID",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if !strings.Contains(stderr, "unknown argument") {
		t.Errorf("stderr = %q, want the unknown-argument rejection", stderr)
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none", got)
	}
}

// TestDashlaneWireEmptyDeviceKey: device_key=$ITEM resolving to an
// empty value — a loud located error at resolve time (the empty env
// value would silently drop to the interactive path), no dcli
// invocation.
func TestDashlaneWireEmptyDeviceKey(t *testing.T) {
	t.Setenv("DL_EMPTY", "")
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_EMPTY",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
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
		t.Errorf("invocations = %q, want none (the device-key check precedes any exec)", got)
	}
}

// TestDashlaneWireNoInitDecorator: the plugin declared without an
// @initDashlane decorator — the resolver needs an instance; the loud
// error names the fix (declare the init decorator, even empty for the
// interactive path); no dcli invocation happens.
func TestDashlaneWireNoInitDecorator(t *testing.T) {
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": "# @plugin(dashlane)\n\nEMAIL=dl(dl://DLWIREID/password)\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"no instance", "dashlane", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
	if got := fx.invocations(t); len(got) != 0 {
		t.Errorf("invocations = %q, want none", got)
	}
}

// --- CLI single argv + stdin closed ---------------------------------------------------

// TestDashlaneWireSingleArgv: a secret title containing whitespace
// (Dashlane titles support spaces) arrives as ONE argv entry (a
// shell-interpolated call would split it).
func TestDashlaneWireSingleArgv(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"REF_S=dl://work email/password\n"+
				"EMAIL=dl($REF_S)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL=s3cr3t-wire-spaced") {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	want := []string{"read\tdl://work email/password"}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (the reference is one argv entry)", got, want)
	}
}

// TestDashlaneWireStdinClosed: dcli runs with stdin closed — a CLI that
// would prompt fails loudly instead of hanging the load (the fake fails
// every invocation when the stdin probe reads open).
func TestDashlaneWireStdinClosed(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	fx := newFakeDcli(t, dlSecrets())
	fx.setKnob(t, "stdin_probe", "1")
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": dlSchema("device_key=$DL_WIRE_KEY",
			"EMAIL=dl(dl://DLWIREID/password)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if !strings.Contains(stderr, "stdin closed") {
		t.Errorf("stderr = %q, want the probe's stdin-closed diagnostic (dcli never prompts)", stderr)
	}
	if strings.Contains(stderr, dlWireDBSecret) {
		t.Errorf("stderr = %q, must not carry the secret", stderr)
	}
}

// --- instance selection -------------------------------------------------------------

func TestDashlaneWireInstanceSelection(t *testing.T) {
	t.Setenv("DL_DEV_KEY", dlWireDevDeviceKey)
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	fx := newFakeDcli(t, dlSecrets())
	code, stdout, stderr := runPassWireLoad(t, newDashlaneRegistry(t), map[string]string{
		".env.schema": "# @plugin(dashlane)\n" +
			"# @initDashlane(id=dev, device_key=$DL_DEV_KEY)\n" +
			"# @initDashlane(id=prod, device_key=$DL_WIRE_KEY)\n" +
			"\n" +
			"DEV=dl(dl://DLWIREID/username, id=dev)\n" +
			"PROD=dl(dl://DLWIRECACHE/password, id=prod)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"DEV=wire-user", "PROD=s3cr3t-wire-cache"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	// The instances resolve in schema order, each read carrying its own
	// device key (instance-scoped caches).
	want := []string{
		"read\tdl://DLWIREID/username",
		"read\tdl://DLWIRECACHE/password",
	}
	if got := fx.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (instance-scoped caches)", got, want)
	}
	envrec := fx.envrec(t)
	if !slices.Equal(envrec, []string{dlWireDevDeviceKey, dlWireDeviceKey}) {
		t.Errorf("envrec = %q, want one device key per instance's read", envrec)
	}
}

// --- the compiled-in registry -----------------------------------------------------------

// TestDashlaneWireBuiltinRegistry exercises the production path: the
// real builtinPlugins registry (NewLoadCommand, no injection) — the
// plugin's ONE registration line in newBuiltinPlugins.
func TestDashlaneWireBuiltinRegistry(t *testing.T) {
	t.Setenv("DL_WIRE_KEY", dlWireDeviceKey)
	newFakeDcli(t, dlSecrets())
	dir := t.TempDir()
	schema := dlSchema("device_key=$DL_WIRE_KEY", "EMAIL=dl(dl://DLWIREID/password)\n")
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
	if !strings.Contains(outBuf.String(), "EMAIL="+dlWireDBSecret) {
		t.Errorf("stdout = %q, want the resolved secret via builtinPlugins", outBuf.String())
	}
	if strings.Contains(errBuf.String(), dlWireDBSecret) {
		t.Errorf("stderr = %q, must not carry the resolved secret", errBuf.String())
	}
}

// --- the fake dcli fixture -------------------------------------------------------------

// fakeDcli is a fake dcli fixture: a shell script that records every
// invocation (argv — tab-separated — and the service-device-key env,
// one line per call) and serves `read <ref>` from one-file-per-ref
// fixtures.
type fakeDcli struct{ root string }

// fakeDcliScript is the fixture script; @ROOT@ is replaced with the
// fixture root at generation time. The value fixtures hold the base64
// of the value on line 2 — the fake prints the decoded value plus
// exactly one newline, the winston console-transport shape of the real
// CLI's read output (a value's own trailing newline survives the round
// trip).
const fakeDcliScript = `#!/bin/sh
# Fake dcli (test fixture): records every invocation (argv —
# tab-separated) and the service-device-key env (one line per call) and
# serves "read <ref>" from one-file-per-ref fixtures under @ROOT@/refs
# (line 1: the reference; line 2: the base64 of the value). Knobs:
# read_exit (+ the _msg diagnostic on stderr) fails the command;
# read_stdout_partial emits partial stdout before the failure (the
# stdout-discard-on-error regression mode); stdin_probe fails every
# invocation whose stdin reads open.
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
dk=-
[ -n "$DASHLANE_SERVICE_DEVICE_KEYS" ] && dk="$DASHLANE_SERVICE_DEVICE_KEYS"
printf '%s\n' "$dk" >> "$root/envrec"
if [ -f "$root/stdin_probe" ]; then
	if read -r probe; then
		printf 'stdin was open\n' >&2
		exit 8
	fi
	printf 'stdin closed\n' >&2
	exit 7
fi
case "$1" in
read)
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
			tail -n +2 "$f" | base64 -d
			printf '\n'
			exit 0
		fi
	done
	printf 'error: No matching item found for "%s"\n' "$ref" >&2
	exit 1
	;;
*)
	printf 'fake dcli: unsupported subcommand: %s\n' "$1" >&2
	exit 64
	;;
esac
`

func newFakeDcli(t *testing.T, secrets map[string]string) *fakeDcli {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake dcli is a POSIX shell script")
	}
	root := t.TempDir()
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
	script := strings.ReplaceAll(fakeDcliScript, "@ROOT@", root)
	if err := os.WriteFile(filepath.Join(root, "dcli"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake dcli: %v", err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Prime the exec: a freshly written script can hit a transient
	// ETXTBSY under load (the fake pass/op/keepass precedent); the
	// priming call lands in the record files, which we truncate
	// afterwards.
	for attempt := 1; ; attempt++ {
		_, primeErr := runFakeDcliPrime(root)
		if primeErr == nil || !errors.Is(primeErr, syscall.ETXTBSY) {
			break
		}
		if attempt >= 20 {
			t.Fatalf("fake dcli priming after %d attempts: %v", attempt, primeErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, name := range []string{"record", "envrec"} {
		if err := os.Truncate(filepath.Join(root, name), 0); err != nil {
			t.Fatalf("truncate %s: %v", name, err)
		}
	}
	return &fakeDcli{root: root}
}

func runFakeDcliPrime(root string) (string, error) {
	out, err := exec.Command(filepath.Join(root, "dcli"), "fake-prime").Output()
	return string(out), err
}

func (f *fakeDcli) setKnob(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// invocations returns the recorded invocations (one line per call:
// argv — tab-separated), in order.
func (f *fakeDcli) invocations(t *testing.T) []string {
	t.Helper()
	return recordLines(t, filepath.Join(f.root, "record"))
}

// envrec returns the recorded service-device-key env per invocation
// (one line per call: the key or "-"), in order.
func (f *fakeDcli) envrec(t *testing.T) []string {
	t.Helper()
	return recordLines(t, filepath.Join(f.root, "envrec"))
}

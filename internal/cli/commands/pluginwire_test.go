package commands

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/resolve"
)

// The E10S2 wiring tests (WP E10S2): the load command activates the
// declared plugins — declaration validation (abort-on-error), scoped
// standardVars warnings, the declared resolvers through the engine and
// the init instances' reference handoff — through the full CLI stack.

const (
	wirePlugin  = "wiretest"
	wireInitDec = "initWiretest"
	wireStdVar  = "WIRETEST_TOKEN"
)

// newWireTestRegistry returns a hand-written fake plugin for the wiring
// tests: an init decorator with the sensitive-argument reference policy
// and one standard var.
func newWireTestRegistry(t *testing.T) *plugin.Registry {
	t.Helper()
	r := plugin.NewRegistry()
	mustWire(t, r.Register(plugin.Plugin{Name: wirePlugin, Version: "1.0.0"}))
	mustWire(t, r.RegisterRootDecorator(wirePlugin, wireInitDec, wireInitValidate))
	mustWire(t, r.SetStandardVars(wirePlugin, wireStdVar))
	return r
}

// wireInitValidate mirrors the test plugin's policy: the token argument
// is sensitive and must be a reference ($ITEM), never an inline literal.
func wireInitValidate(d *envspec.Decorator) error {
	for part := range strings.SplitSeq(d.Raw, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || strings.TrimSpace(key) != "token" {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(value), "$") {
			return fmt.Errorf("%s: the token argument is sensitive; pass a reference ($ITEM), not an inline literal", wireInitDec)
		}
	}
	return nil
}

func mustWire(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// runWireLoad runs the load command through the full CLI stack with an
// injected plugin registry against a temp dir holding the given files.
func runWireLoad(t *testing.T, plugins *plugin.Registry, files map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(newLoadCommand(&outBuf, &errBuf, frozenEnv{getenv: os.Getenv, lookup: os.LookupEnv}, plugins))
	args = append([]string{"load", dir}, args...)
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// TestLoadWireUnknownPlugin: an unknown @plugin name fails the load
// loudly (exit non-zero, names the plugin + how to see registered
// names) and renders nothing.
func TestLoadWireUnknownPlugin(t *testing.T) {
	t.Parallel()
	code, stdout, stderr := runWireLoad(t, plugin.NewRegistry(), map[string]string{
		".env.schema": "# @plugin(nosuchplugin)\n\nKEY=value\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stderr: %q)", stderr)
	}
	if !strings.Contains(stderr, "nosuchplugin") || !strings.Contains(stderr, "no plugins are registered") {
		t.Errorf("stderr = %q, want it to name the unknown plugin and the empty registry", stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
}

// TestLoadWireHappyPath: a declared plugin with an init decorator and a
// $ITEM reference loads end-to-end; the scoped standardVars warning
// appears exactly once.
func TestLoadWireHappyPath(t *testing.T) {
	t.Parallel()
	r := newWireTestRegistry(t)
	code, stdout, stderr := runWireLoad(t, r, map[string]string{
		".env.schema": "# @plugin(" + wirePlugin + ")\n" +
			"# @" + wireInitDec + "(id=dev, token=$SECRET_ITEM)\n" +
			"\nSECRET_ITEM=hunter2-wire\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "SECRET_ITEM=hunter2-wire") {
		t.Errorf("stdout = %q, want the loaded item", stdout)
	}
	if n := strings.Count(stderr, wireStdVar); n != 1 {
		t.Errorf("the %s warning appears %d times, want exactly 1 (stderr: %q)", wireStdVar, n, stderr)
	}
}

// TestLoadWireDuplicateDeclarationIdempotent: the same plugin declared
// in two files is one activation — one warning, no double wiring.
func TestLoadWireDuplicateDeclarationIdempotent(t *testing.T) {
	t.Parallel()
	r := newWireTestRegistry(t)
	code, stdout, stderr := runWireLoad(t, r, map[string]string{
		".env.schema": "# @plugin(" + wirePlugin + ")\n\n# @" + wireInitDec + "(id=dev, token=$SECRET_ITEM)\n\nSECRET_ITEM=hunter2-wire\n",
		".env":        "# @plugin(" + wirePlugin + ")\n\n# @" + wireInitDec + "(id=dev, token=$SECRET_ITEM)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "SECRET_ITEM=hunter2-wire") {
		t.Errorf("stdout = %q, want the loaded item", stdout)
	}
	if n := strings.Count(stderr, wireStdVar); n != 1 {
		t.Errorf("the %s warning appears %d times, want exactly 1 despite two declarations (stderr: %q)", wireStdVar, n, stderr)
	}
}

// wireConflictResolver is a hand-written fake whose name collides with
// an engine-held resolver (golock, wired by newLockOption): the apply
// must abort (E10S1 bug-review constraint 2).
type wireConflictResolver struct{}

func (wireConflictResolver) Process(_ string, _ envspec.Expr, _ func(string)) error { return nil }

func (wireConflictResolver) Resolve(_ *resolve.Scope, _ envspec.Expr, _ int) (string, error) {
	return "conflict", nil
}

// TestLoadWireAbortOnApplyError: a plugin resolver colliding with an
// engine-held resolver fails the load before any resolution — no
// half-wired engine, no output.
func TestLoadWireAbortOnApplyError(t *testing.T) {
	t.Parallel()
	r := plugin.NewRegistry()
	mustWire(t, r.Register(plugin.Plugin{Name: "wireconflict", Version: "1.0.0"}))
	mustWire(t, r.RegisterResolver("wireconflict", "golock", wireConflictResolver{}))

	code, stdout, stderr := runWireLoad(t, r, map[string]string{
		".env.schema": "# @plugin(wireconflict)\n\nKEY=value\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stderr: %q)", stderr)
	}
	if !strings.Contains(stderr, "golock") || !strings.Contains(stderr, "activation aborted") {
		t.Errorf("stderr = %q, want the collision error naming the resolver", stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted before resolution)", stdout)
	}
}

// TestLoadWireSensitiveInlineRejected: an inline literal for the
// sensitive init argument fails the load (the reference is the path).
func TestLoadWireSensitiveInlineRejected(t *testing.T) {
	t.Parallel()
	r := newWireTestRegistry(t)
	code, stdout, stderr := runWireLoad(t, r, map[string]string{
		".env.schema": "# @plugin(" + wirePlugin + ")\n\n# @" + wireInitDec + "(id=dev, token=inline-literal)\n\nSECRET_ITEM=x\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stderr: %q)", stderr)
	}
	if !strings.Contains(stderr, "sensitive") || !strings.Contains(stderr, "$ITEM") {
		t.Errorf("stderr = %q, want the sensitive-argument rejection", stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
}

// TestLoadWireUnknownRefFails: an init reference to a missing schema
// item fails the load loudly at instantiation.
func TestLoadWireUnknownRefFails(t *testing.T) {
	t.Parallel()
	r := newWireTestRegistry(t)
	code, stdout, stderr := runWireLoad(t, r, map[string]string{
		".env.schema": "# @plugin(" + wirePlugin + ")\n\n# @" + wireInitDec + "(id=dev, token=$MISSING_ITEM)\n\nKEY=value\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stderr: %q)", stderr)
	}
	if !strings.Contains(stderr, "MISSING_ITEM") {
		t.Errorf("stderr = %q, want the missing-item error", stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
}

// TestLoadWireForEnvViaFlag: the forEnv segmentation rides the load's
// environment resolution (--env); a non-matching environment still
// loads (the reference handoff is unconditional, only the gated flag
// is segmented).
func TestLoadWireForEnvViaFlag(t *testing.T) {
	t.Parallel()
	r := newWireTestRegistry(t)
	files := map[string]string{
		".env.schema": "# @plugin(" + wirePlugin + ")\n\n# @" + wireInitDec + "(id=dev, token=$SECRET_ITEM, allowAppAuth=forEnv(dev))\n\nSECRET_ITEM=hunter2-wire\n",
	}
	for _, env := range []string{"dev", "qa"} {
		code, stdout, stderr := runWireLoad(t, r, files, "--env", env)
		if code != 0 {
			t.Errorf("--env %s: exit code = %d, want 0 (stderr: %q)", env, code, stderr)
		}
		if !strings.Contains(stdout, "SECRET_ITEM=hunter2-wire") {
			t.Errorf("--env %s: stdout = %q, want the loaded item", env, stdout)
		}
	}
}

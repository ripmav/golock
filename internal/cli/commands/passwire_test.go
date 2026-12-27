package commands

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/plugins/pass"
)

// The E10S3 pipeline tests (WP E10S3 decision 11): the pass plugin
// through the REAL load/resolve path — envspec → activate → resolve —
// with a fake pass CLI on PATH (the migrate fake-CLI fixture pattern:
// argv recording, canned entries, GPG-failure exits, no real store, no
// GPG key, no network). Every test here is serial: the fixture puts
// itself on PATH via t.Setenv.

const passSecret = "s3cr3t-wire"

// newPassRegistry builds a registry with the pass plugin registered —
// the same contribs the CLI's builtinPlugins carry.
func newPassRegistry(t *testing.T) *plugin.Registry {
	t.Helper()
	r := plugin.NewRegistry()
	if err := pass.Register(r); err != nil {
		t.Fatalf("pass.Register: %v", err)
	}
	return r
}

// --- the fake pass CLI fixture ----------------------------------------------

// fakePassStore is one store's fixture data.
type fakePassStore struct {
	entries []string    // `pass ls` output (store entry paths)
	secrets [][2]string // `pass show` answers: entry → secret
}

// fakePassOpts configures one fake pass CLI fixture.
type fakePassOpts struct {
	// stores maps a store basename to the data served for that store
	// (the fixture keys on the basename of PASSWORD_STORE_DIR).
	stores map[string]fakePassStore
	// lsExit/lsMsg fail `pass ls`; showExit/showMsg fail `pass show`
	// (GPG failure / locked store); exit 0 = success.
	lsExit   int
	lsMsg    string
	showExit int
	showMsg  string
}

// fakePass is a fake pass CLI fixture: a shell script that records
// every invocation (store path, subcommand, argv — tab-separated) and
// serves ls/show from per-store data files under its root.
type fakePass struct{ root string }

// fakePassScript is the fixture script; @ROOT@ is replaced with the
// fixture root at generation time.
const fakePassScript = `#!/bin/sh
# Fake pass CLI (test fixture): records every invocation and serves
# ls/show from per-store data under @ROOT@, keyed by the basename of
# PASSWORD_STORE_DIR (the plugin's exec wrapper sets it).
root="@ROOT@"
store="$PASSWORD_STORE_DIR"
{
	printf '%s' "$store"
	for a in "$@"; do printf '\t%s' "$a"; done
	printf '\n'
} >> "$root/record"
case "$1" in
ls)
	if [ -f "$root/ls_exit" ]; then
		[ -f "$root/ls_msg" ] && cat "$root/ls_msg" >&2
		exit "$(cat "$root/ls_exit")"
	fi
	cat "$root/$(basename "$store")/entries"
	;;
show)
	if [ -f "$root/show_exit" ]; then
		[ -f "$root/show_msg" ] && cat "$root/show_msg" >&2
		exit "$(cat "$root/show_exit")"
	fi
	while IFS= read -r sl; do
		case "$sl" in
		"$2="*)
			printf '%s\n' "${sl#*=}"
			exit 0
			;;
		esac
	done < "$root/$(basename "$store")/secrets"
	printf 'pass: %s is not in the password store\n' "$2" >&2
	exit 1
	;;
*)
	printf 'fake pass: unsupported subcommand: %s\n' "$1" >&2
	exit 64
	;;
esac
`

// newFakePass writes the fixture and puts it on PATH.
func newFakePass(t *testing.T, opts fakePassOpts) *fakePass {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake pass CLI is a POSIX shell script")
	}
	root := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), data, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if opts.lsExit != 0 {
		write("ls_exit", []byte(fmt.Sprint(opts.lsExit)))
		if opts.lsMsg != "" {
			write("ls_msg", []byte(opts.lsMsg))
		}
	}
	if opts.showExit != 0 {
		write("show_exit", []byte(fmt.Sprint(opts.showExit)))
		if opts.showMsg != "" {
			write("show_msg", []byte(opts.showMsg))
		}
	}
	for name, store := range opts.stores {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
		var entries, secrets strings.Builder
		for _, e := range store.entries {
			fmt.Fprintf(&entries, "%s\n", e)
		}
		for _, kv := range store.secrets {
			fmt.Fprintf(&secrets, "%s=%s\n", kv[0], kv[1])
		}
		write(filepath.Join(name, "entries"), []byte(entries.String()))
		write(filepath.Join(name, "secrets"), []byte(secrets.String()))
	}
	script := strings.ReplaceAll(fakePassScript, "@ROOT@", root)
	if err := os.WriteFile(filepath.Join(root, "pass"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake pass: %v", err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	return &fakePass{root: root}
}

// invocations returns the recorded invocations (one line per call:
// store path, subcommand, argv — tab-separated), in order.
func (f *fakePass) invocations(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, "record"))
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

// runPassWireLoad runs the load command through the full CLI stack
// (the E10S2 wiring harness shape), retrying a transient ETXTBSY —
// exec of a freshly written fake CLI hits "text file busy" under load
// (the migrate fake-CLI precedent).
func runPassWireLoad(t *testing.T, plugins *plugin.Registry, files map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return runPassWireLoadDir(t, plugins, dir, args...)
}

// runPassWireLoadDir runs the load command against an existing dir
// (tests that keep their schema files around read them back).
func runPassWireLoadDir(t *testing.T, plugins *plugin.Registry, dir string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		var outBuf, errBuf bytes.Buffer
		reg := cli.NewRegistry()
		reg.Register(newLoadCommand(&outBuf, &errBuf, frozenEnv{getenv: os.Getenv, lookup: os.LookupEnv}, plugins))
		runArgs := append([]string{"load", dir}, args...)
		code = cli.New(reg).Run(runArgs, &outBuf, &errBuf)
		stdout, stderr = outBuf.String(), errBuf.String()
		if code == 0 || !strings.Contains(stderr, "text file busy") || attempt >= 20 {
			return code, stdout, stderr
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// passSchema builds the schema source: the plugin declaration, the
// init decorator with the given store path and the given items.
func passSchema(store, items string) string {
	return "# @plugin(pass)\n# @initPass(store=" + store + ")\n\n" + items
}

// --- acceptance: exact resolution + bounded bulk ------------------------------

func TestPassWireExactResolution(t *testing.T) {
	fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
		"mystore": {
			entries: []string{"work/email", "work/email.bak", "personal/mail"},
			secrets: [][2]string{{"work/email", passSecret}},
		},
	}})
	code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
		".env.schema": passSchema("/fixtures/mystore", "EMAIL=pass(work/email)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+passSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	// Bounded bulk: one cached listing + one show per entry.
	want := []string{"/fixtures/mystore\tls", "/fixtures/mystore\tshow\twork/email"}
	if got := fp.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
	// Secret hygiene: the value reaches the value contract (stdout),
	// never a warning or error channel.
	if strings.Contains(stderr, passSecret) {
		t.Errorf("stderr = %q, must not carry the secret", stderr)
	}
}

func TestPassWireBulkBounded(t *testing.T) {
	fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
		"bulkstore": {
			entries: []string{"work/email", "work/credit", "home/wifi"},
			secrets: [][2]string{
				{"work/email", "s1"},
				{"work/credit", "s2"},
				{"home/wifi", "s3"},
			},
		},
	}})
	// D repeats A's entry: the cached show serves it without a second
	// invocation — bounded even with duplicate references.
	code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
		".env.schema": passSchema("/fixtures/bulkstore",
			"A=pass(work/email)\nB=pass(work/credit)\nC=pass(home/wifi)\nD=pass(work/email)\n"),
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"A=s1", "B=s2", "C=s3", "D=s1"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s", stdout, want)
		}
	}
	want := []string{
		"/fixtures/bulkstore\tls",
		"/fixtures/bulkstore\tshow\twork/email",
		"/fixtures/bulkstore\tshow\twork/credit",
		"/fixtures/bulkstore\tshow\thome/wifi",
	}
	if got := fp.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q (one listing + one show per distinct entry)", got, want)
	}
}

// --- acceptance: auto-inference -------------------------------------------------

func TestPassWireInference(t *testing.T) {
	newFixture := func(t *testing.T) *fakePass {
		return newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
			"inferstore": {
				entries: []string{"work/email", "work/email.bak", "personal/mail"},
				secrets: [][2]string{
					{"work/email", "s1"},
					{"work/email.bak", "s2"},
					{"personal/mail", "s3"},
				},
			},
		}})
	}
	tests := []struct {
		name    string
		ref     string
		want    string // the resolved secret (success cases)
		wantEnt string // the resolved entry (success cases)
		wantErr []string
	}{
		{name: "unique suffix substring", ref: "work/email.ba", want: "s2", wantEnt: "work/email.bak"},
		{name: "unique middle substring", ref: "onal/mail", want: "s3", wantEnt: "personal/mail"},
		{name: "ambiguous lists candidates", ref: "email",
			wantErr: []string{"multiple", "work/email", "work/email.bak", "EMAIL"}},
		{name: "zero matches", ref: "nope", wantErr: []string{"no entry", "nope", "EMAIL"}},
		{name: "case-sensitive", ref: "Work/Email", wantErr: []string{"no entry"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := newFixture(t)
			code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
				".env.schema": passSchema("/fixtures/inferstore", "EMAIL=pass("+tt.ref+")\n"),
			})
			if tt.wantErr == nil {
				if code != 0 {
					t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
				}
				if !strings.Contains(stdout, "EMAIL="+tt.want) {
					t.Errorf("stdout = %q, want EMAIL=%s", stdout, tt.want)
				}
				want := []string{"/fixtures/inferstore\tls", "/fixtures/inferstore\tshow\t" + tt.wantEnt}
				if got := fp.invocations(t); !slices.Equal(got, want) {
					t.Errorf("invocations = %q, want %q", got, want)
				}
				return
			}
			if code == 0 {
				t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr = %q, want it to contain %q", stderr, want)
				}
			}
			for _, secret := range []string{"s1", "s2", "s3"} {
				if strings.Contains(stderr, secret) {
					t.Errorf("stderr = %q, must not carry the secret %q", stderr, secret)
				}
			}
		})
	}
}

// --- acceptance: $ITEM handoff -----------------------------------------------------

func TestPassWireInitReferenceHandoff(t *testing.T) {
	fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
		"mystore": {
			entries: []string{"work/email"},
			secrets: [][2]string{{"work/email", passSecret}},
		},
	}})
	dir := t.TempDir()
	schema := "# @plugin(pass)\n# @initPass(store=$STORE_ITEM)\n\n" +
		"STORE_ITEM=${STORE_BASE}/mystore\n\nEMAIL=pass(work/email)\n"
	if err := os.WriteFile(filepath.Join(dir, ".env.schema"), []byte(schema), 0o644); err != nil {
		t.Fatalf("write schema: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("STORE_BASE=/fixtures\n"), 0o644); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	code, stdout, stderr := runPassWireLoadDir(t, newPassRegistry(t), dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+passSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	// The instance received the RESOLVED store value (not the raw
	// ${STORE_BASE}/mystore form): the recorded PASSWORD_STORE_DIR
	// carries the resolved path.
	inv := fp.invocations(t)
	if len(inv) == 0 || !strings.HasPrefix(inv[0], "/fixtures/mystore\tls") {
		t.Errorf("invocations = %q, want the resolved store path", inv)
	}
	// The schema holds the reference, not the literal store path; the
	// secret never reaches a warning/error channel.
	schemaData, err := os.ReadFile(filepath.Join(dir, ".env.schema"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	if !strings.Contains(string(schemaData), "$STORE_ITEM") {
		t.Errorf("schema = %q, want it to carry the $STORE_ITEM reference", schemaData)
	}
	if strings.Contains(string(schemaData), passSecret) {
		t.Error("the schema leaks the resolved secret")
	}
	if strings.Contains(stderr, passSecret) {
		t.Errorf("stderr = %q, must not carry the secret", stderr)
	}
}

// --- init-reference handoff: transitive refs (bug-fix round 1) ---------------------

// TestPreResolveItemLookupTransitiveRefs: the walker skips references
// that are not schema items — the base engine's lookup layers (injected
// env, resolved values, GOLOCK_* builtins, UnknownRefError) resolve or
// fail them; a missing item is never dereferenced (the nil-pointer
// panic this round fixed).
func TestPreResolveItemLookupTransitiveRefs(t *testing.T) {
	env := map[string]string{"XDG_DATA_HOME": "/xdg"}
	lookup := func(key string) (string, bool) { v, ok := env[key]; return v, ok }

	cfg := &load.Config{}
	cfg.Set(&load.Item{Key: "STORE_PATH", RawValue: "${XDG_DATA_HOME}/password-store"})
	cfg.Set(&load.Item{Key: "CHAIN_A", RawValue: "${CHAIN_B}/a"})
	cfg.Set(&load.Item{Key: "CHAIN_B", RawValue: "${XDG_DATA_HOME}/b"})
	cfg.Set(&load.Item{Key: "BUILTIN_REF", RawValue: "${GOLOCK_BRANCH}"})
	cfg.Set(&load.Item{Key: "UNKNOWN_REF", RawValue: "${NO_SUCH_TRANSITIVE_REF}"})
	cfg.Set(&load.Item{Key: "DOTTED_REF", RawValue: "${foo.bar}"})
	get := preResolveItemLookup(cfg, lookup)

	t.Run("env-only transitive ref resolves", func(t *testing.T) {
		got, err := get("STORE_PATH")
		if err != nil || got != "/xdg/password-store" {
			t.Errorf("get(STORE_PATH) = (%q, %v), want (/xdg/password-store, nil)", got, err)
		}
	})
	t.Run("multi-level item chain resolves", func(t *testing.T) {
		got, err := get("CHAIN_A")
		if err != nil || got != "/xdg/b/a" {
			t.Errorf("get(CHAIN_A) = (%q, %v), want (/xdg/b/a, nil)", got, err)
		}
	})
	t.Run("builtin transitive ref resolves", func(t *testing.T) {
		// The value is platform-dependent (locally empty); the pin is
		// that the builtin layer resolves it instead of failing.
		if _, err := get("BUILTIN_REF"); err != nil {
			t.Errorf("get(BUILTIN_REF) = %v, want the builtin layer to resolve it", err)
		}
	})
	t.Run("unknown transitive ref fails loud + located", func(t *testing.T) {
		_, err := get("UNKNOWN_REF")
		if err == nil || !strings.Contains(err.Error(), "unknown reference") ||
			!strings.Contains(err.Error(), "NO_SUCH_TRANSITIVE_REF") {
			t.Errorf("get(UNKNOWN_REF) = %v, want the located unknown-reference error", err)
		}
	})
	t.Run("dotted transitive ref fails loud", func(t *testing.T) {
		_, err := get("DOTTED_REF")
		if err == nil || !strings.Contains(err.Error(), "foo.bar") {
			t.Errorf("get(DOTTED_REF) = %v, want an error naming the dotted ref", err)
		}
	})
	t.Run("env-only init target short-circuits", func(t *testing.T) {
		got, err := get("XDG_DATA_HOME")
		if err != nil || got != "/xdg" {
			t.Errorf("get(XDG_DATA_HOME) = (%q, %v), want the env value", got, err)
		}
	})
	t.Run("unknown init target fails loud", func(t *testing.T) {
		if _, err := get("NO_SUCH_ITEM"); err == nil || !strings.Contains(err.Error(), "unknown schema item") {
			t.Errorf("get(NO_SUCH_ITEM) = %v, want the unknown-schema-item error", err)
		}
	})
}

// TestPassWireInitReferenceEnvOnlyTransitive: the bug-review trigger
// shape end-to-end — the init-arg target is a schema item whose value
// references a process-env-only variable (the normal case: session vars
// are almost never .env items); the handoff resolves, no panic.
func TestPassWireInitReferenceEnvOnlyTransitive(t *testing.T) {
	fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
		"envstore": {
			entries: []string{"work/email"},
			secrets: [][2]string{{"work/email", passSecret}},
		},
	}})
	t.Setenv("XDG_DATA_HOME", "/fixtures/xdg")
	code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
		".env.schema": "# @plugin(pass)\n# @initPass(store=$STORE_PATH)\n\n" +
			"STORE_PATH=${XDG_DATA_HOME}/envstore\n" +
			"EMAIL=pass(work/email)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL="+passSecret) {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	inv := fp.invocations(t)
	if len(inv) == 0 || !strings.HasPrefix(inv[0], "/fixtures/xdg/envstore\tls") {
		t.Errorf("invocations = %q, want the env-resolved store path", inv)
	}
	if strings.Contains(stderr, passSecret) {
		t.Errorf("stderr = %q, must not carry the secret", stderr)
	}
}

// TestPassWireInitReferenceUnknownTransitiveFails: an unknown transitive
// ref fails loud + located — never a panic (the nil-pointer bug class).
func TestPassWireInitReferenceUnknownTransitiveFails(t *testing.T) {
	code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
		".env.schema": "# @plugin(pass)\n# @initPass(store=$STORE_PATH)\n\n" +
			"STORE_PATH=${NO_SUCH_TRANSITIVE_REF}\n" +
			"EMAIL=pass(work/email)\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if strings.Contains(stderr, "panicked") {
		t.Errorf("stderr = %q, want a located error, not a panic", stderr)
	}
	for _, want := range []string{"initPass", "STORE_PATH", "NO_SUCH_TRANSITIVE_REF", "unknown reference"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
}

// TestPassWireInitReferenceFilteredTransitiveFails: a transitive ref
// dropped by --filter (the filter runs BEFORE instantiation) fails loud
// + located — never a panic.
func TestPassWireInitReferenceFilteredTransitiveFails(t *testing.T) {
	code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
		".env.schema": "# @plugin(pass)\n# @initPass(store=$STORE_PATH)\n\n" +
			"STORE_BASE=/fixtures\n" +
			"STORE_PATH=${STORE_BASE}/mystore\n" +
			"EMAIL=pass(work/email)\n",
	}, "--filter=STORE_PATH")
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if strings.Contains(stderr, "panicked") {
		t.Errorf("stderr = %q, want a located error, not a panic", stderr)
	}
	for _, want := range []string{"initPass", "STORE_BASE", "unknown reference"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
}

// --- acceptance: GPG failure / locked store ------------------------------------

func TestPassWireStoreFailure(t *testing.T) {
	tests := []struct {
		name string
		exit int
		msg  string
	}{
		{name: "gpg failure", exit: 1, msg: "gpg: decryption failed: No secret key"},
		{name: "locked store", exit: 2, msg: "gpg: failed to start the agent: General error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newFakePass(t, fakePassOpts{
				stores: map[string]fakePassStore{
					"mystore": {
						entries: []string{"work/email"},
						secrets: [][2]string{{"work/email", passSecret}},
					},
				},
				showExit: tt.exit,
				showMsg:  tt.msg,
			})
			code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
				".env.schema": passSchema("/fixtures/mystore", "EMAIL=pass(work/email)\n"),
			})
			if code == 0 {
				t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
			}
			// Located error naming the reference; the GPG diagnostic
			// surfaces; the secret never does (a failed show produces
			// no value).
			for _, want := range []string{"EMAIL", "work/email", tt.msg} {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr = %q, want it to contain %q", stderr, want)
				}
			}
			if strings.Contains(stderr, passSecret) {
				t.Errorf("stderr = %q, must not carry the secret", stderr)
			}
		})
	}
}

// TestPassWireInitReferenceErrorScrubbed: an Instantiate error can quote
// the pre-resolve lookup's exec diagnostics (the failing command's
// clipped stderr); a secret carried in such stderr must not surface
// (the scrubbing the Resolve route already applies).
func TestPassWireInitReferenceErrorScrubbed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the failing exec uses sh")
	}
	const marker = "s3cr3t-scrub-marker"
	code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
		".env.schema": "# @plugin(pass)\n# @initPass(store=$STORE_REF)\n\n" +
			"LEAKED=" + marker + "\n" +
			"STORE_REF=$(sh -c 'echo " + marker + " >&2; exit 1')\n" +
			"EMAIL=pass(work/email)\n",
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	if strings.Contains(stderr, marker) {
		t.Errorf("stderr = %q, must not carry the leaked marker", stderr)
	}
	if !strings.Contains(stderr, "***") {
		t.Errorf("stderr = %q, want the scrubbed *** placeholder", stderr)
	}
	for _, want := range []string{"initPass", "STORE_REF"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q (the error stays located)", stderr, want)
		}
	}
}

// --- acceptance: missing CLI at resolve time -------------------------------------

func TestPassWireMissingCLI(t *testing.T) {
	// An empty PATH dir hides any system pass: LookPath fails at
	// resolve time (decision 8 — not at load).
	t.Setenv("PATH", t.TempDir())
	code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
		".env.schema": passSchema("/fixtures/mystore", "EMAIL=pass(work/email)\n"),
	})
	if code == 0 {
		t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
	}
	for _, want := range []string{"pass", "not found on PATH", "EMAIL"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
}

// --- acceptance: single argv (no shell interpolation) ------------------------------

func TestPassWireEntryIsSingleArgv(t *testing.T) {
	fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
		"argvstore": {
			entries: []string{"work/email with space"},
			secrets: [][2]string{{"work/email with space", "s3cr3t-argv"}},
		},
	}})
	code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
		".env.schema": passSchema("/fixtures/argvstore", "EMAIL=pass($ENTRY_ITEM)\n"),
		".env":        "ENTRY_ITEM=work/email with space\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !strings.Contains(stdout, "EMAIL=s3cr3t-argv") {
		t.Errorf("stdout = %q, want the resolved secret", stdout)
	}
	// The entry arrived as ONE argv entry: a shell-interpolated call
	// would have split it into extra tab-separated record fields.
	want := []string{
		"/fixtures/argvstore\tls",
		"/fixtures/argvstore\tshow\twork/email with space",
	}
	if got := fp.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
}

// --- store directory resolution order ----------------------------------------------

func TestPassWireStoreResolution(t *testing.T) {
	t.Run("PASSWORD_STORE_DIR fallback", func(t *testing.T) {
		fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
			"envstore": {
				entries: []string{"work/email"},
				secrets: [][2]string{{"work/email", "s3cr3t-env"}},
			},
		}})
		t.Setenv("PASSWORD_STORE_DIR", "/fixtures/envstore")
		code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
			".env.schema": "# @plugin(pass)\n# @initPass()\n\nEMAIL=pass(work/email)\n",
		})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if !strings.Contains(stdout, "EMAIL=s3cr3t-env") {
			t.Errorf("stdout = %q, want the resolved secret", stdout)
		}
		inv := fp.invocations(t)
		if len(inv) == 0 || !strings.HasPrefix(inv[0], "/fixtures/envstore\tls") {
			t.Errorf("invocations = %q, want the PASSWORD_STORE_DIR value", inv)
		}
	})
	t.Run("home default", func(t *testing.T) {
		fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
			".password-store": {
				entries: []string{"work/email"},
				secrets: [][2]string{{"work/email", "s3cr3t-home"}},
			},
		}})
		t.Setenv("PASSWORD_STORE_DIR", "") // empty counts as unset
		t.Setenv("HOME", "/fixtures/home")
		code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
			".env.schema": "# @plugin(pass)\n# @initPass()\n\nEMAIL=pass(work/email)\n",
		})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if !strings.Contains(stdout, "EMAIL=s3cr3t-home") {
			t.Errorf("stdout = %q, want the resolved secret", stdout)
		}
		inv := fp.invocations(t)
		if len(inv) == 0 || !strings.HasPrefix(inv[0], "/fixtures/home/.password-store\tls") {
			t.Errorf("invocations = %q, want the home default", inv)
		}
	})
}

// --- instance selection ---------------------------------------------------------------

const passInstanceSchema = "# @plugin(pass)\n" +
	"# @initPass(id=dev, store=/fixtures/devstore)\n" +
	"# @initPass(id=prod, store=/fixtures/prodstore)\n"

func TestPassWireInstanceSelection(t *testing.T) {
	t.Run("by id", func(t *testing.T) {
		fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
			"devstore": {
				entries: []string{"work/email"},
				secrets: [][2]string{{"work/email", "s3cr3t-dev"}},
			},
			"prodstore": {
				entries: []string{"work/email"},
				secrets: [][2]string{{"work/email", "s3cr3t-prod"}},
			},
		}})
		code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
			".env.schema": passInstanceSchema + "\nDEV=pass(work/email, id=dev)\nPROD=pass(work/email, id=prod)\n",
		})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if !strings.Contains(stdout, "DEV=s3cr3t-dev") || !strings.Contains(stdout, "PROD=s3cr3t-prod") {
			t.Errorf("stdout = %q, want the per-instance secrets", stdout)
		}
		// One listing + one show per instance (the stores differ, so the
		// caches key apart).
		want := []string{
			"/fixtures/devstore\tls",
			"/fixtures/devstore\tshow\twork/email",
			"/fixtures/prodstore\tls",
			"/fixtures/prodstore\tshow\twork/email",
		}
		if got := fp.invocations(t); !slices.Equal(got, want) {
			t.Errorf("invocations = %q, want %q", got, want)
		}
	})
	t.Run("single instance is the default", func(t *testing.T) {
		fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
			"devstore": {
				entries: []string{"work/email"},
				secrets: [][2]string{{"work/email", "s3cr3t-dev"}},
			},
		}})
		code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
			".env.schema": "# @plugin(pass)\n# @initPass(id=dev, store=/fixtures/devstore)\n\n" +
				"EMAIL=pass(work/email)\n",
		})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if !strings.Contains(stdout, "EMAIL=s3cr3t-dev") {
			t.Errorf("stdout = %q, want the default instance's secret", stdout)
		}
		inv := fp.invocations(t)
		if len(inv) == 0 || !strings.HasPrefix(inv[0], "/fixtures/devstore\tls") {
			t.Errorf("invocations = %q, want the dev store", inv)
		}
	})
	t.Run("missing id is loud", func(t *testing.T) {
		fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
			"devstore":  {entries: []string{"work/email"}},
			"prodstore": {entries: []string{"work/email"}},
		}})
		code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
			".env.schema": passInstanceSchema + "\nMIS=pass(work/email, id=nope)\n",
		})
		if code == 0 {
			t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
		}
		for _, want := range []string{"nope", "dev", "prod"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, want)
			}
		}
		if stdout != "" {
			t.Errorf("stdout = %q, want empty (the load aborted)", stdout)
		}
		if got := fp.invocations(t); len(got) != 0 {
			t.Errorf("invocations = %q, want none (the instance error precedes any exec)", got)
		}
	})
	t.Run("ambiguous default is loud", func(t *testing.T) {
		newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
			"devstore":  {entries: []string{"work/email"}},
			"prodstore": {entries: []string{"work/email"}},
		}})
		code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
			".env.schema": passInstanceSchema + "\nNOID=pass(work/email)\n",
		})
		if code == 0 {
			t.Fatalf("exit code = 0, want non-zero (stdout: %q)", stdout)
		}
		if !strings.Contains(stderr, "select one by id") {
			t.Errorf("stderr = %q, want the ambiguous-default error", stderr)
		}
	})
}

// TestPassWireShowCacheKeyNoCollision: the show cache key must be
// injective across instances — the plugin cache is shared by every
// instance, and store "/s" + entry "a:b" vs store "/s:a" + entry "b"
// collided under naive ':' concatenation (the second instance would be
// served the FIRST store's secret without an error).
func TestPassWireShowCacheKeyNoCollision(t *testing.T) {
	fp := newFakePass(t, fakePassOpts{stores: map[string]fakePassStore{
		"s": {
			entries: []string{"a:b"},
			secrets: [][2]string{{"a:b", "s3cr3t-dev-key"}},
		},
		"s:a": {
			entries: []string{"b"},
			secrets: [][2]string{{"b", "s3cr3t-prod-key"}},
		},
	}})
	code, stdout, stderr := runPassWireLoad(t, newPassRegistry(t), map[string]string{
		".env.schema": "# @plugin(pass)\n" +
			"# @initPass(id=dev, store=/s)\n" +
			"# @initPass(id=prod, store=/s:a)\n" +
			"\nA=pass(a:b, id=dev)\nB=pass(b, id=prod)\n",
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	for _, want := range []string{"A=s3cr3t-dev-key", "B=s3cr3t-prod-key"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to carry %s (each instance must get its OWN store's secret)", stdout, want)
		}
	}
	// Both shows ran: under the colliding key the second would have been
	// a cache hit serving the first store's secret.
	want := []string{
		"/s\tls",
		"/s\tshow\ta:b",
		"/s:a\tls",
		"/s:a\tshow\tb",
	}
	if got := fp.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
	if strings.Contains(stderr, "s3cr3t-dev-key") || strings.Contains(stderr, "s3cr3t-prod-key") {
		t.Errorf("stderr = %q, must not carry the secrets", stderr)
	}
}

// --- the compiled-in registry ----------------------------------------------------------

// TestPassWireBuiltinRegistry exercises the production path: the real
// builtinPlugins registry (NewLoadCommand, no injection) with the fake
// pass CLI on PATH.
func TestPassWireBuiltinRegistry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake pass CLI is a POSIX shell script")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "builtinstore"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "builtinstore", "entries"), []byte("work/email\n"), 0o644); err != nil {
		t.Fatalf("write entries: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "builtinstore", "secrets"), []byte("work/email="+passSecret+"\n"), 0o644); err != nil {
		t.Fatalf("write secrets: %v", err)
	}
	script := strings.ReplaceAll(fakePassScript, "@ROOT@", root)
	if err := os.WriteFile(filepath.Join(root, "pass"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake pass: %v", err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))

	dir := t.TempDir()
	schema := passSchema("/fixtures/builtinstore", "EMAIL=pass(work/email)\n")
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
	if !strings.Contains(outBuf.String(), "EMAIL="+passSecret) {
		t.Errorf("stdout = %q, want the resolved secret via builtinPlugins", outBuf.String())
	}
}

package commands

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/proxy"
)

// proxyFixture is the .env input of the proxy tests. Keys are prefixed
// (PROXY_) so ambient process.env overrides cannot collide.
const proxyFixture = `# golock E11S1 proxy fixture
# @sensitive
# @proxy={domain="api.example.com"}
PROXY_API_KEY=hunter2proxy
# @sensitive
# @proxy=omit
PROXY_OMITTED=hunter2omitted
# @sensitive
# @proxy=passthrough
PROXY_PASSTHROUGH=hunter2passthrough
# @public
PROXY_PLAIN=visible
`

// runProxyFixture executes the proxy command through the full CLI
// stack against a temp dir holding the given fixture; flags go before
// the -- separator, the child command after it. The proxy state root
// is a temp dir (sessions/audit never touch the real user state).
func runProxyFixture(t *testing.T, fixture string, flags, cmd []string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewProxyCommand(&outBuf, &errBuf))
	full := append([]string{"proxy", "run", "--path", dir, "--state-dir", filepath.Join(t.TempDir(), "state")}, flags...)
	full = append(full, append([]string{"--"}, cmd...)...)
	code = cli.New(reg).Run(full, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// mustLoadConfig writes the fixture into a temp dir and loads it.
func mustLoadConfig(t *testing.T, fixture string) *load.Config {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return cfg
}

func TestProxyRunChildWiring(t *testing.T) {
	t.Parallel()
	// The child sees placeholders instead of secrets, the proxy env
	// wiring, and the CA certificate — never the real values.
	code, stdout, stderr := runProxyFixture(t, proxyFixture, nil,
		[]string{"sh", "-c", `echo "KEY=$PROXY_API_KEY"; echo "HTTP_PROXY=$HTTP_PROXY"; echo "NO_PROXY=$NO_PROXY"; echo "CA=$(echo "$GOLOCK_PROXY_CA_PEM" | head -1)"; echo "PLAIN=$PROXY_PLAIN"`})
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "KEY=golock_placeholder_PROXY_API_KEY_") {
		t.Errorf("child did not receive the placeholder: %s", stdout)
	}
	if strings.Contains(stdout, "hunter2proxy") {
		t.Errorf("child saw the secret: %s", stdout)
	}
	if !strings.Contains(stdout, "HTTP_PROXY=http://127.0.0.1:") {
		t.Errorf("HTTP_PROXY not wired: %s", stdout)
	}
	if !strings.Contains(stdout, "NO_PROXY=localhost,127.0.0.1,::1") {
		t.Errorf("NO_PROXY not wired: %s", stdout)
	}
	if !strings.Contains(stdout, "CA=-----BEGIN CERTIFICATE-----") {
		t.Errorf("CA PEM not wired: %s", stdout)
	}
	if !strings.Contains(stdout, "PLAIN=visible") {
		t.Errorf("public item not passed through: %s", stdout)
	}
	// The generic-placeholder warning is reported.
	if !strings.Contains(stderr, "generic placeholder") {
		t.Errorf("expected a generic-placeholder warning, got: %s", stderr)
	}
}

func TestProxyRunOmitAndPassthrough(t *testing.T) {
	t.Parallel()
	// --redact off: the passthrough value legitimately reaches the
	// child env and would otherwise be scrubbed from its output
	// (defense in depth, as in run).
	code, stdout, stderr := runProxyFixture(t, proxyFixture, []string{"--redact", "off"},
		[]string{"sh", "-c", `echo "OMITTED=${PROXY_OMITTED-<unset>}"; echo "PASSTHROUGH=${PROXY_PASSTHROUGH-<unset>}"`})
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "OMITTED=<unset>") {
		t.Errorf("omitted item reached the child: %s", stdout)
	}
	// Passthrough is the user's explicit choice: the real value goes
	// to the child (documented behaviour).
	if !strings.Contains(stdout, "PASSTHROUGH=hunter2passthrough") {
		t.Errorf("passthrough item not passed through: %s", stdout)
	}
}

func TestProxyRunExitCodePropagation(t *testing.T) {
	t.Parallel()
	code, _, stderr := runProxyFixture(t, proxyFixture, nil, []string{"sh", "-c", "exit 7"})
	if code != 7 {
		t.Errorf("exit code = %d, want 7 (stderr: %s)", code, stderr)
	}
}

func TestProxyRunStdoutRedaction(t *testing.T) {
	t.Parallel()
	// Defense in depth: even content the child did not get from its
	// env (e.g. a file) is scrubbed when it matches a resolved secret.
	code, stdout, stderr := runProxyFixture(t, proxyFixture, []string{"--redact", "force"},
		[]string{"sh", "-c", "echo hunter2proxy"})
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if strings.Contains(stdout, "hunter2proxy") {
		t.Errorf("stdout redaction missed the secret: %q", stdout)
	}
	if !strings.Contains(stdout, "▒") {
		t.Errorf("expected the redaction mask, got %q", stdout)
	}
}

func TestProxyRunUsage(t *testing.T) {
	t.Parallel()
	t.Run("no subcommand", func(t *testing.T) {
		t.Parallel()
		var outBuf, errBuf bytes.Buffer
		reg := cli.NewRegistry()
		reg.Register(NewProxyCommand(&outBuf, &errBuf))
		code := cli.New(reg).Run([]string{"proxy"}, &outBuf, &errBuf)
		if code == 0 {
			t.Error("expected a non-zero exit code for a bare proxy invocation")
		}
	})
	t.Run("run without command", func(t *testing.T) {
		t.Parallel()
		var outBuf, errBuf bytes.Buffer
		reg := cli.NewRegistry()
		reg.Register(NewProxyCommand(&outBuf, &errBuf))
		code := cli.New(reg).Run([]string{"proxy", "run"}, &outBuf, &errBuf)
		if code == 0 {
			t.Error("expected a non-zero exit code without a child command")
		}
	})
}

func TestProxyChildEnvSecretsOnlyInMemory(t *testing.T) {
	t.Parallel()
	// The child environment carries placeholders, and the CA env var
	// carries the certificate only — no private key material.
	res := map[string]string{"PROXY_API_KEY": "hunter2proxy"}
	cfg := mustLoadConfig(t, proxyFixture)
	policy, err := proxy.NewPolicy(cfg, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	env := proxyChildEnv(res, policy, "http://127.0.0.1:1", []byte("-----BEGIN CERTIFICATE-----\nxyz\n-----END CERTIFICATE-----\n"))
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "hunter2proxy") {
		t.Error("child env carries the secret")
	}
	if !strings.Contains(joined, "PROXY_API_KEY=golock_placeholder_PROXY_API_KEY_") {
		t.Error("child env lacks the placeholder")
	}
	if strings.Contains(joined, "PRIVATE KEY") {
		t.Error("child env carries private key material")
	}
}

// TestProxyChildEnvTransformCredential is the E11S3 bug-review-1
// regression (bug 2): a transform credential item is a sensitive item,
// so the child env carries its PLACEHOLDER and never the real
// credential — the boundary consumes it and the child cannot forge the
// boundary signature. A transform on a non-sensitive item is refused
// at policy compile time (the child would hold the real credential).
func TestProxyChildEnvTransformCredential(t *testing.T) {
	t.Parallel()
	const transformFixture = `# golock E11S3 transform fixture
# @sensitive
# @proxy={domain="api.example.com", transform={scheme="hmac-sha256"}}
PROXY_API_KEY=hunter2transform
`
	res := map[string]string{"PROXY_API_KEY": "hunter2transform"}
	cfg := mustLoadConfig(t, transformFixture)
	policy, err := proxy.NewPolicy(cfg, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	env := proxyChildEnv(res, policy, "http://127.0.0.1:1", nil)
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "hunter2transform") {
		t.Error("child env carries the real transform credential")
	}
	if !strings.Contains(joined, "PROXY_API_KEY=golock_placeholder_PROXY_API_KEY_") {
		t.Error("child env lacks the transform credential's placeholder")
	}

	// The insecure variant (transform on a non-sensitive item) does
	// not compile — the child could hold the credential and forge the
	// signature itself.
	const publicTransformFixture = `# golock E11S3 public transform fixture
# @public
# @proxy={domain="api.example.com", transform={scheme="hmac-sha256"}}
PROXY_PLAIN=visible
`
	cfg2 := mustLoadConfig(t, publicTransformFixture)
	if _, err := proxy.NewPolicy(cfg2, nil); err == nil {
		t.Error("want a compile error for a transform on a non-sensitive item")
	}
}

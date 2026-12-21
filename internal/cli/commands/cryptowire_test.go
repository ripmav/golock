package commands

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/testing/cryptotest"
)

// The E5S4 CLI wiring (E5S3 hand-off): load/run resolve golock()
// values through the golock() resolver — local values are decrypted
// with the key store, prompt placeholders prompt and write back (the
// resolver itself is tested in internal/resolve; here the engine
// wiring is covered).

func TestLoadDecryptsGolockValues(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	cryptotest.UseStoreDir(t, store)
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env", "API_KEY="+cryptotest.LockValue(t, store, "", "s3cret-value")+"\n")

	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&outBuf, &errBuf))
	code := cli.New(reg).Run([]string{"load", dir}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("load exit = %d, want 0 (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "API_KEY=s3cret-value") {
		t.Errorf("stdout = %q, want the decrypted API_KEY", outBuf.String())
	}
	if strings.Contains(outBuf.String(), "local:") {
		t.Errorf("stdout carries the raw envelope: %q", outBuf.String())
	}
}

func TestRunDecryptsGolockValues(t *testing.T) {
	store := cryptotest.StoreWithDefaultKey(t)
	cryptotest.UseStoreDir(t, store)
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env", "API_KEY="+cryptotest.LockValue(t, store, "", "s3cret-value")+"\n")

	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewRunCommand(&outBuf, &errBuf))
	// --redact off keeps the child's output raw (the sensitive value
	// would otherwise be masked on the piped stdout, E4S3).
	code := cli.New(reg).Run([]string{"run", "--path", dir, "--redact", "off", "--",
		"sh", "-c", `echo "$API_KEY"`}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("run exit = %d, want 0 (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "s3cret-value") {
		t.Errorf("child stdout = %q, want the decrypted value injected", outBuf.String())
	}
}

func TestLoadWithoutGolockValuesUnaffected(t *testing.T) {
	// The wiring must not change behavior for configs without
	// golock() values (the key store is never touched).
	t.Setenv("XDG_CONFIG_HOME", cryptotest.StoreDir(t)) // store without keys
	dir := t.TempDir()
	cryptotest.WriteFile(t, dir, ".env", "PLAIN=visible\n")

	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&outBuf, &errBuf))
	code := cli.New(reg).Run([]string{"load", dir}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("load exit = %d, want 0 (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "PLAIN=visible") {
		t.Errorf("stdout = %q, want the plain value", outBuf.String())
	}
}

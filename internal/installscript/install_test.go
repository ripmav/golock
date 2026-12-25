// Package installscript functionally tests the repo-root install.sh
// (WP E12S2, A4) against a local stub server: a fake releases/latest
// redirect plus the release artifacts. It covers the install itself,
// idempotent re-runs, checksum-failure rejection and the PATH hint —
// implementer's choice per the WP ("a _test.go that drives the script"),
// recorded in docs/tasks/E12S2.log.md. The stub runs on the loopback
// interface via the GOLOCK_RELEASES_BASE_URL test seam; the real network
// is never touched.
package installscript

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// scriptPath is the repo-root install.sh, relative to this package's
// directory (internal/installscript).
const scriptPath = "../../install.sh"

const (
	stubTag    = "v9.9.9-test"
	stubPrefix = "/ripmav/golock"
)

// artifactName returns the release artifact name for the host platform,
// or skips the test on platforms without a release artifact mapping the
// stub can serve (windows — the script refuses those by design).
func artifactName(t *testing.T) string {
	t.Helper()
	switch {
	case runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"),
		runtime.GOOS == "darwin" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"):
		return fmt.Sprintf("golock-%s-%s", runtime.GOOS, runtime.GOARCH)
	default:
		t.Skipf("no stub artifact for %s/%s", runtime.GOOS, runtime.GOARCH)
		return ""
	}
}

// stubServer serves the fake release surface: the releases/latest
// redirect, the tag page, the artifact and SHA256SUMS. The artifact and
// its listed hash are mutable between runs (idempotency / failure tests).
type stubServer struct {
	mu       sync.Mutex
	artifact []byte
	sumHash  string // hash listed for the artifact (may be wrong on purpose)
	missing  bool   // serve 404 for the artifact
}

func (s *stubServer) setArtifact(content []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.artifact = content
	s.sumHash = fmt.Sprintf("%x", sha256.Sum256(content))
}

func (s *stubServer) handler(artifact string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.URL.Path {
		case stubPrefix + "/releases/latest":
			http.Redirect(w, r, stubPrefix+"/releases/tag/"+stubTag, http.StatusFound)
		case stubPrefix + "/releases/tag/" + stubTag:
			_, _ = fmt.Fprint(w, "<html>fake tag page</html>\n")
		case stubPrefix + "/releases/download/" + stubTag + "/" + artifact:
			if s.missing {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(s.artifact)
		case stubPrefix + "/releases/download/" + stubTag + "/SHA256SUMS":
			// Realistic shape: several entries (the real release carries
			// six), ours listed with the (possibly wrong) hash. The filler
			// never collides with the host artifact.
			_, _ = fmt.Fprintf(w, "%s  %s\n%s  golock-windows-amd64\n", s.sumHash, artifact, "0000000000000000000000000000000000000000000000000000000000000000")
		default:
			http.NotFound(w, r)
		}
	})
}

// runScript runs install.sh against the stub with the given bindir and
// extra environment entries, returning exit code, stdout and stderr.
// A PATH entry in extraEnv replaces the inherited PATH (bug round 1's
// shasum-fallback test drives a crafted PATH farm through it).
func runScript(t *testing.T, srvURL, bindir string, extraEnv ...string) (code int, stdout, stderr string) {
	t.Helper()
	cmd := exec.Command("sh", scriptPath)
	env := make([]string, 0, len(os.Environ())+2+len(extraEnv))
	overridePath := false
	for _, kv := range extraEnv {
		if strings.HasPrefix(kv, "PATH=") {
			overridePath = true
		}
	}
	for _, kv := range os.Environ() {
		if overridePath && strings.HasPrefix(kv, "PATH=") {
			continue // extraEnv carries the PATH
		}
		env = append(env, kv)
	}
	env = append(env,
		"GOLOCK_RELEASES_BASE_URL="+srvURL+stubPrefix,
		"INSTALL_DIR="+bindir,
	)
	env = append(env, extraEnv...)
	cmd.Env = env
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code = 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("running install.sh: %v", err)
	}
	return code, outBuf.String(), errBuf.String()
}

// TestInstallShSyntax: the script parses under POSIX sh (the gate the
// WP asks for; shellcheck runs where available — recorded in the log).
func TestInstallShSyntax(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("sh", "-n", scriptPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n install.sh: %v\n%s", err, out)
	}
}

// TestInstallShInstalls: a stub-server install lands the artifact at
// INSTALL_DIR/golock with mode 0755.
func TestInstallShInstalls(t *testing.T) {
	t.Parallel()
	artifact := artifactName(t)
	content := []byte("#!/bin/sh\n# stub golock artifact for the install.sh test\n")

	srv := &stubServer{}
	srv.setArtifact(content)
	server := httptest.NewServer(srv.handler(artifact))
	t.Cleanup(server.Close)

	bindir := filepath.Join(t.TempDir(), "bin")
	code, stdout, stderr := runScript(t, server.URL, bindir)
	if code != 0 {
		t.Fatalf("install.sh: exit code = %d, want 0 (stderr: %q)", code, stderr)
	}

	got, err := os.ReadFile(filepath.Join(bindir, "golock"))
	if err != nil {
		t.Fatalf("reading installed binary: %v (stdout: %q)", err, stdout)
	}
	if !bytes.Equal(got, content) {
		t.Errorf("installed content does not match the artifact")
	}
	info, err := os.Stat(filepath.Join(bindir, "golock"))
	if err != nil {
		t.Fatalf("stat installed binary: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o755 {
		t.Errorf("installed mode = %o, want 755", mode)
	}
	if !bytes.Contains([]byte(stdout), []byte(stubTag)) {
		t.Errorf("stdout %q does not report the release tag", stdout)
	}
}

// TestInstallShIdempotentReRun: re-running replaces the binary cleanly
// (WP A4 idempotency) — the second run installs new content.
func TestInstallShIdempotentReRun(t *testing.T) {
	t.Parallel()
	artifact := artifactName(t)

	srv := &stubServer{}
	srv.setArtifact([]byte("first artifact\n"))
	server := httptest.NewServer(srv.handler(artifact))
	t.Cleanup(server.Close)

	bindir := filepath.Join(t.TempDir(), "bin")
	if code, _, stderr := runScript(t, server.URL, bindir); code != 0 {
		t.Fatalf("first run: exit code = %d (stderr: %q)", code, stderr)
	}
	first, err := os.ReadFile(filepath.Join(bindir, "golock"))
	if err != nil {
		t.Fatalf("reading installed binary: %v", err)
	}
	if !bytes.Contains(first, []byte("first artifact")) {
		t.Fatalf("first run installed unexpected content: %q", first)
	}

	// New artifact version, then re-run: replaces cleanly.
	srv.setArtifact([]byte("second artifact\n"))
	if code, _, stderr := runScript(t, server.URL, bindir); code != 0 {
		t.Fatalf("re-run: exit code = %d (stderr: %q)", code, stderr)
	}
	second, err := os.ReadFile(filepath.Join(bindir, "golock"))
	if err != nil {
		t.Fatalf("reading installed binary after re-run: %v", err)
	}
	if !bytes.Contains(second, []byte("second artifact")) {
		t.Errorf("re-run did not replace the binary: %q", second)
	}
}

// TestInstallShChecksumFailure: a wrong SHA256SUMS entry rejects the
// install (nothing installed, no temp leftovers); after the stub is
// fixed, the next run installs.
func TestInstallShChecksumFailure(t *testing.T) {
	t.Parallel()
	artifact := artifactName(t)

	srv := &stubServer{}
	srv.setArtifact([]byte("artifact content\n"))
	srv.sumHash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" // wrong on purpose
	server := httptest.NewServer(srv.handler(artifact))
	t.Cleanup(server.Close)

	bindir := filepath.Join(t.TempDir(), "bin")
	code, stdout, stderr := runScript(t, server.URL, bindir)
	if code == 0 {
		t.Fatalf("install.sh with a wrong checksum succeeded (stdout: %q)", stdout)
	}
	if !bytes.Contains([]byte(stderr), []byte("checksum")) {
		t.Errorf("stderr %q does not mention the checksum mismatch", stderr)
	}
	if _, err := os.Stat(filepath.Join(bindir, "golock")); err == nil {
		t.Errorf("failed install left a binary behind")
	}
	// No temp-file leftovers in the bindir.
	entries, err := os.ReadDir(bindir)
	if err != nil {
		// The bindir may not exist yet — nothing was installed, fine.
		if !os.IsNotExist(err) {
			t.Fatalf("reading bindir: %v", err)
		}
	} else {
		for _, e := range entries {
			t.Errorf("failed install left %q behind in the bindir", e.Name())
		}
	}

	// Fix the stub: the next run installs.
	srv.setArtifact([]byte("artifact content\n"))
	if code, _, stderr := runScript(t, server.URL, bindir); code != 0 {
		t.Fatalf("run after fixing the checksum: exit code = %d (stderr: %q)", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(bindir, "golock")); err != nil {
		t.Errorf("run after fixing the checksum did not install: %v", err)
	}
}

// TestInstallShMissingArtifact: a 404 artifact fails cleanly with
// nothing installed.
func TestInstallShMissingArtifact(t *testing.T) {
	t.Parallel()
	artifact := artifactName(t)

	srv := &stubServer{missing: true}
	srv.setArtifact([]byte("x"))
	server := httptest.NewServer(srv.handler(artifact))
	t.Cleanup(server.Close)

	bindir := filepath.Join(t.TempDir(), "bin")
	code, _, stderr := runScript(t, server.URL, bindir)
	if code == 0 {
		t.Fatalf("install.sh with a missing artifact succeeded")
	}
	if !bytes.Contains([]byte(stderr), []byte("download failed")) {
		t.Errorf("stderr %q does not report the failed download", stderr)
	}
	if _, err := os.Stat(filepath.Join(bindir, "golock")); err == nil {
		t.Errorf("failed install left a binary behind")
	}
}

// TestInstallShShasumFallback covers the checksum-tool fallback for
// hosts without sha256sum — the stock macOS condition (bug round 1,
// finding 1): install.sh must invoke shasum with -a 256, because plain
// shasum defaults to SHA-1 (40 hex chars) and a 40-hex digest facing the
// 64-hex SHA256SUMS entry fails every install with a misleading
// "checksum mismatch". The script runs against the stub server with a
// PATH farm (the tools it needs, sha256sum deliberately excluded) plus a
// stub shasum emulating the stock macOS default: a bare invocation
// prints a 40-hex SHA-1-style digest and exits 0; "-a 256" delegates to
// the real sha256sum (absolute path baked in at setup). Pre-fix the
// install fails with a checksum mismatch; post-fix it succeeds and the
// stub's invocation log proves the -a 256 form was used.
func TestInstallShShasumFallback(t *testing.T) {
	t.Parallel()
	artifact := artifactName(t)

	realSha256sum, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Skipf("sha256sum not available for the stub delegation: %v", err)
	}
	farm := t.TempDir()
	// The tools install.sh needs — sha256sum deliberately NOT among them
	// (that is the macOS condition under test).
	for _, tool := range []string{"uname", "mktemp", "mkdir", "curl", "mv", "chmod", "rm"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("tool %q not available for the PATH farm: %v", tool, err)
		}
		if err := os.Symlink(p, filepath.Join(farm, tool)); err != nil {
			t.Fatalf("symlinking %s into the PATH farm: %v", tool, err)
		}
	}

	// The stub shasum: logs every invocation (the proof that -a 256 was
	// passed), delegates -a 256 to the real sha256sum, and emulates the
	// stock default otherwise (SHA-1-style 40-hex digest, exit 0).
	logPath := filepath.Join(t.TempDir(), "shasum-invocations.log")
	stubScript := fmt.Sprintf(`#!/bin/sh
# Stub shasum (install.sh checksum-fallback test, bug round 1).
printf '%%s\n' "$*" >> %q
case "$1" in
    -a)
        if [ "$2" = "256" ]; then
            shift 2
            exec %q "$@"
        fi
        printf 'shasum: unsupported algorithm: %%s\n' "$2" >&2
        exit 1
        ;;
esac
# Bare invocation: stock macOS default = SHA-1 (40 hex) — the wrong
# algorithm for the 64-hex SHA256SUMS comparison.
printf 'da39a3ee5e6b4b0d3255bfef95601890afd80709  %%s\n' "$1"
`, logPath, realSha256sum)
	if err := os.WriteFile(filepath.Join(farm, "shasum"), []byte(stubScript), 0o755); err != nil {
		t.Fatalf("writing the stub shasum: %v", err)
	}

	srv := &stubServer{}
	srv.setArtifact([]byte("#!/bin/sh\n# stub golock artifact for the shasum-fallback test\n"))
	server := httptest.NewServer(srv.handler(artifact))
	t.Cleanup(server.Close)

	bindir := filepath.Join(t.TempDir(), "bin")
	code, stdout, stderr := runScript(t, server.URL, bindir, "PATH="+farm)
	if code != 0 {
		t.Fatalf("install.sh with the shasum fallback: exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(bindir, "golock")); err != nil {
		t.Errorf("shasum-fallback install did not install: %v (stdout: %q)", err, stdout)
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("reading the shasum stub log: %v", err)
	}
	if !strings.Contains(string(logData), "-a 256") {
		t.Errorf("shasum was invoked without -a 256 (stub log: %q) — plain shasum defaults to SHA-1", string(logData))
	}
}

// TestInstallShPathHint: when the bindir is not on PATH, the script
// prints the PATH hint.
func TestInstallShPathHint(t *testing.T) {
	t.Parallel()
	artifact := artifactName(t)

	srv := &stubServer{}
	srv.setArtifact([]byte("artifact\n"))
	server := httptest.NewServer(srv.handler(artifact))
	t.Cleanup(server.Close)

	// A fresh temp bindir is (almost certainly) not on PATH; assert the
	// hint appears whenever it genuinely is not.
	bindir := filepath.Join(t.TempDir(), "hint-bin")
	code, stdout, stderr := runScript(t, server.URL, bindir)
	if code != 0 {
		t.Fatalf("install.sh: exit code = %d (stderr: %q)", code, stderr)
	}
	onPath := false
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == bindir {
			onPath = true
		}
	}
	combined := stdout + stderr
	if !onPath && !bytes.Contains([]byte(combined), []byte("PATH")) {
		t.Errorf("bindir not on PATH but no PATH hint printed (stdout: %q, stderr: %q)", stdout, stderr)
	}
}

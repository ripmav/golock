// Package installscript functionally tests the repo-root install.sh
// (WP E12S2, A4; E12S4: goreleaser archive artifacts) against a local
// stub server: a fake releases/latest redirect plus the release surface
// (per-platform tar.gz archive + checksums.txt). It covers the install
// itself, idempotent re-runs, checksum-failure rejection and the PATH
// hint — implementer's choice per the WP ("a _test.go that drives the
// script"), recorded in docs/tasks/E12S2.log.md. The stub runs on the
// loopback interface via the GOLOCK_RELEASES_BASE_URL test seam; the
// real network is never touched.
package installscript

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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
	zeroHash   = "0000000000000000000000000000000000000000000000000000000000000000"
)

// hostArchive returns the goreleaser archive name the stub serves for the
// host platform — golock_<version>_<os>_<arch>.tar.gz, version = the tag
// without its leading v (the naming contract pinned in .goreleaser.yaml and
// consumed by install.sh) — or skips the test on platforms without a
// release artifact mapping the stub can serve (windows — the script refuses
// those by design).
func hostArchive(t *testing.T) string {
	t.Helper()
	version := strings.TrimPrefix(stubTag, "v")
	switch {
	case runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"),
		runtime.GOOS == "darwin" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"):
		return fmt.Sprintf("golock_%s_%s_%s.tar.gz", version, runtime.GOOS, runtime.GOARCH)
	default:
		t.Skipf("no stub artifact for %s/%s", runtime.GOOS, runtime.GOARCH)
		return ""
	}
}

// buildStubArchive builds a deterministic tar.gz mirroring the goreleaser
// archive shape observed in the local snapshot run (docs/tasks/E12S4.log.md):
// the binary at the root, plus goreleaser's default LICENSE/README*
// inclusion — install.sh must pick only the binary. Zero mtimes keep the
// bytes deterministic for the same inputs.
func buildStubArchive(binary []byte) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	files := []struct {
		name string
		mode int64
		body []byte
	}{
		{"LICENSE", 0o644, []byte("MIT stub license for the install.sh test\n")},
		{"README.md", 0o644, []byte("# stub readme for the install.sh test\n")},
		{"golock", 0o755, binary},
	}
	for _, f := range files {
		hdr := &tar.Header{
			Name:     f.name,
			Mode:     f.mode,
			Size:     int64(len(f.body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			panic(err) // fixed, deterministic inputs — a failure here is a test bug
		}
		if _, err := tw.Write(f.body); err != nil {
			panic(err)
		}
	}
	if err := tw.Close(); err != nil {
		panic(err)
	}
	if err := gz.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// stubServer serves the fake release surface: the releases/latest
// redirect, the tag page, the per-platform archive and checksums.txt.
// The archive and its listed hash are mutable between runs (idempotency /
// failure tests).
type stubServer struct {
	mu      sync.Mutex
	archive []byte // goreleaser-style tar.gz for the host platform
	sumHash string // hash listed for the archive (may be wrong on purpose)
	missing bool   // serve 404 for the archive
}

func (s *stubServer) setArtifact(binary []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.archive = buildStubArchive(binary)
	s.sumHash = fmt.Sprintf("%x", sha256.Sum256(s.archive))
}

func (s *stubServer) handler(archive string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.URL.Path {
		case stubPrefix + "/releases/latest":
			http.Redirect(w, r, stubPrefix+"/releases/tag/"+stubTag, http.StatusFound)
		case stubPrefix + "/releases/tag/" + stubTag:
			_, _ = fmt.Fprint(w, "<html>fake tag page</html>\n")
		case stubPrefix + "/releases/download/" + stubTag + "/" + archive:
			if s.missing {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(s.archive)
		case stubPrefix + "/releases/download/" + stubTag + "/checksums.txt":
			// Realistic shape: goreleaser's checksums.txt is "<sha256>  <name>"
			// and the real release carries six archives. Ours is listed with
			// the (possibly wrong) hash; the other five get zero-hash fillers.
			ver := strings.TrimPrefix(stubTag, "v")
			names := []string{
				"linux_amd64.tar.gz",
				"linux_arm64.tar.gz",
				"darwin_amd64.tar.gz",
				"darwin_arm64.tar.gz",
				"windows_amd64.zip",
				"windows_arm64.zip",
			}
			var b strings.Builder
			for _, n := range names {
				name := "golock_" + ver + "_" + n
				hash := zeroHash
				if name == archive {
					hash = s.sumHash
				}
				fmt.Fprintf(&b, "%s  %s\n", hash, name)
			}
			_, _ = fmt.Fprint(w, b.String())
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

// TestInstallShInstalls: a stub-server install extracts the binary from
// the archive and lands it at INSTALL_DIR/golock with mode 0755.
func TestInstallShInstalls(t *testing.T) {
	t.Parallel()
	archive := hostArchive(t)
	content := []byte("#!/bin/sh\n# stub golock binary for the install.sh test\n")

	srv := &stubServer{}
	srv.setArtifact(content)
	server := httptest.NewServer(srv.handler(archive))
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
		t.Errorf("installed content does not match the stub binary")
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
	archive := hostArchive(t)

	srv := &stubServer{}
	srv.setArtifact([]byte("first binary\n"))
	server := httptest.NewServer(srv.handler(archive))
	t.Cleanup(server.Close)

	bindir := filepath.Join(t.TempDir(), "bin")
	if code, _, stderr := runScript(t, server.URL, bindir); code != 0 {
		t.Fatalf("first run: exit code = %d (stderr: %q)", code, stderr)
	}
	first, err := os.ReadFile(filepath.Join(bindir, "golock"))
	if err != nil {
		t.Fatalf("reading installed binary: %v", err)
	}
	if !bytes.Contains(first, []byte("first binary")) {
		t.Fatalf("first run installed unexpected content: %q", first)
	}

	// New archive version, then re-run: replaces cleanly.
	srv.setArtifact([]byte("second binary\n"))
	if code, _, stderr := runScript(t, server.URL, bindir); code != 0 {
		t.Fatalf("re-run: exit code = %d (stderr: %q)", code, stderr)
	}
	second, err := os.ReadFile(filepath.Join(bindir, "golock"))
	if err != nil {
		t.Fatalf("reading installed binary after re-run: %v", err)
	}
	if !bytes.Contains(second, []byte("second binary")) {
		t.Errorf("re-run did not replace the binary: %q", second)
	}
}

// TestInstallShChecksumFailure: a wrong checksums.txt entry rejects the
// install (nothing installed, no temp leftovers); after the stub is
// fixed, the next run installs.
func TestInstallShChecksumFailure(t *testing.T) {
	t.Parallel()
	archive := hostArchive(t)

	srv := &stubServer{}
	srv.setArtifact([]byte("binary content\n"))
	srv.sumHash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" // wrong on purpose
	server := httptest.NewServer(srv.handler(archive))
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
	srv.setArtifact([]byte("binary content\n"))
	if code, _, stderr := runScript(t, server.URL, bindir); code != 0 {
		t.Fatalf("run after fixing the checksum: exit code = %d (stderr: %q)", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(bindir, "golock")); err != nil {
		t.Errorf("run after fixing the checksum did not install: %v", err)
	}
}

// TestInstallShMissingArchive: a 404 archive fails cleanly with
// nothing installed.
func TestInstallShMissingArchive(t *testing.T) {
	t.Parallel()
	archive := hostArchive(t)

	srv := &stubServer{missing: true}
	srv.setArtifact([]byte("x"))
	server := httptest.NewServer(srv.handler(archive))
	t.Cleanup(server.Close)

	bindir := filepath.Join(t.TempDir(), "bin")
	code, _, stderr := runScript(t, server.URL, bindir)
	if code == 0 {
		t.Fatalf("install.sh with a missing archive succeeded")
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
// 64-hex checksums.txt entry fails every install with a misleading
// "checksum mismatch". The script runs against the stub server with a
// PATH farm (the tools it needs, sha256sum deliberately excluded) plus a
// stub shasum emulating the stock macOS default: a bare invocation
// prints a 40-hex SHA-1-style digest and exits 0; "-a 256" delegates to
// the real sha256sum (absolute path baked in at setup). Pre-fix the
// install fails with a checksum mismatch; post-fix it succeeds and the
// stub's invocation log proves the -a 256 form was used.
func TestInstallShShasumFallback(t *testing.T) {
	t.Parallel()
	archive := hostArchive(t)

	realSha256sum, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Skipf("sha256sum not available for the stub delegation: %v", err)
	}
	farm := t.TempDir()
	// The tools install.sh needs — sha256sum deliberately NOT among them
	// (that is the macOS condition under test).
	// gzip is in the farm because GNU tar spawns it for -z extraction
	// (macOS bsdtar has gzip built in — but the farm must work here).
	for _, tool := range []string{"uname", "mktemp", "mkdir", "curl", "tar", "gzip", "mv", "chmod", "rm"} {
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
# algorithm for the 64-hex checksums.txt comparison.
printf 'da39a3ee5e6b4b0d3255bfef95601890afd80709  %%s\n' "$1"
`, logPath, realSha256sum)
	if err := os.WriteFile(filepath.Join(farm, "shasum"), []byte(stubScript), 0o755); err != nil {
		t.Fatalf("writing the stub shasum: %v", err)
	}

	srv := &stubServer{}
	srv.setArtifact([]byte("#!/bin/sh\n# stub golock binary for the shasum-fallback test\n"))
	server := httptest.NewServer(srv.handler(archive))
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
	archive := hostArchive(t)

	srv := &stubServer{}
	srv.setArtifact([]byte("binary\n"))
	server := httptest.NewServer(srv.handler(archive))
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

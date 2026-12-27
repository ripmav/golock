package encryption

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// getenvMap returns an env getter over a fixed map (the detection core
// takes its environment as a function, so the whole detection matrix is
// testable without touching the process environment).
func getenvMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// writeHelperStub writes an executable (or, when exec is false, a
// non-executable) file standing in for a helper binary.
func writeHelperStub(t *testing.T, dir, name string, exec bool) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	mode := os.FileMode(0o644)
	if exec {
		mode = 0o755
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), mode); err != nil {
		t.Fatalf("write helper stub: %v", err)
	}
	return path
}

// writeStubWithMode writes a file standing in for a helper binary with
// exactly mode — the explicit chmod beats the process umask, so the
// test pins the mode bits itself.
func writeStubWithMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), mode); err != nil {
		t.Fatalf("write stub %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

// TestDetectHelperForMatrix is the WP E14S1 detection matrix: platform
// gate × helper present/absent/broken × probe location. "Broken" at the
// detection level means present but not executable (a broken-but-
// executable helper fails later, at crypto time — see the ExecHelper
// tests); the matrix pins that detection never execs anything.
func TestDetectHelperForMatrix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits for the not-executable case")
	}
	const linux = "varlock-local-encrypt"

	t.Run("platform gate", func(t *testing.T) {
		t.Parallel()
		// An unsupported platform never detects, even with a stub on PATH.
		dir := t.TempDir()
		writeHelperStub(t, dir, linux, true)
		client, path := detectHelperFor("freebsd", getenvMap(map[string]string{"PATH": dir}), t.TempDir())
		if client != nil || path != "" {
			t.Errorf("freebsd detected %q — no varlock helper exists there", path)
		}
	})

	t.Run("present via PATH", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		stub := writeHelperStub(t, dir, linux, true)
		client, path := detectHelperFor("linux", getenvMap(map[string]string{"PATH": dir}), t.TempDir())
		if path != stub {
			t.Errorf("path = %q, want %q", path, stub)
		}
		if exec, ok := client.(*ExecHelper); !ok || exec.Binary() != stub {
			t.Errorf("client = %T, want an *ExecHelper on %q", client, stub)
		}
	})

	t.Run("present via XDG config bin", func(t *testing.T) {
		t.Parallel()
		xdg := t.TempDir()
		home := t.TempDir()
		stub := writeHelperStub(t, filepath.Join(xdg, "varlock", "bin"), linux, true)
		client, path := detectHelperFor("linux", getenvMap(map[string]string{"XDG_CONFIG_HOME": xdg}), home)
		if path != stub {
			t.Errorf("path = %q, want %q", path, stub)
		}
		if client == nil {
			t.Error("client = nil, want the detected helper")
		}
	})

	t.Run("present via home config bin", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		stub := writeHelperStub(t, filepath.Join(home, ".config", "varlock", "bin"), linux, true)
		_, path := detectHelperFor("linux", getenvMap(map[string]string{}), home)
		if path != stub {
			t.Errorf("path = %q, want %q", path, stub)
		}
	})

	t.Run("present via legacy varlock bin", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		stub := writeHelperStub(t, filepath.Join(home, ".varlock", "bin"), linux, true)
		_, path := detectHelperFor("linux", getenvMap(map[string]string{}), home)
		if path != stub {
			t.Errorf("path = %q, want %q", path, stub)
		}
	})

	t.Run("PATH wins over config dirs", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		configStub := writeHelperStub(t, filepath.Join(home, ".config", "varlock", "bin"), linux, true)
		pathStub := t.TempDir()
		pathBin := writeHelperStub(t, pathStub, linux, true)
		_, path := detectHelperFor("linux", getenvMap(map[string]string{"PATH": pathStub}), home)
		if path != pathBin {
			t.Errorf("path = %q, want the PATH hit %q over %q", path, pathBin, configStub)
		}
	})

	t.Run("absent everywhere", func(t *testing.T) {
		t.Parallel()
		client, path := detectHelperFor("linux", getenvMap(map[string]string{"PATH": t.TempDir()}), t.TempDir())
		if client != nil || path != "" {
			t.Errorf("absent helper detected: client=%v path=%q", client, path)
		}
	})

	t.Run("present but not executable is not detected", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeHelperStub(t, dir, linux, false) // mode 0644
		client, path := detectHelperFor("linux", getenvMap(map[string]string{"PATH": dir}), t.TempDir())
		if client != nil || path != "" {
			t.Errorf("non-executable helper detected: client=%v path=%q", client, path)
		}
	})

	t.Run("relative XDG_CONFIG_HOME is ignored", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		// A relative XDG value must not steer detection into the cwd
		// (the store's ConfigDir applies the same absolute-path rule).
		_, path := detectHelperFor("linux", getenvMap(map[string]string{"XDG_CONFIG_HOME": "relative"}), home)
		if path != "" {
			t.Errorf("relative XDG steered detection to %q", path)
		}
	})
}

// TestDetectHelperForDarwinBundle pins the macOS lookup: the .app bundle
// (Contents/MacOS/VarlockEnclave) wins over a bare binary, and the Swift
// helper name is used.
func TestDetectHelperForDarwinBundle(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bare := writeHelperStub(t, dir, "VarlockEnclave", true)
	_ = bare
	bundleDir := filepath.Join(dir, "VarlockEnclave.app", "Contents", "MacOS")
	bundled := writeHelperStub(t, bundleDir, "VarlockEnclave", true)
	client, path := detectHelperFor("darwin", getenvMap(map[string]string{"PATH": dir}), t.TempDir())
	if path != bundled {
		t.Errorf("path = %q, want the .app bundle %q", path, bundled)
	}
	if client == nil {
		t.Error("client = nil, want the detected helper")
	}

	// Without the bundle, the bare binary is found.
	bareDir := t.TempDir()
	bareStub := writeHelperStub(t, bareDir, "VarlockEnclave", true)
	_, path = detectHelperFor("darwin", getenvMap(map[string]string{"PATH": bareDir}), t.TempDir())
	if path != bareStub {
		t.Errorf("bare path = %q, want %q", path, bareStub)
	}
}

// TestDetectHelperForWindowsSemantics pins the Windows detection rules
// (E14S1 bug round 1, finding 1): Windows stat carries no exec bits —
// every regular file is 0666/0444 — so detection there must use
// LookPath semantics (a regular file is the helper); directories and
// non-regular files must not be detected, and the unix rules keep
// requiring the exec bit for the same 0666 file.
func TestDetectHelperForWindowsSemantics(t *testing.T) {
	t.Parallel()
	const win = "varlock-local-encrypt.exe"

	t.Run("windows detects a 0666 regular file", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		stub := filepath.Join(dir, win)
		writeStubWithMode(t, stub, 0o666)
		client, path := detectHelperFor("windows", getenvMap(map[string]string{"PATH": dir}), t.TempDir())
		if path != stub {
			t.Errorf("path = %q, want %q", path, stub)
		}
		if exec, ok := client.(*ExecHelper); !ok || exec.Binary() != stub {
			t.Errorf("client = %T, want an *ExecHelper on %q", client, stub)
		}
	})

	t.Run("unix rules still require the exec bit", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeStubWithMode(t, filepath.Join(dir, "varlock-local-encrypt"), 0o666)
		client, path := detectHelperFor("linux", getenvMap(map[string]string{"PATH": dir}), t.TempDir())
		if client != nil || path != "" {
			t.Errorf("0666 file detected under the unix rules: client=%v path=%q", client, path)
		}
	})

	t.Run("windows does not detect a directory", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, win), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		client, path := detectHelperFor("windows", getenvMap(map[string]string{"PATH": dir}), t.TempDir())
		if client != nil || path != "" {
			t.Errorf("directory detected as helper: client=%v path=%q", client, path)
		}
	})

	t.Run("windows does not detect a non-regular file", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		makeNonRegularFile(t, filepath.Join(dir, win))
		client, path := detectHelperFor("windows", getenvMap(map[string]string{"PATH": dir}), t.TempDir())
		if client != nil || path != "" {
			t.Errorf("non-regular file detected as helper: client=%v path=%q", client, path)
		}
	})
}

func TestPlatformHelper(t *testing.T) {
	t.Parallel()
	tests := []struct {
		goos     string
		wantName string
		wantApp  string
		wantOK   bool
	}{
		{"darwin", "VarlockEnclave", "VarlockEnclave.app", true},
		{"linux", "varlock-local-encrypt", "", true},
		{"windows", "varlock-local-encrypt.exe", "", true},
		{"freebsd", "", "", false},
		{"openbsd", "", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.goos, func(t *testing.T) {
			t.Parallel()
			name, app, ok := platformHelper(tc.goos)
			if name != tc.wantName || app != tc.wantApp || ok != tc.wantOK {
				t.Errorf("platformHelper(%q) = %q, %q, %v; want %q, %q, %v",
					tc.goos, name, app, ok, tc.wantName, tc.wantApp, tc.wantOK)
			}
		})
	}
}

// TestDetectHelperCache pins the per-process caching of the public
// probe (including the negative result) and the test reset.
func TestDetectHelperCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX detection paths")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg-empty"))
	t.Setenv("HOME", filepath.Join(dir, "home-empty"))

	// Negative result is cached.
	if client, path := DetectHelper(); client != nil || path != "" {
		t.Fatalf("unexpected helper on the empty probe dirs: %v %q", client, path)
	}
	stub := writeHelperStub(t, dir, "varlock-local-encrypt", true)
	if client, path := DetectHelper(); client != nil || path != "" {
		t.Errorf("cached negative result not honored: %v %q", client, path)
	}
	ResetHelperCache()
	client, path := DetectHelper()
	if path != stub {
		t.Fatalf("after reset: path = %q, want %q", path, stub)
	}
	if client == nil {
		t.Fatal("after reset: client = nil")
	}
	// A second call returns the cached pair without re-probing.
	client2, path2 := DetectHelper()
	if client2 != client || path2 != path {
		t.Errorf("second DetectHelper = %v %q, want the cached %v %q", client2, path2, client, path)
	}
	ResetHelperCache()
}

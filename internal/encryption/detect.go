package encryption

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// Detection (WP E14S1, D10 option b): helpers are user-installed — golock
// never bundles or downloads them — so detection is a cheap LookPath-style
// probe over PATH plus the helper's documented install locations, cached
// per process. Detection never execs the helper; a helper that is present
// but broken fails at crypto time, where the commands fall back to the
// file backend with a loud-once warning (encrypt paths) or fail loudly
// (hardware values at decrypt time).

// DetectHelper returns the hardware [HelperClient] for this host and the
// path of the detected helper binary; both are nil/empty when no native
// helper is available (the caller then uses the pure-Go file backend).
// The probe runs at most once per process (cached, including the
// negative result) and never execs the helper.
func DetectHelper() (HelperClient, string) {
	detectMu.Lock()
	defer detectMu.Unlock()
	if !detectDone {
		client, path := detectHelperFor(runtime.GOOS, os.Getenv, userHomeOrEmpty())
		detectClient, detectPath = client, path
		detectDone = true
	}
	return detectClient, detectPath
}

// ResetHelperCache clears the per-process detection cache. The one-shot
// CLI never needs it (one process = one detection); tests use it to
// isolate detection cases after changing PATH or the home directory.
func ResetHelperCache() {
	detectMu.Lock()
	defer detectMu.Unlock()
	detectClient, detectPath, detectDone = nil, "", false
}

var (
	detectMu     sync.Mutex
	detectDone   bool
	detectClient HelperClient
	detectPath   string
)

// detectHelperFor is the testable core of [DetectHelper]: the platform
// helper lookup driven by an explicit GOOS and environment, so the whole
// detection matrix (platform × location × presence) is testable on any
// host. home is the user's home directory ("" when unresolvable); getenv
// reads environment values. It returns the client and binary path, both
// empty when this platform has no native helper or none was found.
func detectHelperFor(goos string, getenv func(string) string, home string) (HelperClient, string) {
	name, appBundle, ok := platformHelper(goos)
	if !ok {
		return nil, ""
	}
	for _, dir := range helperSearchDirs(getenv, home) {
		if path, found := findHelperIn(goos, dir, name, appBundle); found {
			return NewExecHelper(path), path
		}
	}
	return nil, ""
}

// platformHelper maps a GOOS to the varlock native helper binary:
// macOS uses the Swift VarlockEnclave (optionally wrapped in its .app
// bundle, which carries the Touch ID icon), Linux and Windows the Rust
// varlock-local-encrypt. Other platforms have no varlock helper —
// detection reports none and golock stays on the file backend.
func platformHelper(goos string) (name, appBundle string, ok bool) {
	switch goos {
	case "darwin":
		return "VarlockEnclave", "VarlockEnclave.app", true
	case "linux":
		return "varlock-local-encrypt", "", true
	case "windows":
		return "varlock-local-encrypt.exe", "", true
	default:
		return "", "", false
	}
}

// helperSearchDirs lists the probe directories in order: PATH first
// (a user-installed helper on PATH wins), then the varlock install
// directory from the varlock install script (${XDG_CONFIG_HOME:-~/.config}
// /varlock/bin plus the legacy ~/.varlock/bin), then the Homebrew libexec
// convention (the varlock binary resolver documents ../libexec as the
// Homebrew helper home). npm-only installs (the helper inside
// node_modules/@varlock/native-helper-*) are deliberately not probed —
// walking arbitrary node_modules trees is too invasive; that gap is a
// documented D10 follow-up.
func helperSearchDirs(getenv func(string) string, home string) []string {
	var dirs []string
	for _, entry := range filepath.SplitList(getenv("PATH")) {
		if entry != "" {
			dirs = append(dirs, entry)
		}
	}
	if xdg := getenv("XDG_CONFIG_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		dirs = append(dirs, filepath.Join(xdg, "varlock", "bin"))
	}
	if home != "" {
		dirs = append(dirs,
			filepath.Join(home, ".config", "varlock", "bin"),
			filepath.Join(home, ".varlock", "bin"),
		)
	}
	dirs = append(dirs, "/opt/homebrew/libexec", "/usr/local/libexec")
	return dirs
}

// findHelperIn returns the helper binary inside dir, if present and
// executable on goos. On macOS the .app bundle wins over a bare binary
// (the varlock resolver's order — the bundle carries the Touch ID icon
// and the code signing/notarization macOS requires for it).
func findHelperIn(goos, dir, name, appBundle string) (string, bool) {
	if appBundle != "" {
		if path := filepath.Join(dir, appBundle, "Contents", "MacOS", name); isExecutableFile(goos, path) {
			return path, true
		}
	}
	if path := filepath.Join(dir, name); isExecutableFile(goos, path) {
		return path, true
	}
	return "", false
}

// isExecutableFile reports whether path is a helper candidate on goos:
// a regular file goos would exec. Windows has no exec bits — os.Stat
// reports 0666/0444 for every regular file, only directories get 0111 —
// so there any regular file passes (exec.LookPath skips the exec-bit
// test on Windows for the same reason); elsewhere an execute bit is
// required. Detection stats directly rather than via exec.LookPath,
// which reads the real process environment (untestable here).
func isExecutableFile(goos, path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	if !st.Mode().IsRegular() {
		return false
	}
	return goos == "windows" || st.Mode().Perm()&0o111 != 0
}

// userHomeOrEmpty returns the user's home directory or "" (detection
// skips the home-based probe directories then — an unresolvable home is
// a probe miss, not a fatal error).
func userHomeOrEmpty() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

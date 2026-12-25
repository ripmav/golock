package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestVersionLdflagsWiring pins the release-pipeline version contract
// (WP E12S1, A3): the version injected at build time via
// -ldflags "-X github.com/ripmav/golock/internal/cli.Version=..." is
// exactly what `golock --version` reports. The release workflow injects
// the tag name verbatim; this test proves the wiring end to end with a
// marker version. ONE host-target build only (the Go build cache keeps
// repeat runs cheap; measured in docs/tasks/E12S1.log.md).
func TestVersionLdflagsWiring(t *testing.T) {
	const injected = "test-v9.9.9"

	bin := filepath.Join(t.TempDir(), "golock-version-wiring")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}

	build := exec.Command("go", "build",
		"-ldflags", "-X github.com/ripmav/golock/internal/cli.Version="+injected,
		"-o", bin,
		".",
	)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building cmd/golock with injected version: %v\n%s", err, out)
	}

	cmd := exec.Command(bin, "--version")
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("running %s --version: %v\n%s", bin, err, stderr.String())
	}
	if got, want := strings.TrimSpace(stdout.String()), "golock "+injected; got != want {
		t.Errorf("golock --version = %q, want %q", got, want)
	}
}

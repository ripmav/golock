package cache

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestParseMode covers the mode name parsing (case-insensitive).
func TestParseMode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want Mode
	}{
		{"auto", ModeAuto},
		{"AUTO", ModeAuto},
		{" memory ", ModeMemory},
		{"Disk", ModeDisk},
		{"disabled", ModeDisabled},
	} {
		got, err := ParseMode(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseMode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"", "yes", "on-disk", "none"} {
		if _, err := ParseMode(in); err == nil {
			t.Errorf("ParseMode(%q): want error", in)
		}
	}
}

// TestOpenModeSelection covers the explicit modes and the SkipCache
// override.
func TestOpenModeSelection(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	getenv := fixedGetenv(map[string]string{KeyEnvVar: testKeyA})

	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		s, err := Open(Options{Mode: ModeDisabled})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if s.Mode() != ModeDisabled {
			t.Errorf("Mode = %q, want %q", s.Mode(), ModeDisabled)
		}
	})

	t.Run("memory", func(t *testing.T) {
		t.Parallel()
		s, err := Open(Options{Mode: ModeMemory, Getenv: getenv})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if s.Mode() != ModeMemory {
			t.Errorf("Mode = %q, want %q (explicit memory never persists, even with a key)", s.Mode(), ModeMemory)
		}
	})

	t.Run("disk with key", func(t *testing.T) {
		t.Parallel()
		s, err := Open(Options{Mode: ModeDisk, Dir: dir, Getenv: getenv})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if s.Mode() != ModeDisk {
			t.Errorf("Mode = %q, want %q", s.Mode(), ModeDisk)
		}
	})

	t.Run("disk without key fails", func(t *testing.T) {
		t.Parallel()
		_, err := Open(Options{Mode: ModeDisk, Dir: dir, Getenv: fixedGetenv(nil)})
		if !errors.Is(err, ErrNoKey) {
			t.Errorf("Open error = %v, want ErrNoKey", err)
		}
	})

	t.Run("disk with invalid key fails", func(t *testing.T) {
		t.Parallel()
		_, err := Open(Options{Mode: ModeDisk, Dir: dir, Getenv: fixedGetenv(map[string]string{KeyEnvVar: "tooshort"})})
		if !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Open error = %v, want ErrInvalidKey", err)
		}
	})

	t.Run("skip cache overrides everything", func(t *testing.T) {
		t.Parallel()
		s, err := Open(Options{Mode: ModeDisk, Dir: dir, Getenv: getenv, SkipCache: true})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if s.Mode() != ModeDisabled {
			t.Errorf("Mode = %q, want %q (--skip-cache forces disabled)", s.Mode(), ModeDisabled)
		}
	})

	t.Run("unknown mode fails", func(t *testing.T) {
		t.Parallel()
		if _, err := Open(Options{Mode: Mode("nope")}); err == nil {
			t.Error("Open with unknown mode: want error")
		}
	})
}

// TestOpenAutoPolicy covers the auto policy of §7.3 (golock
// interpretation): GOLOCK_CACHE_KEY set → disk, otherwise memory; a
// set-but-invalid key fails loudly. golock has no native backend yet
// (ADR 0005/E14), so the "native backend and not CI" branch is
// currently unreachable — the CI variable must not change the outcome
// while no backend exists.
func TestOpenAutoPolicy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	t.Run("no key → memory", func(t *testing.T) {
		t.Parallel()
		s, err := Open(Options{Dir: dir, Getenv: fixedGetenv(nil)})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if s.Mode() != ModeMemory {
			t.Errorf("Mode = %q, want %q", s.Mode(), ModeMemory)
		}
	})

	t.Run("key set → disk", func(t *testing.T) {
		t.Parallel()
		s, err := Open(Options{Dir: dir, Getenv: fixedGetenv(map[string]string{KeyEnvVar: testKeyA})})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if s.Mode() != ModeDisk {
			t.Errorf("Mode = %q, want %q", s.Mode(), ModeDisk)
		}
	})

	t.Run("key set in CI → still disk (no native backend to switch off)", func(t *testing.T) {
		t.Parallel()
		env := map[string]string{KeyEnvVar: testKeyA, "CI": "true"}
		s, err := Open(Options{Dir: dir, Getenv: fixedGetenv(env)})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if s.Mode() != ModeDisk {
			t.Errorf("Mode = %q, want %q", s.Mode(), ModeDisk)
		}
	})

	t.Run("no key in CI → memory", func(t *testing.T) {
		t.Parallel()
		s, err := Open(Options{Dir: dir, Getenv: fixedGetenv(map[string]string{"CI": "1"})})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if s.Mode() != ModeMemory {
			t.Errorf("Mode = %q, want %q", s.Mode(), ModeMemory)
		}
	})

	t.Run("invalid key fails loudly, never a silent downgrade", func(t *testing.T) {
		t.Parallel()
		_, err := Open(Options{Dir: dir, Getenv: fixedGetenv(map[string]string{KeyEnvVar: "nothex"})})
		if !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Open error = %v, want ErrInvalidKey", err)
		}
	})

	t.Run("zero options default to auto", func(t *testing.T) {
		t.Parallel()
		s, err := Open(Options{Dir: t.TempDir(), Getenv: fixedGetenv(nil)})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if s.Mode() != ModeMemory {
			t.Errorf("Mode = %q, want %q (zero Mode = auto)", s.Mode(), ModeMemory)
		}
	})
}

// TestAutoModeInternals pins the policy building blocks directly:
// nativeBackend is false until a hardware backend lands (E14), isCI
// reads the CI convention.
func TestAutoModeInternals(t *testing.T) {
	t.Parallel()
	if nativeBackend(fixedGetenv(nil)) {
		t.Error("nativeBackend = true: a native backend exists? (ADR 0005: none until E14)")
	}
	for _, tc := range []struct {
		ci   string
		want bool
	}{
		{"", false}, {"0", false}, {"false", false}, {"no", false},
		{"1", true}, {"true", true}, {"TRUE", true}, {"True", true},
	} {
		if got := isCI(fixedGetenv(map[string]string{"CI": tc.ci})); got != tc.want {
			t.Errorf("isCI(CI=%q) = %t, want %t", tc.ci, got, tc.want)
		}
	}
}

// TestDir covers the cache directory resolution: XDG when absolute,
// $HOME/.config fallback otherwise. Not parallel: t.Setenv.
func TestDir(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	got, err := Dir(nil)
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if want := filepath.Join(xdg, "golock", "cache"); got != want {
		t.Errorf("Dir = %q, want %q", got, want)
	}

	if runtime.GOOS == "windows" {
		t.Skip("os.UserHomeDir uses USERPROFILE etc. on Windows")
	}
	t.Setenv("XDG_CONFIG_HOME", "relative/path")
	t.Setenv("HOME", "/home/testuser")
	got, err = Dir(nil)
	if err != nil {
		t.Fatalf("Dir fallback: %v", err)
	}
	if want := filepath.Join("/home/testuser", ".config", "golock", "cache"); got != want {
		t.Errorf("Dir fallback = %q, want %q", got, want)
	}
	if strings.Contains(got, "varlock") {
		t.Error("cache dir contains a varlock path (ADR 0002/D8)")
	}
}

// TestClearKeyAndKeyIDFromEnv covers the --clear-cache route and the
// key-id helper: derived id, file removal, no-key and invalid-key
// semantics. Not parallel: t.Setenv.
func TestClearKeyAndKeyIDFromEnv(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv(KeyEnvVar, testKeyA)

	id, err := KeyIDFromEnv(nil)
	if err != nil {
		t.Fatalf("KeyIDFromEnv: %v", err)
	}
	raw := mustParseKey(t, testKeyA)
	if id != keyID(raw[:]) || len(id) != keyIDHexLen {
		t.Errorf("KeyIDFromEnv = %q, want the derived %q", id, keyID(raw[:]))
	}

	// Write a cache file through the store, then clear it.
	s, err := Open(Options{Mode: ModeDisk, Getenv: nil, Now: time.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Set(t.Context(), "k", "v", time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}
	path := filepath.Join(xdg, "golock", "cache", id+".json")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("cache file not written at %s: %v", path, err)
	}

	removed, err := ClearKey(t.Context(), nil)
	if err != nil || !removed {
		t.Fatalf("ClearKey = (%t, %v), want (true, nil)", removed, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("cache file still present after ClearKey: %v", err)
	}
	removed, err = ClearKey(t.Context(), nil)
	if err != nil || removed {
		t.Fatalf("ClearKey again = (%t, %v), want (false, nil)", removed, err)
	}

	// No key set: nothing removed, no error.
	t.Setenv(KeyEnvVar, "")
	removed, err = ClearKey(t.Context(), nil)
	if err != nil || removed {
		t.Errorf("ClearKey without key = (%t, %v), want (false, nil)", removed, err)
	}
	if _, err := KeyIDFromEnv(nil); !errors.Is(err, ErrNoKey) {
		t.Errorf("KeyIDFromEnv without key error = %v, want ErrNoKey", err)
	}

	// Invalid key: hard error.
	t.Setenv(KeyEnvVar, "broken")
	if _, err := ClearKey(t.Context(), nil); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("ClearKey with invalid key error = %v, want ErrInvalidKey", err)
	}
}

package freeze

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// seedEnv writes content to dir/name and returns the directory.
func seedEnv(t *testing.T, dir, name, content string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return dir
}

// fileHash returns the recorded-hash form ("sha256:"+hex) of the file
// at path.
func fileHash(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// driftDoc builds a minimal frozen document recording dir/.env with
// its current content hash.
func driftDoc(t *testing.T, dir string) *Document {
	t.Helper()
	return &Document{
		BlobFormatVersion: BlobFormatVersion,
		BasePath:          toSlash(dir),
		Sources:           []SourceRecord{{Path: ".env", ContentHash: fileHash(t, filepath.Join(dir, ".env"))}},
		Config:            map[string]*ConfigEntry{"APP": {Value: "v"}},
		Frozen:            true,
	}
}

// TestCheckDriftIdentical pins the reuse direction: an untouched data
// source does NOT drift (WP E6S4 acceptance: nested run without
// re-resolution on an identical graph). Not parallel: the working
// directory default ("") needs a controlled cwd (t.Chdir).
func TestCheckDriftIdentical(t *testing.T) {
	dir := seedEnv(t, t.TempDir(), ".env", "APP=v\n")
	drifted, reason := CheckDrift(driftDoc(t, dir), dir, "")
	if drifted {
		t.Errorf("CheckDrift = drifted (%q), want no drift for an identical source", reason)
	}
	// The working-directory default ("") behaves like ".".
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Chdir(dir)
	defer t.Chdir(cwd)
	if drifted, reason := CheckDrift(driftDoc(t, dir), "", ""); drifted {
		t.Errorf("CheckDrift(\"\") = drifted (%q), want no drift", reason)
	}
}

func TestCheckDriftCases(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		setup   func(t *testing.T, dir string, doc *Document)
		mutate  func(t *testing.T, dir string)
		wantSub string
	}{
		{
			name:    "changed file content",
			setup:   func(t *testing.T, dir string, doc *Document) {},
			mutate:  func(t *testing.T, dir string) { seedEnv(t, dir, ".env", "APP=changed\n") },
			wantSub: "content changed",
		},
		{
			name:    "removed file",
			setup:   func(t *testing.T, dir string, doc *Document) {},
			mutate:  func(t *testing.T, dir string) { _ = os.Remove(filepath.Join(dir, ".env")) },
			wantSub: "no longer readable",
		},
		{
			name:  "new env file appears",
			setup: func(t *testing.T, dir string, doc *Document) {},
			mutate: func(t *testing.T, dir string) {
				seedEnv(t, dir, ".env.local", "APP=override\n")
			},
			wantSub: "not present at freeze time",
		},
		{
			name: "sample file is not provenance",
			setup: func(t *testing.T, dir string, doc *Document) {
				seedEnv(t, dir, ".env.sample", "APP=sample\n")
				doc.Sources = append(doc.Sources, SourceRecord{Path: ".env.sample", ContentHash: fileHash(t, filepath.Join(dir, ".env.sample"))})
			},
			mutate: func(t *testing.T, dir string) {
				seedEnv(t, dir, ".env.example", "APP=example\n")
			},
			wantSub: "", // no drift: samples/examples are never loaded
		},
		{
			name: "absent candidate appears",
			setup: func(t *testing.T, dir string, doc *Document) {
				doc.AbsentSourcePaths = []string{".env.local"}
			},
			mutate: func(t *testing.T, dir string) {
				seedEnv(t, dir, ".env.local", "APP=late\n")
			},
			wantSub: "absent at freeze time",
		},
		{
			name:  "empty recorded hash degrades to drift",
			setup: func(t *testing.T, dir string, doc *Document) { doc.Sources[0].ContentHash = "" },
			// No mutate: the degraded freeze must always re-resolve.
			wantSub: "no recorded content hash",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := seedEnv(t, t.TempDir(), ".env", "APP=v\n")
			doc := driftDoc(t, dir)
			tt.setup(t, dir, doc)
			if tt.mutate != nil {
				tt.mutate(t, dir)
			}
			drifted, reason := CheckDrift(doc, dir, "")
			if tt.wantSub == "" {
				if drifted {
					t.Errorf("CheckDrift = drifted (%q), want no drift", reason)
				}
				return
			}
			if !drifted || !strings.Contains(reason, tt.wantSub) {
				t.Errorf("CheckDrift = (%t, %q), want drift mentioning %q", drifted, reason, tt.wantSub)
			}
		})
	}
}

func TestCheckDriftEnvAndPath(t *testing.T) {
	t.Parallel()
	dir := seedEnv(t, t.TempDir(), ".env", "APP=v\n")

	t.Run("env fallback differs from the frozen env", func(t *testing.T) {
		doc := driftDoc(t, dir)
		doc.Settings.CurrentEnv = "prod"
		drifted, reason := CheckDrift(doc, dir, "dev")
		if !drifted || !strings.Contains(reason, "differs") {
			t.Errorf("CheckDrift = (%t, %q), want env-mismatch drift", drifted, reason)
		}
		doc.Settings.CurrentEnv = ""
		drifted, reason = CheckDrift(doc, dir, "dev")
		if !drifted || !strings.Contains(reason, "differs") {
			t.Errorf("CheckDrift(frozen env none) = (%t, %q), want drift", drifted, reason)
		}
	})

	t.Run("source outside the frozen base path", func(t *testing.T) {
		other := seedEnv(t, t.TempDir(), ".env", "APP=v\n")
		drifted, reason := CheckDrift(driftDoc(t, dir), other, "")
		if !drifted || !strings.Contains(reason, "frozen at") {
			t.Errorf("CheckDrift = (%t, %q), want base-path drift", drifted, reason)
		}
	})

	t.Run("missing source", func(t *testing.T) {
		drifted, reason := CheckDrift(driftDoc(t, dir), filepath.Join(dir, "nope"), "")
		if !drifted || !strings.Contains(reason, "does not exist") {
			t.Errorf("CheckDrift = (%t, %q), want missing-source drift", drifted, reason)
		}
	})

	t.Run("file source matching a file-frozen document", func(t *testing.T) {
		doc := &Document{
			BlobFormatVersion: BlobFormatVersion,
			BasePath:          toSlash(dir),
			Sources:           []SourceRecord{{Path: ".env", ContentHash: fileHash(t, filepath.Join(dir, ".env"))}},
			Frozen:            true,
		}
		if drifted, reason := CheckDrift(doc, filepath.Join(dir, ".env"), ""); drifted {
			t.Errorf("CheckDrift(file) = drifted (%q), want no drift", reason)
		}
		// A directory-frozen graph does not match a file source.
		dirDoc := driftDoc(t, dir)
		dirDoc.AbsentSourcePaths = []string{".env.local"}
		drifted, reason := CheckDrift(dirDoc, filepath.Join(dir, ".env"), "")
		if !drifted {
			t.Errorf("CheckDrift(file vs dir graph) = no drift, want drift")
		}
		_ = reason
	})
}

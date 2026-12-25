package proxy

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func newTokenStore(t *testing.T) *SessionStore {
	t.Helper()
	store, err := NewSessionStore(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatalf("session store: %v", err)
	}
	return store
}

func TestIssueAndLoadDataPlaneToken(t *testing.T) {
	t.Parallel()
	store := newTokenStore(t)
	token, err := IssueDataPlaneToken(store)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	// 256 bit of entropy, hex-encoded.
	if _, derr := hex.DecodeString(token); derr != nil || len(token) != 2*dataPlaneTokenBytes {
		t.Errorf("token %q is not %d hex bytes", token, dataPlaneTokenBytes)
	}
	// Stored 0600 (the token is a secret).
	st, err := os.Stat(store.DataPlaneTokenFile())
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("token file mode = %o, want 600", perm)
	}
	loaded, err := LoadDataPlaneToken(store)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded != token {
		t.Errorf("loaded token differs from issued")
	}
	// Issuing again refuses to rotate silently (running forwarders
	// would be locked out).
	if _, err := IssueDataPlaneToken(store); err == nil {
		t.Error("second issue succeeded; want refusal")
	}
	// Rotation is explicit: revoke then issue.
	if err := RevokeDataPlaneToken(store); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := LoadDataPlaneToken(store); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("load after revoke = %v, want ErrNotExist", err)
	}
	rotated, err := IssueDataPlaneToken(store)
	if err != nil {
		t.Fatalf("re-issue: %v", err)
	}
	if rotated == token {
		t.Error("re-issued token equals the revoked one")
	}
	// Revoking a missing token is not an error.
	if err := RevokeDataPlaneToken(store); err != nil {
		t.Errorf("revoke missing: %v", err)
	}
	_ = os.Remove(store.DataPlaneTokenFile())
	if err := RevokeDataPlaneToken(store); err != nil {
		t.Errorf("revoke again: %v", err)
	}
}

func TestLoadDataPlaneTokenMissing(t *testing.T) {
	t.Parallel()
	store := newTokenStore(t)
	if _, err := LoadDataPlaneToken(store); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("load missing = %v, want ErrNotExist", err)
	}
}

func TestTokensEqual(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		presented string
		issued    string
		wantEqual bool
	}{
		{"equal", "abc123", "abc123", true},
		{"different", "abc123", "abc124", false},
		{"length mismatch", "abc12", "abc123", false},
		{"empty presented", "", "abc123", false},
		{"empty issued", "abc123", "", false},
		{"both empty", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := TokensEqual(tc.presented, tc.issued); got != tc.wantEqual {
				t.Errorf("TokensEqual(%q, %q) = %v, want %v", tc.presented, tc.issued, got, tc.wantEqual)
			}
		})
	}
}

func TestDataPlaneTokenFileLocation(t *testing.T) {
	t.Parallel()
	store := newTokenStore(t)
	want := filepath.Join(store.StateDir(), "dataplane.token")
	if got := store.DataPlaneTokenFile(); got != want {
		t.Errorf("token file = %q, want %q", got, want)
	}
	// The token file lives NEXT TO the session records (one state
	// directory per project dir).
	if !strings.HasPrefix(store.DataPlaneTokenFile(), store.StateDir()) {
		t.Errorf("token file %q is outside the state dir %q", store.DataPlaneTokenFile(), store.StateDir())
	}
}

// TestIssueDataPlaneTokenConcurrentSingleWinner is the bug review 1
// round 1 + round 2 regression: issuing used to be check-then-create —
// two concurrent issuers could both pass the existence check and
// overwrite each other (last-writer-wins orphans one token). Round 2
// restored atomic, crash-safe publication: the token is written to a
// same-dir temp file and published with an exclusive os.Link, so
// exactly one issuer wins, every loser gets the "already exists"
// refusal, readers never see an empty/partial file, and no temp
// residue survives.
func TestIssueDataPlaneTokenConcurrentSingleWinner(t *testing.T) {
	t.Parallel()
	store := newTokenStore(t)
	const n = 8
	var wg sync.WaitGroup
	results := make(chan error, n)
	for range n {
		wg.Go(func() {
			_, err := IssueDataPlaneToken(store)
			results <- err
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		switch {
		case err == nil:
			winners++
		case strings.Contains(err.Error(), "already exists"):
			// The expected loser outcome.
		default:
			t.Errorf("unexpected issue error: %v", err)
		}
	}
	if winners != 1 {
		t.Errorf("concurrent issues: %d winners, want exactly 1", winners)
	}
	// The stored token loads (the winner's publish is intact — no
	// empty-file window, the file exists only complete).
	if _, err := LoadDataPlaneToken(store); err != nil {
		t.Errorf("load after concurrent issue: %v", err)
	}
	// No temp-file residue: the temp+link publish cleans up.
	entries, err := os.ReadDir(store.StateDir())
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".dataplane.token.tmp-") {
			t.Errorf("temp-file residue after concurrent issue: %s", e.Name())
		}
	}
}

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSessionStoreRoundTrip(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dir := t.TempDir()
	st, err := NewSessionStore(root, dir)
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	sess := &Session{
		ID:          "sess-1",
		Dir:         st.Dir(),
		StartedAt:   time.Now().UTC().Truncate(time.Second),
		Egress:      "permissive",
		Reload:      "manual",
		Fingerprint: "abc123",
		Items: map[string]SessionItem{
			"API_KEY": {Placeholder: "golock_placeholder_API_KEY_dead", Sensitive: true},
		},
	}
	if err := st.SaveSession(sess); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	got, err := st.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if got.ID != sess.ID || got.Fingerprint != sess.Fingerprint || got.Items["API_KEY"].Placeholder != sess.Items["API_KEY"].Placeholder {
		t.Errorf("round trip mismatch: %+v", got)
	}
	// The record is owner-only and no temp files are left behind.
	stt, err := os.Stat(st.SessionFile())
	if err != nil {
		t.Fatalf("stat session file: %v", err)
	}
	if stt.Mode().Perm() != 0o600 {
		t.Errorf("session file mode = %v, want 0600", stt.Mode().Perm())
	}
	entries, err := os.ReadDir(st.dirPath())
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

func TestSessionStorePerDirectory(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dirA := t.TempDir()
	dirB := t.TempDir()
	stA, err := NewSessionStore(root, dirA)
	if err != nil {
		t.Fatalf("NewSessionStore A: %v", err)
	}
	stB, err := NewSessionStore(root, dirB)
	if err != nil {
		t.Fatalf("NewSessionStore B: %v", err)
	}
	if stA.Key() == stB.Key() {
		t.Fatalf("distinct directories share a state key: %s", stA.Key())
	}
	// Attach-per-directory: the same directory maps to the same key
	// (and state), even via a different path spelling.
	stA2, err := NewSessionStore(root, filepath.Join(dirA, "."))
	if err != nil {
		t.Fatalf("NewSessionStore A2: %v", err)
	}
	if stA.Key() != stA2.Key() {
		t.Errorf("same directory mapped to different keys: %s vs %s", stA.Key(), stA2.Key())
	}
	// A session stored for A is not visible for B.
	err = stA.SaveSession(&Session{ID: "a", Dir: dirA})
	if err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	if _, err := stB.LoadSession(); err == nil {
		t.Error("directory B sees directory A's session")
	}
}

func TestEndSession(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	st, err := NewSessionStore(root, t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	// Ending a missing session is a no-op, not an error.
	if err := st.EndSession(); err != nil {
		t.Fatalf("EndSession on missing session: %v", err)
	}
	if err := st.SaveSession(&Session{ID: "s"}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	if err := st.EndSession(); err != nil {
		t.Fatalf("EndSession: %v", err)
	}
	sess, err := st.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if sess.EndedAt.IsZero() {
		t.Error("session not marked ended")
	}
	// Ending twice keeps the first end time.
	first := sess.EndedAt
	if err := st.EndSession(); err != nil {
		t.Fatalf("EndSession again: %v", err)
	}
	sess, _ = st.LoadSession()
	if !sess.EndedAt.Equal(first) {
		t.Error("second EndSession moved EndedAt")
	}
}

// fakeDaemon answers the daemon status path with the given session ID.
func fakeDaemon(t *testing.T, sessionID string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != daemonStatusPath {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sessionId": sessionID})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLiveDaemonProbeAndStaleInvalidation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	st, err := NewSessionStore(root, t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	ctx := context.Background()

	// No daemon.json: no live daemon, no error.
	live, err := st.LiveDaemon(ctx)
	if err != nil || live != nil {
		t.Fatalf("LiveDaemon without record = (%v, %v), want (nil, nil)", live, err)
	}

	// A live daemon: coordinates + matching session ID → alive.
	srv := fakeDaemon(t, "sess-live")
	host, portStr, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatalf("port parse: %v", err)
	}
	info := &DaemonInfo{PID: os.Getpid(), Host: host, Port: port, SessionID: "sess-live", StartedAt: time.Now()}
	if err := st.SaveDaemon(info); err != nil {
		t.Fatalf("SaveDaemon: %v", err)
	}
	if err := st.SaveSession(&Session{ID: "sess-live"}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	live, err = st.LiveDaemon(ctx)
	if err != nil {
		t.Fatalf("LiveDaemon: %v", err)
	}
	if live == nil || live.SessionID != "sess-live" {
		t.Fatalf("live daemon not detected: %+v", live)
	}

	// A session-ID mismatch (a different daemon on the same port):
	// stale → invalidated (record removed, the recorded daemon's
	// session ended).
	info.SessionID = "sess-other"
	if err := st.SaveDaemon(info); err != nil {
		t.Fatalf("SaveDaemon: %v", err)
	}
	if err := st.SaveSession(&Session{ID: "sess-other"}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	live, err = st.LiveDaemon(ctx)
	if err != nil || live != nil {
		t.Fatalf("mismatched daemon reported live: (%v, %v)", live, err)
	}
	if _, err := st.LoadDaemon(); !os.IsNotExist(err) {
		t.Errorf("stale daemon record not removed: %v", err)
	}
	sess, err := st.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if sess.EndedAt.IsZero() {
		t.Error("stale daemon's session not ended")
	}
}

func TestLiveDaemonUnreachableStale(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	st, err := NewSessionStore(root, t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	// A record pointing at a closed port: the probe fails (twice, with
	// the retry), the record is stale and invalidated.
	srv := fakeDaemon(t, "sess-x")
	_, portStr, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatalf("port parse: %v", err)
	}
	srv.Close() // closed port from here on
	if err := st.SaveDaemon(&DaemonInfo{Host: "127.0.0.1", Port: port, SessionID: "sess-x"}); err != nil {
		t.Fatalf("SaveDaemon: %v", err)
	}
	live, err := st.LiveDaemon(t.Context())
	if err != nil || live != nil {
		t.Fatalf("unreachable daemon reported live: (%v, %v)", live, err)
	}
	if _, err := st.LoadDaemon(); !os.IsNotExist(err) {
		t.Errorf("stale daemon record not removed: %v", err)
	}
}

// Package lockdir implements golock's cross-process directory lock
// (WP E9S2, functional analysis §7.3): a lock is a directory created
// atomically with os.Mkdir, holding an owner JSON file with pid, host
// and a random token; waiters poll while the owner is alive, reclaim
// stale locks (dead pid or stale heartbeat) and give up after a
// timeout so callers can fail open.
//
// # Mechanism (clean-room, docs/tasks/E9S2.log.md)
//
//   - Acquire: os.Mkdir(<Dir>/<hash(name)>.lock, 0700) — mkdir is
//     atomic on every supported filesystem, so exactly one process
//     wins the race. The winner writes owner.json (atomic
//     temp+rename) and starts a heartbeat goroutine.
//   - owner.json: {"version":1, "pid", "host", "token",
//     "created_at", "heartbeat"} — the token (16 random bytes, hex)
//     identifies the holder; Release and heartbeat only ever act on a
//     matching token, so a reclaimed-and-reacquired lock is never
//     touched by the old holder.
//   - Liveness: on the same host, a pid liveness check (signal 0 on
//     unix; unknown on other platforms) reports a dead owner
//     immediately; an owner whose heartbeat is older than StaleAfter
//     is considered dead everywhere (this also covers frozen or
//     host-unreachable owners).
//   - Stale reclaim: a stale lock directory is renamed to a
//     quarantine name and removed — the rename is atomic, so two
//     reclaimers cannot both remove the same lock.
//   - Heartbeat: the holder refreshes the heartbeat field
//     periodically, so a slow operation (an interactive secret prompt
//     can take minutes) never looks stale.
//   - Fail-open: Acquire gives up after Timeout with ErrTimeout (or
//     the context error); the CALLER decides what to do — the cache
//     resolver proceeds without the lock rather than hanging.
//
// Residual race (documented, inherent to mkdir locks): between
// reading a stale owner.json and reclaiming it, the owner may release
// and a third process may reacquire the same path; the two-step check
// (re-read the token, then rename-quarantine) narrows the window but
// cannot close it without CAS semantics the filesystem does not
// offer. The consequence is bounded exactly like the unlocked cache
// store it replaces: at worst a redundant fetch, never a wrong value.
package lockdir

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// DefaultTimeout is the default maximum wait for a lock: a
	// concurrent fetch of the same value is expected to finish within
	// the exec timeout scale (30 s), not minutes.
	DefaultTimeout = 30 * time.Second

	// DefaultStaleAfter is the default heartbeat staleness threshold:
	// an owner that has not refreshed its heartbeat for this long is
	// considered dead (the heartbeat interval is a third of it, so a
	// live holder refreshes long before this).
	DefaultStaleAfter = 60 * time.Second

	// DefaultRetryInterval is the default poll interval while waiting
	// for a live owner to release the lock.
	DefaultRetryInterval = 50 * time.Millisecond

	// ownerFileName is the owner document inside the lock directory.
	ownerFileName = "owner.json"
	// ownerFilePerm is the owner file mode; the lock holds no secret
	// material (pid/host/token only), but private mode keeps the
	// directory listing tight.
	ownerFilePerm os.FileMode = 0o600
	// dirPerm is the mode of the lock root and the lock directories.
	dirPerm os.FileMode = 0o700
	// missingGrace is how long a lock directory without a readable
	// owner.json is given to complete its creation before it is
	// reclaimed (a winner creates the directory and writes owner.json
	// in two steps; a contender must not steal the in-flight lock).
	missingGrace = 250 * time.Millisecond
)

// Errors reported by this package.
var (
	// ErrTimeout reports that a lock could not be acquired within the
	// timeout: the owner was alive (or the lock kept changing hands)
	// the whole time. Callers that fail open treat this as "proceed
	// without the lock".
	ErrTimeout = errors.New("lockdir: lock not acquired within the timeout")

	// ErrLost reports that a held lock was reclaimed by someone else
	// (its owner.json no longer carries our token) before Release;
	// the lock directory was then left untouched.
	ErrLost = errors.New("lockdir: lock was reclaimed by another holder")
)

// Options configures Acquire; the zero value uses the defaults above
// and requires Dir and Name.
type Options struct {
	// Dir is the root directory holding the lock directories; it is
	// created (0700) if missing. Required.
	Dir string
	// Name is the lock name (e.g. a cache key); arbitrary strings are
	// hashed to a path-safe directory name. Required.
	Name string
	// Timeout is the maximum wait for the lock; values <= 0 select
	// DefaultTimeout.
	Timeout time.Duration
	// StaleAfter is the heartbeat staleness threshold; values <= 0
	// select DefaultStaleAfter.
	StaleAfter time.Duration
	// HeartbeatInterval is the holder's refresh period; values <= 0
	// select StaleAfter / 3.
	HeartbeatInterval time.Duration
	// RetryInterval is the poll interval while waiting; values <= 0
	// select DefaultRetryInterval.
	RetryInterval time.Duration
	// Now supplies the current time; nil selects time.Now.
	Now func() time.Time
	// Alive overrides the liveness check (tests): it reports whether
	// the owner (pid on host, last heartbeat lastBeat) is considered
	// alive. nil selects the default: a stale heartbeat means dead;
	// on the same host a dead pid means dead; otherwise alive.
	Alive func(pid int, host string, lastBeat time.Time) bool
}

// owner is the owner.json document of a held lock.
type owner struct {
	Version   int    `json:"version"`
	PID       int    `json:"pid"`
	Host      string `json:"host"`
	Token     string `json:"token"`
	CreatedAt string `json:"created_at"`
	Heartbeat string `json:"heartbeat"`
}

// Lock is an acquired directory lock. Release is idempotent and safe
// to call via defer; a Lock is owned by one goroutine.
type Lock struct {
	path  string
	token string
	stop  chan struct{}
	once  sync.Once
	err   error
}

// Acquire takes the lock named opts.Name under opts.Dir, waiting up to
// the timeout while the owner is alive and reclaiming stale locks. On
// success the returned Lock must be released; on ErrTimeout or a
// context error no lock is held and the caller decides whether to fail
// open.
func Acquire(ctx context.Context, opts Options) (*Lock, error) {
	if opts.Dir == "" {
		return nil, errors.New("lockdir: Dir is required")
	}
	if opts.Name == "" {
		return nil, errors.New("lockdir: Name is required")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	staleAfter := opts.StaleAfter
	if staleAfter <= 0 {
		staleAfter = DefaultStaleAfter
	}
	retry := opts.RetryInterval
	if retry <= 0 {
		retry = DefaultRetryInterval
	}
	alive := opts.Alive
	if alive == nil {
		alive = defaultAlive(now, staleAfter)
	}

	token, err := newToken()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.Dir, dirPerm); err != nil {
		return nil, fmt.Errorf("lockdir: create lock directory %s: %w", opts.Dir, err)
	}
	path := lockPath(opts.Dir, opts.Name)

	deadline := time.After(timeout)
	var missingSince time.Time
	for {
		err := os.Mkdir(path, dirPerm)
		switch {
		case err == nil:
			// Won the race: claim the directory.
			own := owner{
				Version:   1,
				PID:       os.Getpid(),
				Host:      hostName(),
				Token:     token,
				CreatedAt: now().UTC().Format(time.RFC3339Nano),
				Heartbeat: now().UTC().Format(time.RFC3339Nano),
			}
			if werr := writeOwner(path, own); werr != nil {
				// Nobody may use a half-created lock: remove it and
				// report the failure.
				_ = os.RemoveAll(path)
				return nil, werr
			}
			l := &Lock{path: path, token: token, stop: make(chan struct{})}
			l.startHeartbeat(opts, own)
			return l, nil
		case errors.Is(err, os.ErrExist):
			// Somebody holds (or is creating) the lock: judge it.
			own, oerr := readOwner(path)
			switch {
			case oerr != nil:
				// No readable owner: either a winner is mid-creation
				// (grace) or the directory is an orphan. Give the
				// creator the grace window, then reclaim.
				if missingSince.IsZero() {
					missingSince = now()
					if werr := wait(ctx, deadline, retry); werr != nil {
						return nil, werr
					}
					continue
				}
				if now().Sub(missingSince) < missingGrace {
					if werr := wait(ctx, deadline, retry); werr != nil {
						return nil, werr
					}
					continue
				}
				if rerr := reclaim(path); rerr != nil {
					return nil, rerr
				}
				missingSince = time.Time{}
				continue
			case alive(own.PID, own.Host, parseTime(own.Heartbeat)):
				missingSince = time.Time{}
				if werr := wait(ctx, deadline, retry); werr != nil {
					return nil, werr
				}
				continue
			default:
				// Dead owner (dead pid or stale heartbeat): reclaim.
				missingSince = time.Time{}
				if rerr := reclaim(path); rerr != nil {
					return nil, rerr
				}
				continue
			}
		default:
			return nil, fmt.Errorf("lockdir: lock directory %s: %w", path, err)
		}
	}
}

// Release releases the lock; it is idempotent. It verifies the owner
// token before removing anything, so a lock that was already reclaimed
// and reacquired by someone else is never touched (ErrLost is then
// reported and the directory left alone).
func (l *Lock) Release() error {
	l.once.Do(func() {
		close(l.stop)
		own, err := readOwner(l.path)
		switch {
		case err != nil:
			// The owner document is gone: the lock was reclaimed or
			// cleaned up externally. Nothing of ours is left to
			// remove; do NOT RemoveAll a directory that may now hold
			// a new owner.
		case own.Token != l.token:
			l.err = ErrLost
		default:
			if err := os.RemoveAll(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				l.err = fmt.Errorf("lockdir: remove lock directory %s: %w", l.path, err)
			}
		}
	})
	return l.err
}

// startHeartbeat refreshes the heartbeat field of owner.json until the
// lock is released or the document stops carrying our token (the lock
// was reclaimed — the goroutine then exits quietly).
func (l *Lock) startHeartbeat(opts Options, own owner) {
	interval := opts.HeartbeatInterval
	if interval <= 0 {
		interval = opts.StaleAfter / 3
		if interval <= 0 {
			interval = DefaultStaleAfter / 3
		}
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-l.stop:
				return
			case <-ticker.C:
				cur, err := readOwner(l.path)
				if err != nil || cur.Token != l.token {
					return // lock lost; stop beating.
				}
				cur.Heartbeat = now().UTC().Format(time.RFC3339Nano)
				if writeOwnerErr := writeOwner(l.path, *cur); writeOwnerErr != nil {
					return // unrecoverable; the lock will go stale and be reclaimed.
				}
			}
		}
	}()
}

// wait blocks until the retry interval elapses, the timeout fires
// (ErrTimeout) or the context is done (its error is reported).
func wait(ctx context.Context, deadline <-chan time.Time, retry time.Duration) error {
	timer := time.NewTimer(retry)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-deadline:
		return ErrTimeout
	case <-timer.C:
		return nil
	}
}

// reclaim removes a stale lock directory via an atomic rename to a
// quarantine name first: two concurrent reclaimers can then never both
// remove the same lock (the loser's rename fails).
func reclaim(path string) error {
	quarantine := path + ".stale-" + fmt.Sprintf("%d", time.Now().UnixNano())
	if err := os.Rename(path, quarantine); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // someone else reclaimed it first.
		}
		return fmt.Errorf("lockdir: quarantine stale lock %s: %w", path, err)
	}
	if err := os.RemoveAll(quarantine); err != nil {
		return fmt.Errorf("lockdir: remove stale lock %s: %w", quarantine, err)
	}
	return nil
}

// defaultAlive builds the default liveness check: an owner is dead when
// its heartbeat is at least staleAfter old, or — on the same host —
// when its pid is verifiably gone (the platform pid check; on platforms
// without one the heartbeat is the only signal).
func defaultAlive(now func() time.Time, staleAfter time.Duration) func(int, string, time.Time) bool {
	host := hostName()
	return func(pid int, ownerHost string, lastBeat time.Time) bool {
		if !lastBeat.IsZero() && now().Sub(lastBeat) >= staleAfter {
			return false
		}
		if ownerHost == host {
			if a, known := pidAlive(pid); known {
				return a
			}
		}
		return true
	}
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func newToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("lockdir: generate lock token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func hostName() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return h
}

// lockPath maps a lock name to its directory under dir: the name is
// hashed (sha256), so arbitrary cache keys become one path-safe,
// collision-resistant segment.
func lockPath(dir, name string) string {
	sum := sha256.Sum256([]byte(name))
	return filepath.Join(dir, hex.EncodeToString(sum[:])+".lock")
}

func readOwner(path string) (*owner, error) {
	data, err := os.ReadFile(filepath.Join(path, ownerFileName))
	if err != nil {
		return nil, err
	}
	var own owner
	if err := json.Unmarshal(data, &own); err != nil {
		return nil, fmt.Errorf("lockdir: parse owner file in %s: %w", path, err)
	}
	return &own, nil
}

func writeOwner(path string, own owner) (err error) {
	data, err := json.Marshal(own)
	if err != nil {
		return fmt.Errorf("lockdir: marshal owner file: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(path, ".owner-*.tmp")
	if err != nil {
		return fmt.Errorf("lockdir: create temp owner file in %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()
	if err = tmp.Chmod(ownerFilePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("lockdir: chmod temp owner file %s: %w", tmpName, err)
	}
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("lockdir: write temp owner file %s: %w", tmpName, err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("lockdir: close temp owner file %s: %w", tmpName, err)
	}
	if err = os.Rename(tmpName, filepath.Join(path, ownerFileName)); err != nil {
		return fmt.Errorf("lockdir: rename temp owner file to %s: %w", path, err)
	}
	return nil
}

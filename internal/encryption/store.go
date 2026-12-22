package encryption

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// appConfigDirName is the golock config directory name under the XDG
// config home (D9: golock-flavored). golock never reads or writes the
// varlock legacy paths ("~/.varlock" etc.): per ADR 0002 (clean-room)
// and D8 the namespace is its own.
const appConfigDirName = "golock"

// keysDirName is the subdirectory of the config dir holding the key
// files ("<keyID>.json", mode 0600 per ADR 0005).
const keysDirName = "keys"

// keyFilePerm is the permission of key files (ADR 0005: 0600 — the
// file backend's protection is filesystem access control).
const keyFilePerm os.FileMode = 0o600

// ConfigDir returns the golock config directory:
//
//	$XDG_CONFIG_HOME/golock            if XDG_CONFIG_HOME is set to an
//	                                   absolute path
//	$HOME/.config/golock (fallback)    otherwise (XDG_CONFIG_HOME unset,
//	                                   empty or relative)
//
// The varlock legacy fallback ("~/.varlock", functional analysis §6.4)
// is deliberately NOT part of this chain (ADR 0002/D8, clean-room).
func ConfigDir() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, appConfigDirName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("encryption: resolve home dir for config fallback: %w", err)
	}
	return filepath.Join(home, ".config", appConfigDirName), nil
}

// Store persists key pairs as JSON files (mode 0600) below its keys
// directory, the file backend of ADR 0005. Keys live in
// <dir>/keys/<keyID>.json.
type Store struct {
	// dir is the config directory (ConfigDir or NewStoreAt override).
	dir string
}

// NewStore returns a Store at the user's golock config directory
// (see ConfigDir).
func NewStore() (*Store, error) {
	dir, err := ConfigDir()
	if err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

// NewStoreAt returns a Store rooted at dir (tests and --path-style
// overrides).
func NewStoreAt(dir string) *Store {
	return &Store{dir: dir}
}

// Dir returns the store's config directory.
func (s *Store) Dir() string { return s.dir }

// KeysDir returns the directory holding the key files.
func (s *Store) KeysDir() string { return filepath.Join(s.dir, keysDirName) }

// Path returns the key-file path of keyID, validating the id first.
func (s *Store) Path(keyID string) (string, error) {
	if !validKeyID(keyID) {
		return "", fmt.Errorf("encryption: invalid key id %q", keyID)
	}
	return filepath.Join(s.KeysDir(), keyID+".json"), nil
}

// Generate creates a new P-256 key pair (via GenerateKeyPair), stores
// it under keyID and returns it. An existing key file is never
// overwritten: deleting is explicit (Delete), so a stray generate-key
// cannot destroy the key that decrypts existing values.
func (s *Store) Generate(keyID string) (*KeyPair, error) {
	path, err := s.Path(keyID)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("encryption: key %q already exists at %s (delete it first to replace it)", keyID, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("encryption: stat key file %s: %w", path, err)
	}

	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	kp := &KeyPair{
		KeyID:     keyID,
		CreatedAt: time.Now().UTC(),
		Private:   priv,
		Public:    pub,
	}
	kf, err := kp.keyFile()
	if err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encryption: marshal key file: %w", err)
	}
	data = append(data, '\n')

	if err := os.MkdirAll(s.KeysDir(), 0o700); err != nil {
		return nil, fmt.Errorf("encryption: create keys directory %s: %w", s.KeysDir(), err)
	}
	if err := writeFile(path, data, keyFilePerm); err != nil {
		return nil, err
	}
	return kp, nil
}

// Load reads and validates the key file of keyID. A missing key
// yields ErrKeyNotFound.
func (s *Store) Load(keyID string) (*KeyPair, error) {
	path, err := s.Path(keyID)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s (looked in %s)", ErrKeyNotFound, keyID, path)
		}
		return nil, fmt.Errorf("encryption: read key file %s: %w", path, err)
	}
	var kf KeyFile
	if err := json.Unmarshal(data, &kf); err != nil {
		return nil, fmt.Errorf("encryption: parse key file %s: %w", path, err)
	}
	if kf.KeyID != keyID {
		return nil, fmt.Errorf("encryption: key file %s holds key id %q, want %q", path, kf.KeyID, keyID)
	}
	kp, err := kf.keyPair()
	if err != nil {
		return nil, fmt.Errorf("encryption: key file %s: %w", path, err)
	}
	return kp, nil
}

// KeyInfo is the summary of a stored key pair returned by List.
type KeyInfo struct {
	// KeyID is the id of the key pair.
	KeyID string
	// CreatedAt is the creation timestamp (UTC).
	CreatedAt time.Time
	// PublicHex is the hex-encoded uncompressed public key.
	PublicHex string
}

// List returns the stored key pairs sorted by key id. Key files that
// cannot be parsed are skipped (a corrupted file must not hide the
// other keys; delete-key removes the broken entry). If the keys
// directory does not exist yet, List returns no keys and no error.
func (s *Store) List() ([]KeyInfo, error) {
	entries, err := os.ReadDir(s.KeysDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("encryption: read keys directory %s: %w", s.KeysDir(), err)
	}
	var infos []KeyInfo
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		keyID := strings.TrimSuffix(name, ".json")
		data, err := os.ReadFile(filepath.Join(s.KeysDir(), name))
		if err != nil {
			continue
		}
		var kf KeyFile
		if json.Unmarshal(data, &kf) != nil {
			continue
		}
		kp, err := kf.keyPair()
		if err != nil {
			continue
		}
		if kp.KeyID != keyID {
			continue
		}
		infos = append(infos, KeyInfo{
			KeyID:     keyID,
			CreatedAt: kp.CreatedAt,
			PublicHex: kf.PublicKey,
		})
	}
	slices.SortFunc(infos, func(a, b KeyInfo) int {
		return strings.Compare(a.KeyID, b.KeyID)
	})
	return infos, nil
}

// Delete removes the key file of keyID. A missing key yields
// ErrKeyNotFound.
func (s *Store) Delete(keyID string) error {
	path, err := s.Path(keyID)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s (looked in %s)", ErrKeyNotFound, keyID, path)
		}
		return fmt.Errorf("encryption: delete key file %s: %w", path, err)
	}
	return nil
}

// writeFile writes data to path atomically (temp file in the same
// directory + rename) with the given mode, enforcing the mode even
// under a restrictive umask (os.OpenFile's perm is masked by umask).
// Any failure cleans up the temp file.
func writeFile(path string, data []byte, mode os.FileMode) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".golock-key-*.tmp")
	if err != nil {
		return fmt.Errorf("encryption: create temp key file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()
	// Enforce the mode regardless of umask (CreateTemp already uses
	// 0600; the explicit chmod also fixes a pre-existing umask edge on
	// some platforms).
	if err = tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("encryption: chmod temp key file %s: %w", tmpName, err)
	}
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("encryption: write temp key file %s: %w", tmpName, err)
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("encryption: sync temp key file %s: %w", tmpName, err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("encryption: close temp key file %s: %w", tmpName, err)
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("encryption: rename temp key file to %s: %w", path, err)
	}
	return nil
}

package session

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Store manages atomic, private persistence for a single VPN session profile
// along with a per-protocol "last-session" pointer file.
type Store struct {
	path    string
	last    string
	current []byte
	saved   bool
}

// Directory returns the per-protocol session directory under os.UserConfigDir.
func Directory(protocol string) (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "sconnect", "sessions", protocol), nil
}

// ProfilePath computes a deterministic profile file path from identity parts.
func ProfilePath(dir string, identityParts ...string) string {
	identity := strings.Join(identityParts, "\x00")
	id := sha256.Sum256([]byte(identity))
	return filepath.Join(dir, fmt.Sprintf("%x.json", id[:16]))
}

// Open prepares a Store at explicitPath (or fallbackPath if empty), loads any
// existing bytes, and verifies the destination directory is writable.
func Open(dir, explicitPath, fallbackPath string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := explicitPath
	if path == "" {
		path = fallbackPath
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	s := &Store{path: path, last: filepath.Join(dir, "last-session")}
	if path == s.last {
		return nil, errors.New("reserved session index path")
	}
	s.current, err = os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Check the destination is writable before creating a remote session.
	probe, err := os.CreateTemp(filepath.Dir(path), ".session-check-*")
	if err != nil {
		return nil, err
	}
	if err := errors.Join(probe.Close(), os.Remove(probe.Name())); err != nil {
		return nil, err
	}
	return s, nil
}

// Path returns the resolved session file path.
func (s *Store) Path() string { return s.path }

// Current returns the last loaded or saved session bytes.
func (s *Store) Current() []byte { return s.current }

// Saved reports whether Save has persisted data in this process.
func (s *Store) Saved() bool { return s.saved }

// Save atomically writes data to the session file and updates last-session on first save.
func (s *Store) Save(data []byte) error {
	if s.saved && bytes.Equal(data, s.current) {
		return nil
	}
	if err := WritePrivateFile(s.path, data, s.current, true); err != nil {
		return err
	}
	s.current = bytes.Clone(data)
	if !s.saved {
		s.saved = true
		if err := WritePrivateFile(s.last, []byte(s.path), nil, false); err != nil {
			return fmt.Errorf("session saved at %s but could not update last-session: %w", s.path, err)
		}
	}
	return nil
}

// LastSessionPath reads the last-session pointer from dir.
func LastSessionPath(dir, protocol string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "last-session"))
	if err != nil {
		return "", fmt.Errorf("cannot locate last %s session, specify -client-data-file: %w", protocol, err)
	}
	p := string(b)
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("invalid %s session path", protocol)
	}
	return p, nil
}

// WritePrivateFile atomically writes data to path via a temp file in the same
// directory. When checkOriginal is true, it fails if the file on disk no longer
// matches original.
func WritePrivateFile(path string, data, original []byte, checkOriginal bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".session-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	if err = errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	if checkOriginal {
		current, err := os.ReadFile(path)
		if err != nil && !(original == nil && errors.Is(err, os.ErrNotExist)) {
			return err
		}
		if (original == nil) != (current == nil) || !bytes.Equal(original, current) {
			return errors.New("client data changed concurrently")
		}
	}
	return os.Rename(f.Name(), path)
}

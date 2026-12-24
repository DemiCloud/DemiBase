// Package secret keeps small secrets, such as sign-in sessions, in a file
// encrypted with a key held by the operating system: DPAPI on Windows, the
// Secret Service on Linux, the login keychain on macOS. It never writes
// plaintext or a key file.
package secret

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/DemiCloud/DemiBase"
)

var (
	// ErrUnavailable means there is no usable keyring: none exists, it is
	// locked, or it did not answer in time. Keep secrets in memory only.
	ErrUnavailable = errors.New("secret: no usable keyring")
	// ErrUnreadable means the file cannot be decrypted: the key is gone, it
	// belongs to another user or machine, or the file is damaged.
	ErrUnreadable = errors.New("secret: stored secrets cannot be decrypted")
)

const defaultTimeout = 5 * time.Second

type sealer interface {
	seal(plain []byte) ([]byte, error)
	unseal(data []byte) ([]byte, error)
}

// Store is an encrypted file of named secrets. Its methods are safe for
// concurrent use; two processes writing one file can lose each other's changes.
type Store struct {
	mu     sync.Mutex
	path   string
	sealer sealer
}

// Open returns the store at path for the application appID, which names the key.
// The file is created by the first Set. Open does not ask for a prompt (macOS
// may show its own for a locked keychain), and it gives up after five seconds if
// ctx has no deadline.
func Open(ctx context.Context, appID, path string) (*Store, error) {
	if appID == "" || path == "" {
		return nil, errors.New("secret: appID and path are required")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultTimeout)
		defer cancel()
	}

	type result struct {
		s   sealer
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := newSealer(ctx, appID)
		done <- result{s, err}
	}()

	select {
	case r := <-done:
		if r.err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, r.err)
		}
		return &Store{path: path, sealer: r.s}, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
	}
}

// Get returns the secret stored under key and whether there is one.
func (s *Store) Get(key string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.load()
	if err != nil {
		return nil, false, err
	}
	v, ok := m[key]
	return v, ok, nil
}

// Set stores value under key. An unreadable file is replaced.
func (s *Store) Set(key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.load()
	if errors.Is(err, ErrUnreadable) {
		m = map[string][]byte{}
	} else if err != nil {
		return err
	}
	m[key] = value
	return s.save(m)
}

// Delete removes the secret under key. An unreadable file is removed whole, so
// that signing out always works.
func (s *Store) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.load()
	if errors.Is(err, ErrUnreadable) {
		return os.Remove(s.path)
	}
	if err != nil {
		return err
	}
	if _, ok := m[key]; !ok {
		return nil
	}
	delete(m, key)
	return s.save(m)
}

func (s *Store) load() (map[string][]byte, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string][]byte{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("secret: %w", err)
	}
	plain, err := s.sealer.unseal(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %w", s.path, ErrUnreadable, err)
	}
	var m map[string][]byte
	if err := json.Unmarshal(plain, &m); err != nil || m == nil {
		return nil, fmt.Errorf("%s: %w", s.path, ErrUnreadable)
	}
	return m, nil
}

func (s *Store) save(m map[string][]byte) error {
	plain, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	data, err := s.sealer.seal(plain)
	if err != nil {
		return fmt.Errorf("secret: encrypting: %w", err)
	}
	return demibase.WriteFile(s.path, data, 0o600)
}

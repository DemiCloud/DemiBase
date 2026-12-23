package secret

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// prefixSealer stands in for the OS key.
type prefixSealer string

func (p prefixSealer) seal(b []byte) ([]byte, error) { return append([]byte(p), b...), nil }

func (p prefixSealer) unseal(b []byte) ([]byte, error) {
	rest, ok := bytes.CutPrefix(b, []byte(p))
	if !ok {
		return nil, errors.New("wrong key")
	}
	return rest, nil
}

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "tokens")
	s := &Store{path: path, sealer: prefixSealer("k1:")}
	check := func(key, want string, found bool) {
		t.Helper()
		got, ok, err := s.Get(key)
		if err != nil || ok != found || string(got) != want {
			t.Errorf("Get(%q) = %q, %v, %v; want %q, %v", key, got, ok, err, want, found)
		}
	}

	check("a", "", false)
	if err := s.Delete("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("deleting a missing secret created the file")
	}
	for _, key := range []string{"a", "b"} {
		if err := s.Set(key, []byte("token-"+key)); err != nil {
			t.Fatal(err)
		}
	}
	check("a", "token-a", true)
	if err := s.Delete("a"); err != nil {
		t.Fatal(err)
	}
	check("a", "", false)
	check("b", "token-b", true)

	s.sealer = prefixSealer("k2:")
	if _, _, err := s.Get("b"); !errors.Is(err, ErrUnreadable) {
		t.Errorf("Get with another key: %v, want ErrUnreadable", err)
	}
	if err := s.Set("c", []byte("new")); err != nil {
		t.Fatal(err)
	}
	check("c", "new", true)
	check("b", "", false)

	s.sealer = prefixSealer("k3:")
	if err := s.Delete("c"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("unreadable file not removed: %v", err)
	}
}

func TestOpenNeedsNames(t *testing.T) {
	for _, args := range [][2]string{{"", "p"}, {"app", ""}} {
		if _, err := Open(context.Background(), args[0], args[1]); err == nil {
			t.Errorf("Open(%q, %q) succeeded", args[0], args[1])
		}
	}
}

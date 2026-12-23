package secret

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDPAPI(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "tokens")
	s, err := Open(ctx, "example/app", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("alice", []byte("token")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte("alice")) {
		t.Fatalf("file not encrypted: %v", err)
	}
	if got, ok, err := s.Get("alice"); !ok || string(got) != "token" || err != nil {
		t.Errorf("Get = %q, %v, %v", got, ok, err)
	}
	other, err := Open(ctx, "example/other", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := other.Get("alice"); !errors.Is(err, ErrUnreadable) {
		t.Errorf("another app: %v, want ErrUnreadable", err)
	}
}

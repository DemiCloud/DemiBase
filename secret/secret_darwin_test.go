package secret

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func deadline(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func run(t *testing.T, args ...string) {
	t.Helper()
	if _, complaint, err := security(deadline(t), "", args...); err != nil {
		t.Fatalf("security %s: %v: %s", args[0], err, complaint)
	}
}

func TestKeychainKey(t *testing.T) {
	keychain := filepath.Join(t.TempDir(), "test.keychain-db")
	run(t, "create-keychain", "-p", "test", keychain)
	t.Cleanup(func() { security(context.Background(), "", "delete-keychain", keychain) })

	// Names that need quoting on the command line.
	for _, appID := range []string{"example.app", `Alice's "app" \ two`} {
		keys := make([][]byte, 4)
		var wg sync.WaitGroup
		for i := range keys {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var err error
				if keys[i], err = loadKey(deadline(t), appID, keychain); err != nil {
					t.Errorf("loadKey(%q): %v", appID, err)
				}
			}()
		}
		wg.Wait()
		for _, key := range keys {
			if len(key) != keySize || !bytes.Equal(key, keys[0]) {
				t.Fatalf("loadKey(%q) keys differ or are short", appID)
			}
		}
	}
	if _, err := loadKey(deadline(t), "two\nlines", keychain); err == nil {
		t.Error("loadKey accepted a line break")
	}

	// A locked keychain is an error, not a new key.
	run(t, "lock-keychain", keychain)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := loadKey(ctx, "example.app", keychain); err == nil {
		t.Error("loadKey read a locked keychain")
	}
}

func TestOpenDefaultKeychain(t *testing.T) {
	appID := fmt.Sprintf("demibase-test-%d", os.Getpid())
	t.Cleanup(func() {
		security(context.Background(), "", "delete-generic-password", "-a", account, "-s", appID)
	})
	path := filepath.Join(t.TempDir(), "tokens")
	first, err := Open(deadline(t), appID, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Set("a", []byte("token")); err != nil {
		t.Fatal(err)
	}
	again, err := Open(deadline(t), appID, path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok, err := again.Get("a"); err != nil || !ok || string(got) != "token" {
		t.Errorf("Get = %q, %v, %v", got, ok, err)
	}
}

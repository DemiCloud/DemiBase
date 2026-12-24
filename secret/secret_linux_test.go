package secret

import (
	"bytes"
	"context"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// fakeService is a Secret Service with one collection and at most one item,
// exported on the real session bus under a private name.
// The bus calls its methods on their own goroutines, so mu guards the fields.
type fakeService struct {
	mu         sync.Mutex
	locked     bool
	value      []byte
	attributes map[string]string
}

const (
	fakeCollection = dbus.ObjectPath("/org/freedesktop/secrets/collection/test")
	fakeItem       = fakeCollection + "/1"
)

func (f *fakeService) OpenSession(string, dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	return dbus.MakeVariant(""), "/org/freedesktop/secrets/session/1", nil
}

func (f *fakeService) SearchItems(a map[string]string) (open, locked []dbus.ObjectPath, e *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.value == nil || !maps.Equal(a, f.attributes) {
		return nil, nil, nil
	}
	if f.locked {
		return nil, []dbus.ObjectPath{fakeItem}, nil
	}
	return []dbus.ObjectPath{fakeItem}, nil, nil
}

func (f *fakeService) Unlock(o []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.locked {
		return nil, "/org/freedesktop/secrets/prompt/1", nil
	}
	return o, noObject, nil
}

func (f *fakeService) ReadAlias(string) (dbus.ObjectPath, *dbus.Error) { return fakeCollection, nil }

func (f *fakeService) CreateItem(p map[string]dbus.Variant, s dbusSecret, _ bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.value = s.Value
	if err := p[serviceAPI+"Item.Attributes"].Store(&f.attributes); err != nil {
		return noObject, noObject, dbus.MakeFailedError(err)
	}
	return fakeItem, noObject, nil
}

func (f *fakeService) GetSecret(session dbus.ObjectPath) (dbusSecret, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return dbusSecret{Session: session, Parameters: []byte{}, Value: f.value}, nil
}

func TestLoadKey(t *testing.T) {
	address, err := busAddress()
	if err != nil {
		t.Skip(err)
	}
	server, err := dbus.Connect(address)
	if err != nil {
		t.Skip(err)
	}
	defer server.Close()
	client, err := dbus.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	fake := &fakeService{}
	for path, iface := range map[dbus.ObjectPath]string{servicePath: "Service", fakeCollection: "Collection", fakeItem: "Item"} {
		if err := server.Export(fake, path, serviceAPI+iface); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	load := func() ([]byte, error) { return loadKey(ctx, client, server.Names()[0], "example/app") }

	first, err := load()
	if err != nil || len(first) != keySize {
		t.Fatalf("new key: %d bytes, %v", len(first), err)
	}
	second, err := load()
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("key not reused: %v", err)
	}
	fake.mu.Lock()
	fake.locked = true
	fake.mu.Unlock()
	if _, err := load(); err == nil {
		t.Error("locked item: no error")
	}
	fake.mu.Lock()
	fake.value = nil
	fake.mu.Unlock()
	if _, err := load(); err == nil {
		t.Error("locked collection: no error")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.value != nil {
		t.Error("stored a key in a locked collection")
	}
}

func TestGCM(t *testing.T) {
	key := make([]byte, keySize)
	a, err := newGCM(key, "a")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newGCM(key, "b")
	data, _ := a.seal([]byte("token"))
	if bytes.Contains(data, []byte("token")) {
		t.Error("plaintext in output")
	}
	if got, err := a.unseal(data); err != nil || string(got) != "token" {
		t.Errorf("unseal = %q, %v", got, err)
	}
	if _, err := b.unseal(data); err == nil {
		t.Error("another app's data opened")
	}
}

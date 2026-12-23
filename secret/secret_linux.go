package secret

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/godbus/dbus/v5"
)

const (
	serviceName = "org.freedesktop.secrets"
	servicePath = dbus.ObjectPath("/org/freedesktop/secrets")
	serviceAPI  = "org.freedesktop.Secret."
	noObject    = dbus.ObjectPath("/")
	keySize     = 32
)

// dbusSecret is the Secret Service's (oayays) structure.
type dbusSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

func newSealer(ctx context.Context, appID string) (sealer, error) {
	address, err := busAddress()
	if err != nil {
		return nil, err
	}
	conn, err := dbus.Connect(address, dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	key, err := loadKey(ctx, conn, serviceName, appID)
	if err != nil {
		return nil, err
	}
	return newGCM(key, appID)
}

// busAddress finds the session bus without starting one.
func busAddress() (string, error) {
	if a := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); a != "" {
		return a, nil
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		socket := filepath.Join(dir, "bus")
		if _, err := os.Stat(socket); err == nil {
			return "unix:path=" + socket, nil
		}
	}
	return "", errors.New("no D-Bus session bus")
}

// loadKey returns appID's key from the Secret Service named dest, creating it on
// first use. It never starts a prompt.
func loadKey(ctx context.Context, conn *dbus.Conn, dest, appID string) ([]byte, error) {
	service := conn.Object(dest, servicePath)
	call := func(o dbus.BusObject, method string, args ...any) *dbus.Call {
		return o.CallWithContext(ctx, serviceAPI+method, 0, args...)
	}
	// unlock succeeds only if no prompt is needed.
	unlock := func(objects []dbus.ObjectPath) error {
		var done []dbus.ObjectPath
		var prompt dbus.ObjectPath
		if err := call(service, "Service.Unlock", objects).Store(&done, &prompt); err != nil {
			return err
		}
		if len(done) == 0 {
			return errors.New("keyring is locked")
		}
		return nil
	}

	var output dbus.Variant
	var session dbus.ObjectPath
	// "plain" sends the key unencrypted over the user's own session bus.
	if err := call(service, "Service.OpenSession", "plain", dbus.MakeVariant("")).Store(&output, &session); err != nil {
		return nil, err
	}

	attributes := map[string]string{"application": appID, "purpose": "demibase-secret-key"}
	// find returns the key, or nil if there is none yet.
	find := func() ([]byte, error) {
		var open, locked []dbus.ObjectPath
		if err := call(service, "Service.SearchItems", attributes).Store(&open, &locked); err != nil {
			return nil, err
		}
		if len(open) == 0 {
			if len(locked) == 0 {
				return nil, nil
			}
			if err := unlock(locked); err != nil {
				return nil, err
			}
			open = locked
		}
		// Processes racing to create the key all settle on the same item.
		var s dbusSecret
		if err := call(conn.Object(dest, slices.Min(open)), "Item.GetSecret", session).Store(&s); err != nil {
			return nil, err
		}
		if len(s.Value) != keySize {
			return nil, fmt.Errorf("stored key has %d bytes, want %d", len(s.Value), keySize)
		}
		return s.Value, nil
	}

	if key, err := find(); key != nil || err != nil {
		return key, err
	}

	var collection dbus.ObjectPath
	if err := call(service, "Service.ReadAlias", "default").Store(&collection); err != nil {
		return nil, err
	}
	if collection == noObject {
		return nil, errors.New("no default keyring")
	}
	if err := unlock([]dbus.ObjectPath{collection}); err != nil {
		return nil, err
	}
	key := make([]byte, keySize)
	rand.Read(key)
	properties := map[string]dbus.Variant{
		serviceAPI + "Item.Label":      dbus.MakeVariant(appID + " encryption key"),
		serviceAPI + "Item.Attributes": dbus.MakeVariant(attributes),
	}
	var item, prompt dbus.ObjectPath
	value := dbusSecret{Session: session, Parameters: []byte{}, Value: key, ContentType: "application/octet-stream"}
	if err := call(conn.Object(dest, collection), "Collection.CreateItem", properties, value, false).Store(&item, &prompt); err != nil {
		return nil, err
	}
	if prompt != noObject {
		return nil, errors.New("keyring wants a prompt to store the key")
	}
	key, err := find()
	if key == nil && err == nil {
		err = errors.New("keyring did not keep the key")
	}
	return key, err
}

// gcm is AES-256-GCM with a random nonce before the ciphertext.
type gcm struct {
	aead  cipher.AEAD
	appID []byte
}

func newGCM(key []byte, appID string) (sealer, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return gcm{aead, []byte(appID)}, nil
}

func (g gcm) seal(plain []byte) ([]byte, error) {
	return g.aead.Seal(nil, nil, plain, g.appID), nil
}

func (g gcm) unseal(data []byte) ([]byte, error) {
	return g.aead.Open(nil, nil, data, g.appID)
}

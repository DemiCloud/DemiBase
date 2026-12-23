package webauthn

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestCBOR(t *testing.T) {
	// Examples from RFC 8949, appendix A.
	tests := []struct {
		in   any
		want string
	}{
		{0, "00"}, {24, "1818"}, {1000, "1903e8"}, {-25, "3818"}, {true, "f5"},
		{[]byte{1, 2, 3, 4}, "4401020304"}, {"IETF", "6449455446"},
		{[]any{1, 2}, "820102"}, {cmap{{1, 2}, {3, 4}}, "a201020304"},
	}
	for _, tc := range tests {
		if got := hex.EncodeToString(appendCBOR(nil, tc.in)); got != tc.want {
			t.Errorf("encode %v = %s, want %s", tc.in, got, tc.want)
		}
	}
	got, rest, err := decodeCBOR(appendCBOR(nil, cmap{{1, []any{-7, "a", false}}, {"b", []byte{9}}}), 0)
	want := map[any]any{int64(1): []any{int64(-7), "a", false}, "b": []byte{9}}
	if err != nil || len(rest) != 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("decode = %#v, %v", got, err)
	}
	for _, bad := range []string{"", "18", "5affffffff", "9bffffffffffffffff", "a18001", "818181818181818181818100"} {
		b, _ := hex.DecodeString(bad)
		if _, _, err := decodeCBOR(b, 0); err == nil {
			t.Errorf("decode %q accepted", bad)
		}
	}
}

// fakeKey answers as a security key would.
type fakeKey struct {
	pin        string
	cred       []byte
	protocol   int
	maxList    int
	fingerUV   bool
	hang       bool // never answers a sign request until canceled
	retries    int
	agreement  *ecdh.PrivateKey
	token      []byte
	in         []byte
	size       int
	cmd        byte
	out        chan []byte
	closed     chan struct{}
	close      sync.Once
	signParams map[any]any
}

func newFakeKey(protocol int, pin string) *fakeKey {
	return &fakeKey{
		pin: pin, cred: []byte("cred-1"), protocol: protocol, retries: 8,
		token: bytes.Repeat([]byte{7}, 32), out: make(chan []byte, 64), closed: make(chan struct{}),
	}
}

func (f *fakeKey) Read(b []byte) (int, error) {
	select {
	case r := <-f.out:
		return copy(b, r), nil
	case <-f.closed:
		return 0, os.ErrClosed
	}
}

func (f *fakeKey) Close() error {
	f.close.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeKey) Write(b []byte) (int, error) {
	r := b[1:]
	cid := binary.BigEndian.Uint32(r)
	if r[4]&0x80 != 0 {
		f.cmd, f.size = r[4], int(binary.BigEndian.Uint16(r[5:]))
		f.in = append([]byte(nil), r[7:]...)
	} else {
		f.in = append(f.in, r[5:]...)
	}
	if len(f.in) >= f.size {
		f.handle(cid, f.cmd, f.in[:f.size])
	}
	return len(b), nil
}

func (f *fakeKey) reply(cid uint32, cmd byte, data []byte) {
	frame := make([]byte, reportSize)
	binary.BigEndian.PutUint32(frame, cid)
	frame[4] = cmd
	binary.BigEndian.PutUint16(frame[5:], uint16(len(data)))
	data = data[copy(frame[7:], data):]
	f.out <- frame
	for seq := byte(0); len(data) > 0; seq++ {
		frame = make([]byte, reportSize)
		binary.BigEndian.PutUint32(frame, cid)
		frame[4] = seq
		data = data[copy(frame[5:], data):]
		f.out <- frame
	}
}

func (f *fakeKey) handle(cid uint32, cmd byte, data []byte) {
	switch cmd {
	case hidInit:
		r := append(append([]byte(nil), data...), 0, 0, 0, 1, 2, 0, 0, 0, capabilityCBOR)
		f.reply(cid, hidInit, r)
	case hidCancel:
		f.reply(cid, hidCBOR, []byte{byte(errKeepaliveCancel)})
	case hidCBOR:
		var params map[any]any
		if len(data) > 1 {
			v, _, err := decodeCBOR(data[1:], 0)
			if err != nil {
				panic(err)
			}
			params = v.(map[any]any)
		}
		status, r := f.command(cid, data[0], params)
		switch {
		case status == 0xff: // no answer yet
		case status != 0:
			f.reply(cid, hidCBOR, []byte{byte(status)})
		default:
			f.reply(cid, hidCBOR, appendCBOR([]byte{0}, r))
		}
	}
}

func (f *fakeKey) command(cid uint32, cmd byte, p map[any]any) (ctapError, cmap) {
	switch cmd {
	case cmdGetInfo:
		options := cmap{{"clientPin", f.pin != ""}}
		if f.fingerUV {
			options = append(cmap{{"uv", true}}, options...)
		}
		return 0, cmap{{4, options}, {6, []any{f.protocol}}, {7, f.maxList}}
	case cmdClientPIN:
		switch p[int64(2)] {
		case int64(pinGetRetries):
			return 0, cmap{{3, f.retries}}
		case int64(pinGetKeyAgreement):
			f.agreement, _ = ecdh.P256().GenerateKey(rand.Reader)
			return 0, cmap{{1, cosePublicKey(f.agreement.PublicKey())}}
		}
		peer := p[int64(3)].(map[any]any)
		pub, err := ecdh.P256().NewPublicKey(slices.Concat([]byte{4}, peer[int64(-2)].([]byte), peer[int64(-3)].([]byte)))
		if err != nil {
			panic(err)
		}
		z, _ := f.agreement.ECDH(pub)
		_, secret, _ := derive(f.protocol, z)
		got, err := crypt(f.protocol, secret, p[int64(6)].([]byte), true)
		want := sha256.Sum256([]byte(f.pin))
		if err != nil || !bytes.Equal(got, want[:16]) {
			f.retries--
			return errPINInvalid, nil
		}
		sealed, _ := crypt(f.protocol, secret, f.token, false)
		return 0, cmap{{2, sealed}}
	}
	// getAssertion
	found := p[int64(3)] == nil
	list, _ := p[int64(3)].([]any)
	for _, c := range list {
		found = found || bytes.Equal(c.(map[any]any)["id"].([]byte), f.cred)
	}
	if !found {
		return errNoCredentials, nil
	}
	options, _ := p[int64(5)].(map[any]any)
	silent := options["up"] == false
	if !silent {
		f.signParams = p
		keepalive := make([]byte, reportSize)
		binary.BigEndian.PutUint32(keepalive, cid)
		copy(keepalive[4:], []byte{hidKeepalive, 0, 1, needsTouch})
		f.out <- keepalive
		if f.hang {
			return 0xff, nil
		}
	}
	flags := byte(1)
	if param, ok := p[int64(6)].([]byte); ok {
		if !bytes.Equal(param, authenticate(f.protocol, f.token, p[int64(2)].([]byte))) {
			return 0x33, nil
		}
		flags |= 4
	}
	// Long enough to need several frames.
	return 0, cmap{
		{1, cmap{{"id", f.cred}, {"type", "public-key"}}},
		{2, append(bytes.Repeat([]byte{1}, 200), flags)},
		{3, []byte("signature")},
		{4, cmap{{"id", []byte("alice")}}},
	}
}

func testRequest(verification string, ids ...string) request {
	req := request{rpID: "example.com", clientData: []byte("{}"), verification: verification, timeout: 5 * time.Second}
	for _, id := range ids {
		req.allow = append(req.allow, credential{id: []byte(id)})
	}
	return req
}

// pins answers each PIN prompt with the next of the given PINs.
func pins(list ...string) func(context.Context, int) (string, error) {
	return func(context.Context, int) (string, error) {
		if len(list) == 0 {
			return "", ErrCanceled
		}
		p := list[0]
		list = list[1:]
		return p, nil
	}
}

func TestSignWithPIN(t *testing.T) {
	for _, protocol := range []int{1, 2} {
		k := newFakeKey(protocol, "1234")
		touched := 0
		res, err := ctapAssert(context.Background(), []io.ReadWriteCloser{k}, testRequest("required", "cred-1"),
			Prompts{PIN: pins("0000", "1234"), Touch: func() { touched++ }})
		if err != nil {
			t.Fatalf("protocol %d: %v", protocol, err)
		}
		if string(res.id) != "cred-1" || string(res.signature) != "signature" || string(res.userHandle) != "alice" {
			t.Errorf("protocol %d: got %+v", protocol, res)
		}
		if len(res.authData) != 201 || res.authData[200] != 5 || k.retries != 7 || touched != 1 {
			t.Errorf("protocol %d: authData %d bytes, retries %d, touched %d", protocol, len(res.authData), k.retries, touched)
		}
	}
}

func TestSignVerification(t *testing.T) {
	tests := []struct {
		name, verification, pin string
		ask                     func(context.Context, int) (string, error)
		finger                  bool
		want                    error
	}{
		{"discouraged asks nothing", "discouraged", "1234", pins(), false, nil},
		{"preferred without prompt", "preferred", "1234", nil, false, nil},
		{"preferred without PIN", "preferred", "", pins(), false, nil},
		{"fingerprint", "required", "", nil, true, nil},
		{"required without prompt", "required", "1234", nil, false, ErrPINRequired},
		{"required without PIN", "required", "", pins(), false, ErrNoPIN},
		{"user gives up", "required", "1234", pins("0000"), false, ErrCanceled},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			k := newFakeKey(2, tc.pin)
			k.fingerUV = tc.finger
			_, err := ctapAssert(context.Background(), []io.ReadWriteCloser{k},
				testRequest(tc.verification, "cred-1"), Prompts{PIN: tc.ask})
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSignBlockedPIN(t *testing.T) {
	k := newFakeKey(2, "1234")
	k.retries = 1
	_, err := ctapAssert(context.Background(), []io.ReadWriteCloser{k}, testRequest("required", "cred-1"),
		Prompts{PIN: pins("0000", "1234")})
	if !errors.Is(err, ErrPINBlocked) {
		t.Errorf("err = %v", err)
	}
}

func TestChooseKey(t *testing.T) {
	other := newFakeKey(2, "")
	other.cred = []byte("cred-2")
	mine := newFakeKey(2, "")
	res, err := ctapAssert(context.Background(), []io.ReadWriteCloser{other, mine},
		testRequest("discouraged", "gone", "cred-1"), Prompts{})
	if err != nil || string(res.id) != "cred-1" || other.signParams != nil {
		t.Errorf("got %q, %v", res.id, err)
	}
	// The key takes one credential at a time, so only the one it holds is sent.
	if list := mine.signParams[int64(3)].([]any); len(list) != 1 {
		t.Errorf("sent %d credentials", len(list))
	}

	tests := []struct {
		name string
		keys []io.ReadWriteCloser
		req  request
		want error
	}{
		{"no key", nil, testRequest("discouraged", "cred-1"), ErrNoKey},
		{"wrong key", []io.ReadWriteCloser{newFakeKey(2, "")}, testRequest("discouraged", "gone"), ErrNoCredential},
		{"two keys, any passkey", []io.ReadWriteCloser{newFakeKey(2, ""), newFakeKey(2, "")}, testRequest("discouraged"), ErrManyKeys},
		// A key with a PIN may be hiding the credential, so it is not known to be missing.
		{"two keys, maybe hidden", []io.ReadWriteCloser{newFakeKey(2, ""), newFakeKey(2, "1234")}, testRequest("discouraged", "gone"), ErrManyKeys},
	}
	for _, tc := range tests {
		if _, err := ctapAssert(context.Background(), tc.keys, tc.req, Prompts{}); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

// deadKey takes what is written and never answers.
type deadKey struct{ *fakeKey }

func (deadKey) Write(b []byte) (int, error) { return len(b), nil }

func TestSkipDeadKey(t *testing.T) {
	devices := []io.ReadWriteCloser{deadKey{newFakeKey(2, "")}, newFakeKey(2, "")}
	if _, err := ctapAssert(context.Background(), devices, testRequest("discouraged", "cred-1"), Prompts{}); err != nil {
		t.Error(err)
	}
}

func TestSignCancel(t *testing.T) {
	k := newFakeKey(2, "")
	k.hang = true
	ctx, cancel := context.WithCancel(context.Background())
	_, err := ctapAssert(ctx, []io.ReadWriteCloser{k}, testRequest("discouraged", "cred-1"), Prompts{Touch: cancel})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestFidoDevices(t *testing.T) {
	class := t.TempDir()
	for name, desc := range map[string][]byte{
		"hidraw0": {0x05, 0x01, 0x09, 0x06},
		"hidraw1": {0x06, 0xd0, 0xf1, 0x09, 0x01},
	} {
		dir := filepath.Join(class, name, "device")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "report_descriptor"), desc, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := fidoDevices(class); !slices.Equal(got, []string{"hidraw1"}) {
		t.Errorf("got %v", got)
	}
}

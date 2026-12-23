package webauthn

// CTAPHID and CTAP2, as far as signing in needs them:
// https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	reportSize = 64
	broadcast  = 0xffffffff

	hidInit      = 0x80 | 0x06
	hidCBOR      = 0x80 | 0x10
	hidCancel    = 0x80 | 0x11
	hidKeepalive = 0x80 | 0x3b
	hidError     = 0x80 | 0x3f

	capabilityCBOR = 0x04
	needsTouch     = 2

	// openTimeout is how long a device has to answer before it is skipped.
	openTimeout = time.Second

	cmdGetAssertion = 0x02
	cmdGetInfo      = 0x04
	cmdClientPIN    = 0x06

	pinGetRetries      = 1
	pinGetKeyAgreement = 2
	pinGetToken        = 5
)

// ctapError is a CTAP2 status code.
type ctapError byte

const (
	errOperationDenied   ctapError = 0x27
	errKeepaliveCancel   ctapError = 0x2d
	errNoCredentials     ctapError = 0x2e
	errUserActionTimeout ctapError = 0x2f
	errPINInvalid        ctapError = 0x31
	errPINBlocked        ctapError = 0x32
	errPINAuthBlocked    ctapError = 0x34
	errPUATRequired      ctapError = 0x36
	errActionTimeout     ctapError = 0x3a
	errUVBlocked         ctapError = 0x3c
	errUVInvalid         ctapError = 0x3f
)

func (e ctapError) Error() string {
	return fmt.Sprintf("webauthn: security key error 0x%02X", byte(e))
}

// key is an open channel to one security key.
type key struct {
	rw    io.ReadWriteCloser
	cid   uint32
	write sync.Mutex // Cancel is sent while a command is waiting
	info  map[any]any
	touch func()
}

func (k *key) send(cmd byte, data []byte) error {
	k.write.Lock()
	defer k.write.Unlock()
	// The first byte is the report number, which these devices do not use.
	frame := make([]byte, 1+reportSize)
	binary.BigEndian.PutUint32(frame[1:], k.cid)
	frame[5] = cmd
	binary.BigEndian.PutUint16(frame[6:], uint16(len(data)))
	data = data[copy(frame[8:], data):]
	for seq := byte(0); ; seq++ {
		if _, err := k.rw.Write(frame); err != nil {
			return fmt.Errorf("webauthn: security key: %w", err)
		}
		if len(data) == 0 {
			return nil
		}
		clear(frame[5:])
		frame[5] = seq
		data = data[copy(frame[6:], data):]
	}
}

// frame returns the next report on this channel.
func (k *key) frame() ([]byte, error) {
	for {
		b := make([]byte, reportSize)
		n, err := k.rw.Read(b)
		if err != nil {
			return nil, fmt.Errorf("webauthn: security key: %w", err)
		}
		if n == reportSize && binary.BigEndian.Uint32(b) == k.cid {
			return b, nil
		}
	}
}

// receive returns the payload of the reply to cmd.
func (k *key) receive(cmd byte) ([]byte, error) {
	asked := false
	for {
		f, err := k.frame()
		if err != nil {
			return nil, err
		}
		switch f[4] {
		case hidKeepalive:
			if f[7] == needsTouch && !asked && k.touch != nil {
				asked = true
				k.touch()
			}
		case hidError:
			return nil, fmt.Errorf("webauthn: security key transport error 0x%02X", f[7])
		case cmd:
			size := int(binary.BigEndian.Uint16(f[5:]))
			data := append([]byte(nil), f[7:]...)
			for seq := byte(0); len(data) < size; seq++ {
				if f, err = k.frame(); err != nil {
					return nil, err
				}
				if f[4] != seq {
					return nil, errors.New("webauthn: security key replied out of order")
				}
				data = append(data, f[5:]...)
			}
			return data[:size], nil
		}
	}
}

// init opens a channel. It reports whether the key speaks CTAP2.
func (k *key) init() (bool, error) {
	nonce := make([]byte, 8)
	rand.Read(nonce)
	k.cid = broadcast
	if err := k.send(hidInit, nonce); err != nil {
		return false, err
	}
	for {
		r, err := k.receive(hidInit)
		if err != nil {
			return false, err
		}
		// Other programs' replies also arrive on the broadcast channel.
		if len(r) >= 17 && bytes.Equal(r[:8], nonce) {
			k.cid = binary.BigEndian.Uint32(r[8:])
			return r[16]&capabilityCBOR != 0, nil
		}
	}
}

// call runs one CTAP2 command.
func (k *key) call(cmd byte, params cmap) (map[any]any, error) {
	req := []byte{cmd}
	if params != nil {
		req = appendCBOR(req, params)
	}
	if err := k.send(hidCBOR, req); err != nil {
		return nil, err
	}
	r, err := k.receive(hidCBOR)
	if err != nil {
		return nil, err
	}
	if len(r) == 0 {
		return nil, errCBOR
	}
	if r[0] != 0 {
		return nil, ctapError(r[0])
	}
	if len(r) == 1 {
		return map[any]any{}, nil
	}
	v, _, err := decodeCBOR(r[1:], 0)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[any]any)
	if !ok {
		return nil, errCBOR
	}
	return m, nil
}

func (k *key) option(name string) bool {
	m, _ := k.info[int64(4)].(map[any]any)
	v, _ := m[name].(bool)
	return v
}

// pinProtocol returns the newest PIN protocol both sides know.
func (k *key) pinProtocol() int {
	list, _ := k.info[int64(6)].([]any)
	for _, v := range list {
		if v == int64(2) {
			return 2
		}
	}
	return 1
}

func descriptor(id []byte) cmap {
	return cmap{{"id", id}, {"type", "public-key"}}
}

// find returns the first allowed credential the key holds, without asking the
// user for anything. Keys may hide some credentials until the PIN is given.
func (k *key) find(rpID string, allow []credential) (*credential, error) {
	hash := make([]byte, sha256.Size)
	for i := range allow {
		_, err := k.call(cmdGetAssertion, cmap{
			{1, rpID}, {2, hash}, {3, []any{descriptor(allow[i].id)}}, {5, cmap{{"up", false}}},
		})
		switch {
		case err == nil:
			return &allow[i], nil
		case !errors.As(err, new(ctapError)):
			return nil, err
		}
	}
	return nil, nil
}

// pinKeys are the secrets agreed with the key for one PIN exchange.
type pinKeys struct {
	protocol  int
	mac, aes  []byte
	publicKey cmap // ours, to send
}

func derive(protocol int, z []byte) (mac, enc []byte, err error) {
	if protocol == 1 {
		s := sha256.Sum256(z)
		return s[:], s[:], nil
	}
	salt := make([]byte, 32)
	if mac, err = hkdf.Key(sha256.New, z, salt, "CTAP2 HMAC key", 32); err != nil {
		return nil, nil, err
	}
	enc, err = hkdf.Key(sha256.New, z, salt, "CTAP2 AES key", 32)
	return mac, enc, err
}

func cosePublicKey(p *ecdh.PublicKey) cmap {
	b := p.Bytes() // 0x04, x, y
	return cmap{{1, 2}, {3, -25}, {-1, 1}, {-2, b[1:33]}, {-3, b[33:]}}
}

func agree(protocol int, peer map[any]any) (pinKeys, error) {
	x, _ := peer[int64(-2)].([]byte)
	y, _ := peer[int64(-3)].([]byte)
	theirs, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...))
	if err != nil {
		return pinKeys{}, errCBOR
	}
	ours, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return pinKeys{}, err
	}
	z, err := ours.ECDH(theirs)
	if err != nil {
		return pinKeys{}, err
	}
	mac, enc, err := derive(protocol, z)
	return pinKeys{protocol, mac, enc, cosePublicKey(ours.PublicKey())}, err
}

// crypt is AES-256-CBC without padding. Protocol 2 sends the IV first;
// protocol 1 uses a zero IV.
func crypt(protocol int, secret, in []byte, decrypt bool) ([]byte, error) {
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	var prefix []byte
	if protocol == 2 {
		if decrypt {
			if len(in) < aes.BlockSize {
				return nil, errCBOR
			}
			iv, in = in[:aes.BlockSize], in[aes.BlockSize:]
		} else {
			rand.Read(iv)
			prefix = iv
		}
	}
	if len(in) == 0 || len(in)%aes.BlockSize != 0 {
		return nil, errCBOR
	}
	out := make([]byte, len(in))
	mode := cipher.NewCBCEncrypter(block, iv)
	if decrypt {
		mode = cipher.NewCBCDecrypter(block, iv)
	}
	mode.CryptBlocks(out, in)
	return append(bytes.Clone(prefix), out...), nil
}

func authenticate(protocol int, secret, message []byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write(message)
	if protocol == 1 {
		return h.Sum(nil)[:16]
	}
	return h.Sum(nil)
}

// token trades the user's PIN for a token, asking again while the PIN is wrong.
func (k *key) token(ctx context.Context, ask func(context.Context, int) (string, error)) ([]byte, int, error) {
	protocol := k.pinProtocol()
	for {
		r, err := k.call(cmdClientPIN, cmap{{1, protocol}, {2, pinGetRetries}})
		if err != nil {
			return nil, 0, err
		}
		retries, _ := r[int64(3)].(int64)
		if retries <= 0 {
			return nil, 0, ErrPINBlocked
		}
		pin, err := ask(ctx, int(retries))
		if err != nil {
			return nil, 0, err
		}
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		r, err = k.call(cmdClientPIN, cmap{{1, protocol}, {2, pinGetKeyAgreement}})
		if err != nil {
			return nil, 0, err
		}
		peer, _ := r[int64(1)].(map[any]any)
		keys, err := agree(protocol, peer)
		if err != nil {
			return nil, 0, err
		}
		hash := sha256.Sum256([]byte(pin))
		enc, err := crypt(protocol, keys.aes, hash[:16], false)
		if err != nil {
			return nil, 0, err
		}
		r, err = k.call(cmdClientPIN, cmap{{1, protocol}, {2, pinGetToken}, {3, keys.publicKey}, {6, enc}})
		switch {
		case errors.Is(err, errPINInvalid):
			continue
		case errors.Is(err, errPINBlocked), errors.Is(err, errPINAuthBlocked):
			return nil, 0, ErrPINBlocked
		case err != nil:
			return nil, 0, err
		}
		sealed, _ := r[int64(2)].([]byte)
		token, err := crypt(protocol, keys.aes, sealed, true)
		return token, protocol, err
	}
}

// sign gets the assertion from one key, verifying the user as req asks.
func (k *key) sign(ctx context.Context, req request, allow []credential, p Prompts) (result, error) {
	hash := sha256.Sum256(req.clientData)
	params := cmap{{1, req.rpID}, {2, hash[:]}}
	if len(allow) > 0 {
		list := make([]any, len(allow))
		for i, c := range allow {
			list[i] = descriptor(c.id)
		}
		params = append(params, pair{3, list})
	}
	withPIN := func() (map[any]any, error) {
		token, protocol, err := k.token(ctx, p.PIN)
		if err != nil {
			return nil, err
		}
		return k.call(cmdGetAssertion, append(params[:len(params):len(params)],
			pair{6, authenticate(protocol, token, hash[:])}, pair{7, protocol}))
	}

	var r map[any]any
	var err error
	hasPIN := k.option("clientPin")
	want := req.verification != "discouraged"
	switch {
	case want && k.option("uv"): // the key has its own fingerprint reader
		r, err = k.call(cmdGetAssertion, append(params[:len(params):len(params)], pair{5, cmap{{"uv", true}}}))
		if (errors.Is(err, errUVInvalid) || errors.Is(err, errUVBlocked) || errors.Is(err, errPUATRequired)) && hasPIN && p.PIN != nil {
			r, err = withPIN()
		}
	case want && hasPIN && p.PIN != nil:
		r, err = withPIN()
	case req.verification == "required":
		if hasPIN {
			return result{}, ErrPINRequired
		}
		return result{}, ErrNoPIN
	default:
		r, err = k.call(cmdGetAssertion, params)
		if errors.Is(err, errPUATRequired) {
			if p.PIN == nil {
				return result{}, ErrPINRequired
			}
			r, err = withPIN()
		}
	}
	if err != nil {
		return result{}, err
	}

	cred, _ := r[int64(1)].(map[any]any)
	user, _ := r[int64(4)].(map[any]any)
	var res result
	res.id, _ = cred["id"].([]byte)
	res.authData, _ = r[int64(2)].([]byte)
	res.signature, _ = r[int64(3)].([]byte)
	res.userHandle, _ = user["id"].([]byte)
	// A key may leave out the credential when only one was allowed.
	if res.id == nil && len(allow) == 1 {
		res.id = allow[0].id
	}
	if res.id == nil || res.authData == nil || res.signature == nil {
		return result{}, errCBOR
	}
	return res, nil
}

// choose picks the key to sign with and the credentials to offer it.
func choose(keys []*key, req request) (*key, []credential, error) {
	if len(keys) == 1 {
		// Some keys accept only a short list: then ask about one at a time.
		limit, _ := keys[0].info[int64(7)].(int64)
		if len(req.allow) <= 1 || int64(len(req.allow)) <= limit {
			return keys[0], req.allow, nil
		}
	}
	if len(req.allow) == 0 {
		return nil, nil, ErrManyKeys
	}
	for _, k := range keys {
		c, err := k.find(req.rpID, req.allow)
		if err != nil {
			return nil, nil, err
		}
		if c != nil {
			return k, []credential{*c}, nil
		}
	}
	// A lone key may be hiding the credential until the PIN is given.
	if len(keys) == 1 {
		return keys[0], req.allow, nil
	}
	// With several, a PIN cannot be tried on each: ask for one key.
	for _, k := range keys {
		if k.option("clientPin") {
			return nil, nil, ErrManyKeys
		}
	}
	return nil, nil, ErrNoCredential
}

// ctapAssert signs req with one of the open devices and closes them all.
func ctapAssert(ctx context.Context, devices []io.ReadWriteCloser, req request, p Prompts) (result, error) {
	ctx, cancel := context.WithTimeout(ctx, req.timeout)
	defer cancel()

	var keys []*key
	for _, d := range devices {
		defer d.Close()
		k := &key{rw: d, touch: p.Touch}
		// Closing the device ends a read that a broken key never answers.
		opening, opened := context.WithTimeout(ctx, openTimeout)
		stop := context.AfterFunc(opening, func() { d.Close() })
		ctap2, err := k.init()
		if err == nil && ctap2 {
			k.info, err = k.call(cmdGetInfo, nil)
		}
		if stop() && err == nil && ctap2 {
			keys = append(keys, k)
		}
		opened()
	}
	if err := ctx.Err(); err != nil {
		return result{}, err
	}
	if len(keys) == 0 {
		return result{}, ErrNoKey
	}

	// From here a cancel asks the key to stop, and closes it if it does not.
	done := make(chan struct{})
	defer close(done)
	context.AfterFunc(ctx, func() {
		for _, k := range keys {
			k.send(hidCancel, nil)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			for _, k := range keys {
				k.rw.Close()
			}
		}
	})

	k, allow, err := choose(keys, req)
	var res result
	if err == nil {
		res, err = k.sign(ctx, req, allow, p)
	}
	switch {
	case err == nil:
		return res, nil
	case ctx.Err() != nil:
		return result{}, ctx.Err()
	case errors.Is(err, errNoCredentials):
		return result{}, ErrNoCredential
	case errors.Is(err, errOperationDenied), errors.Is(err, errKeepaliveCancel):
		return result{}, ErrCanceled
	case errors.Is(err, errUserActionTimeout), errors.Is(err, errActionTimeout):
		return result{}, fmt.Errorf("webauthn: the security key was not touched: %w", context.DeadlineExceeded)
	}
	return result{}, err
}

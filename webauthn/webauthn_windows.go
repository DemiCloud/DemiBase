package webauthn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Declarations follow webauthn.h from github.com/microsoft/webauthn. The
// versions used are all in the first release of the API.
var (
	dll           = windows.NewLazySystemDLL("webauthn.dll")
	apiVersion    = dll.NewProc("WebAuthNGetApiVersionNumber")
	getAssertion  = dll.NewProc("WebAuthNAuthenticatorGetAssertion")
	freeAssertion = dll.NewProc("WebAuthNFreeAssertion")
	cancelID      = dll.NewProc("WebAuthNGetCancellationId")
	cancelCurrent = dll.NewProc("WebAuthNCancelCurrentOperation")
	errorName     = dll.NewProc("WebAuthNGetErrorName")

	user32           = windows.NewLazySystemDLL("user32.dll")
	foregroundWindow = user32.NewProc("GetForegroundWindow")
	desktopWindow    = user32.NewProc("GetDesktopWindow")
)

const (
	clientDataVersion = 1
	credentialVersion = 1
	optionsVersion    = 4

	nteUserCancelled = 0x80090036
	errorCancelled   = 0x800704C7
)

type clientData struct {
	version uint32
	size    uint32
	json    *byte
	hashAlg *uint16
}

type credentialEx struct {
	version    uint32
	idSize     uint32
	id         *byte
	kind       *uint16
	transports uint32
}

type credentialList struct {
	count uint32
	items **credentialEx
}

type assertionOptions struct {
	version    uint32
	timeout    uint32
	credCount  uint32 // CredentialList, unused
	creds      uintptr
	extCount   uint32 // Extensions, unused
	exts       uintptr
	attachment uint32
	uv         uint32
	flags      uint32
	appID      *uint16
	usedAppID  *int32
	cancel     *windows.GUID
	allow      *credentialList
}

type assertion struct {
	version      uint32
	authDataSize uint32
	authData     *byte
	sigSize      uint32
	sig          *byte
	cred         struct {
		version uint32
		idSize  uint32
		id      *byte
		kind    *uint16
	}
	userSize uint32
	user     *byte
}

var verifications = map[string]uint32{"required": 1, "preferred": 2, "discouraged": 3}

var transportBits = map[string]uint32{
	"usb": 0x01, "nfc": 0x02, "ble": 0x04, "internal": 0x10, "hybrid": 0x20, "smart-card": 0x40,
}

func available() bool {
	for _, p := range []*windows.LazyProc{apiVersion, getAssertion, freeAssertion, cancelID, cancelCurrent, errorName} {
		if p.Find() != nil {
			return false
		}
	}
	v, _, _ := apiVersion.Call()
	return uint32(v) >= 1
}

func assert(ctx context.Context, req request, _ Prompts) (result, error) {
	if !available() {
		return result{}, fmt.Errorf("webauthn: %w", errors.ErrUnsupported)
	}
	rpID, err := windows.UTF16PtrFromString(req.rpID)
	if err != nil {
		return result{}, fmt.Errorf("webauthn: relying party: %w", err)
	}
	sha256, _ := windows.UTF16PtrFromString("SHA-256")
	publicKey, _ := windows.UTF16PtrFromString("public-key")

	data := clientData{clientDataVersion, uint32(len(req.clientData)), unsafe.SliceData(req.clientData), sha256}

	var guid windows.GUID
	if hr, _, _ := cancelID.Call(uintptr(unsafe.Pointer(&guid))); uint32(hr) != 0 {
		return result{}, hresult(hr)
	}
	opts := assertionOptions{
		version: optionsVersion,
		timeout: uint32(req.timeout.Milliseconds()),
		uv:      verifications[req.verification],
		cancel:  &guid,
	}
	if len(req.allow) > 0 {
		items := make([]*credentialEx, len(req.allow))
		for i, c := range req.allow {
			var bits uint32
			for _, t := range c.transports {
				bits |= transportBits[t]
			}
			items[i] = &credentialEx{credentialVersion, uint32(len(c.id)), unsafe.SliceData(c.id), publicKey, bits}
		}
		opts.allow = &credentialList{uint32(len(items)), unsafe.SliceData(items)}
	}

	window, _, _ := foregroundWindow.Call()
	if window == 0 {
		window, _, _ = desktopWindow.Call()
	}

	// A cancel that arrives before the call has started does nothing, so
	// repeat it until the call returns.
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		for {
			_, _, _ = cancelCurrent.Call(uintptr(unsafe.Pointer(&guid)))
			select {
			case <-done:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	})
	var out *assertion
	hr, _, _ := getAssertion.Call(window,
		uintptr(unsafe.Pointer(rpID)),
		uintptr(unsafe.Pointer(&data)),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&out)))
	close(done)
	stop()
	runtime.KeepAlive(&data)
	runtime.KeepAlive(&opts)

	if out != nil {
		defer func() { _, _, _ = freeAssertion.Call(uintptr(unsafe.Pointer(out))) }()
	}
	if uint32(hr) != 0 {
		if err := ctx.Err(); err != nil {
			return result{}, err
		}
		return result{}, hresult(hr)
	}
	if out == nil {
		return result{}, errors.New("webauthn: no assertion returned")
	}
	return result{
		id:         clone(out.cred.id, out.cred.idSize),
		authData:   clone(out.authData, out.authDataSize),
		signature:  clone(out.sig, out.sigSize),
		userHandle: clone(out.user, out.userSize),
	}, nil
}

func clone(p *byte, n uint32) []byte { return bytes.Clone(unsafe.Slice(p, n)) }

func hresult(hr uintptr) error {
	code := uint32(hr)
	if code == nteUserCancelled || code == errorCancelled {
		return ErrCanceled
	}
	name, _, _ := errorName.Call(hr)
	var s string
	if name != 0 {
		s = windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&name)))
	}
	return fmt.Errorf("webauthn: %s (0x%08X)", s, code)
}

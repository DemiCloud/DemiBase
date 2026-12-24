package secret

import (
	"bytes"
	"context"
	"syscall"
	"unsafe"
)

var (
	crypt32   = syscall.NewLazyDLL("crypt32.dll")
	protect   = crypt32.NewProc("CryptProtectData")
	unprotect = crypt32.NewProc("CryptUnprotectData")
)

const uiForbidden = 0x1 // CRYPTPROTECT_UI_FORBIDDEN

type blob struct {
	size uint32
	data *byte
}

func newBlob(b []byte) *blob {
	return &blob{uint32(len(b)), unsafe.SliceData(b)}
}

// dpapi encrypts for the current Windows user.
type dpapi struct{ entropy []byte }

func newSealer(_ context.Context, appID string) (sealer, error) {
	d := dpapi{[]byte(appID)}
	// Some service and network logons have no user key: find out now.
	if _, err := d.seal([]byte("probe")); err != nil {
		return nil, err
	}
	return d, nil
}

func (d dpapi) seal(plain []byte) ([]byte, error)  { return d.call(protect, plain) }
func (d dpapi) unseal(data []byte) ([]byte, error) { return d.call(unprotect, data) }

func (d dpapi) call(proc *syscall.LazyProc, in []byte) ([]byte, error) {
	if err := proc.Find(); err != nil {
		return nil, err
	}
	var out blob
	ok, _, err := proc.Call(
		uintptr(unsafe.Pointer(newBlob(in))), 0,
		uintptr(unsafe.Pointer(newBlob(d.entropy))), 0, 0,
		uiForbidden, uintptr(unsafe.Pointer(&out)))
	if ok == 0 {
		return nil, err
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(out.data))) }()
	return bytes.Clone(unsafe.Slice(out.data, out.size)), nil
}

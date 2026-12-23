package webauthn

import (
	"testing"
	"unsafe"
)

// The sizes and offsets are those of webauthn.h on 64-bit Windows.
func TestLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64-bit only")
	}
	var (
		o assertionOptions
		a assertion
	)
	tests := []struct {
		name      string
		got, want uintptr
	}{
		{"client data", unsafe.Sizeof(clientData{}), 24},
		{"credential", unsafe.Sizeof(credentialEx{}), 32},
		{"list", unsafe.Sizeof(credentialList{}), 16},
		{"options.attachment", unsafe.Offsetof(o.attachment), 40},
		{"options.cancel", unsafe.Offsetof(o.cancel), 72},
		{"options.allow", unsafe.Offsetof(o.allow), 80},
		{"assertion.sig", unsafe.Offsetof(a.sig), 24},
		{"assertion.cred", unsafe.Offsetof(a.cred), 32},
		{"assertion.user", unsafe.Offsetof(a.user), 64},
	}
	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestAvailable(t *testing.T) {
	t.Logf("Available = %v", Available())
}

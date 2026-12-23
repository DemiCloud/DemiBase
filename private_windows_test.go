package demibase

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func TestCheckPrivateACL(t *testing.T) {
	user, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	mine := "(A;;FA;;;" + user.String() + ")"
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, sddl string
		private    bool
	}{
		{"user only", "D:P" + mine, true},
		{"system and admins", "D:P" + mine + "(A;;FA;;;SY)(A;;FA;;;BA)", true},
		{"everyone reads", "D:P" + mine + "(A;;FR;;;WD)", false},
		{"users read", "D:P" + mine + "(A;;FR;;;BU)", false},
		{"authenticated users write", "D:P" + mine + "(A;;FW;;;AU)", false},
		{"everyone denied", "D:P(D;;FA;;;WD)" + mine, true},
	}
	for _, tc := range tests {
		setDACL(t, path, tc.sddl)
		err := CheckPrivate(path)
		if got := err == nil; got != tc.private || (err != nil && !errors.Is(err, ErrNotPrivate)) {
			t.Errorf("%s: %v", tc.name, err)
		}
		setDACL(t, path, "D:P"+mine)
	}
}

func TestWriteFileRestricts(t *testing.T) {
	dir := t.TempDir()
	// Files created here would be readable by everyone.
	setDACL(t, dir, "D:P(A;OICI;FA;;;WD)")
	for name, private := range map[string]bool{"secret": true, "public": false} {
		perm := os.FileMode(0o600)
		if !private {
			perm = 0o644
		}
		path := filepath.Join(dir, name)
		if err := WriteFile(path, []byte("x"), perm); err != nil {
			t.Fatal(err)
		}
		if err := CheckPrivate(path); (err == nil) != private {
			t.Errorf("%s: %v", name, err)
		}
	}
}

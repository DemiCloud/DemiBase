package demibase

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ACE types from winnt.h.
const (
	aceAllowed         = 0
	aceDenied          = 1
	aceDeniedObject    = 6
	aceAllowedCallback = 9
	aceDeniedCallback  = 10
)

// contentAccess is the access that lets an account read or change a file.
const contentAccess = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA |
	windows.FILE_APPEND_DATA | windows.DELETE | windows.WRITE_DAC |
	windows.WRITE_OWNER | windows.GENERIC_READ | windows.GENERIC_WRITE |
	windows.GENERIC_ALL

// CheckPrivate reports an error if the file at path can be accessed by anyone
// but its owner. On Unix that means any group or other permission bit. On
// Windows it means the access list grants access to anyone but the current
// user, the owner, SYSTEM and Administrators. A missing file gives an error
// wrapping fs.ErrNotExist.
func CheckPrivate(path string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return fmt.Errorf("%s: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("%s: %w (no access list)", path, ErrNotPrivate)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	user, err := currentUser()
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		switch ace.Header.AceType {
		case aceDenied, aceDeniedObject, aceDeniedCallback:
			continue
		case aceAllowed, aceAllowedCallback:
		default:
			return fmt.Errorf("%s: %w (unknown access entry type %d)", path, ErrNotPrivate, ace.Header.AceType)
		}
		if ace.Mask&contentAccess == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(user) || (owner != nil && sid.Equals(owner)) ||
			sid.IsWellKnown(windows.WinLocalSystemSid) ||
			sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
			sid.IsWellKnown(windows.WinCreatorOwnerRightsSid) {
			continue
		}
		return fmt.Errorf("%s: %w (%s); remove its access in the file's security settings", path, ErrNotPrivate, accountName(sid))
	}
	return nil
}

// restrict limits the file at path to the current user, SYSTEM and
// Administrators when perm gives nothing to group or others. It is best effort:
// a volume without access lists, such as FAT, must not make writing fail.
// CheckPrivate tells whether it worked.
func restrict(path string, perm fs.FileMode) {
	if perm&0o077 != 0 {
		return
	}
	user, err := currentUser()
	if err != nil {
		return
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.String() + ")(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return
	}
	_ = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}

func currentUser() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid, nil
}

func accountName(sid *windows.SID) string {
	account, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return sid.String()
	}
	if domain == "" {
		return account
	}
	return domain + `\` + account
}

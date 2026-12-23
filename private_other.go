//go:build !windows

package demibase

import (
	"fmt"
	"io/fs"
	"os"
)

// CheckPrivate reports an error if the file at path can be accessed by anyone
// but its owner. On Unix that means any group or other permission bit. On
// Windows it means the access list grants access to anyone but the current
// user, the owner, SYSTEM and Administrators. A missing file gives an error
// wrapping fs.ErrNotExist.
func CheckPrivate(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s: %w (mode %04o); chmod 600 it", path, ErrNotPrivate, perm)
	}
	return nil
}

// restrict does nothing: on Unix the mode set by WriteFile is enough.
func restrict(string, fs.FileMode) {}

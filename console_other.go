//go:build !windows

package demibase

// AttachConsole does nothing outside Windows and returns false.
func AttachConsole() bool { return false }

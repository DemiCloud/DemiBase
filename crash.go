package demibase

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
)

// CaptureCrashes makes the Go runtime also append fatal errors, such as an
// unrecovered panic on any goroutine, to the file at path. A windowsgui program
// otherwise loses them. The parent directory is created with mode 0700 and the
// file with mode 0600. Calling stop ends the capture and removes the file if it
// is empty. The runtime has one crash output, so a later call replaces an
// earlier one.
func CaptureCrashes(path string) (stop func(), err error) {
	if path == "" {
		return nil, errors.New("empty path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// SetCrashOutput keeps its own duplicate of the descriptor.
	defer f.Close()
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return func() {
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
		if info, err := os.Stat(path); err == nil && info.Size() == 0 {
			os.Remove(path)
		}
	}, nil
}

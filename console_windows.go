package demibase

import (
	"os"
	"syscall"
)

var procAttachConsole = syscall.NewLazyDLL("kernel32.dll").NewProc("AttachConsole")

// AttachConsole connects a program built with -H=windowsgui to the console of
// the process that started it, and reports whether it did. Standard streams that
// are already usable, such as redirected ones, are left alone. It returns false
// if there is no parent console or the program already has a console. Call it
// before writing any output. On other systems it does nothing.
func AttachConsole() bool {
	// Asked before attaching, because attaching can fill in missing handles.
	hasIn, hasOut, hasErr := usable(os.Stdin), usable(os.Stdout), usable(os.Stderr)

	const attachParentProcess = ^uintptr(0)
	if ok, _, _ := procAttachConsole.Call(attachParentProcess); ok == 0 {
		return false
	}
	if !hasIn {
		reopen("CONIN$", &os.Stdin, &syscall.Stdin)
	}
	if !hasOut {
		reopen("CONOUT$", &os.Stdout, &syscall.Stdout)
	}
	if !hasErr {
		reopen("CONOUT$", &os.Stderr, &syscall.Stderr)
	}
	return true
}

func usable(f *os.File) bool {
	_, err := syscall.GetFileType(syscall.Handle(f.Fd()))
	return err == nil
}

// reopen points a standard stream at the console. Read and write access are both
// needed for the os package to treat the handle as a console.
func reopen(name string, file **os.File, handle *syscall.Handle) {
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return
	}
	*file = f
	*handle = syscall.Handle(f.Fd())
}

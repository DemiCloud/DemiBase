package webauthn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

const hidrawClass = "/sys/class/hidraw"

// The FIDO usage page, 0xF1D0, as it appears in a HID report descriptor.
var fidoUsagePage = []byte{0x06, 0xd0, 0xf1}

func available() bool {
	_, err := os.Stat(hidrawClass)
	return err == nil
}

// fidoDevices lists the /dev names of the security keys described under class.
func fidoDevices(class string) []string {
	var names []string
	descriptors, _ := filepath.Glob(filepath.Join(class, "*", "device", "report_descriptor"))
	for _, path := range descriptors {
		b, err := os.ReadFile(path)
		if err == nil && bytes.Contains(b, fidoUsagePage) {
			names = append(names, filepath.Base(filepath.Dir(filepath.Dir(path))))
		}
	}
	return names
}

func assert(ctx context.Context, req request, p Prompts) (result, error) {
	var devices []io.ReadWriteCloser
	var denied error
	for _, name := range fidoDevices(hidrawClass) {
		// Non-blocking, so that Close ends a pending read.
		f, err := os.OpenFile("/dev/"+name, os.O_RDWR|syscall.O_NONBLOCK, 0)
		switch {
		case err == nil:
			devices = append(devices, f)
		case errors.Is(err, fs.ErrPermission):
			denied = err
		}
	}
	if len(devices) == 0 && denied != nil {
		return result{}, fmt.Errorf("webauthn: no access to the security key (are the FIDO udev rules installed?): %w", denied)
	}
	return ctapAssert(ctx, devices, req, p)
}

package main

import (
	"archive/zip"
	"bytes"
	"image"
	"image/png"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writePNG(t *testing.T, width, height int) string {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, width, height))); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "icon.png")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestBundle zips this test program as an app. On macOS it also checks the
// property list and starts the program from the unpacked bundle.
func TestBundle(t *testing.T) {
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "app.zip")
	var stderr bytes.Buffer
	args := []string{"-name", "Tom & Jerry", "-id", "org.example.tool", "-exe", "tool",
		"-version", "v1.2.3-4-gabc", "-icon", writePNG(t, 256, 256), "-o", out, self}
	if code := run(args, io.Discard, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}

	z, err := zip.OpenReader(out)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	files := map[string]*zip.File{}
	for _, f := range z.File {
		files[f.Name] = f
	}
	const root = "Tom & Jerry.app/Contents/"
	for name, mode := range map[string]os.FileMode{"Info.plist": 0o644, "MacOS/tool": 0o755, "Resources/icon.icns": 0o644} {
		f := files[root+name]
		if f == nil {
			t.Fatalf("%s is missing", name)
		}
		if f.Mode().Perm() != mode {
			t.Errorf("%s: mode %v, want %v", name, f.Mode().Perm(), mode)
		}
	}
	info := string(read(t, files[root+"Info.plist"]))
	for _, want := range []string{"<string>Tom &amp; Jerry</string>", "<string>org.example.tool</string>", "<string>1.2.3</string>", "<string>icon</string>"} {
		if !strings.Contains(info, want) {
			t.Errorf("Info.plist has no %s", want)
		}
	}

	if runtime.GOOS != "darwin" {
		return
	}
	unpacked := filepath.Join(dir, "unpacked")
	command(t, "ditto", "-x", "-k", out, unpacked)
	app := filepath.Join(unpacked, "Tom & Jerry.app")
	command(t, "plutil", "-lint", filepath.Join(app, "Contents", "Info.plist"))
	command(t, filepath.Join(app, "Contents", "MacOS", "tool"), "-test.run=^$")
}

func read(t *testing.T, f *zip.File) []byte {
	t.Helper()
	r, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func command(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", name, err, out)
	}
}

func TestRunRejects(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "tool")
	if err := os.WriteFile(binary, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "app.zip")
	base := []string{"-name", "Tool", "-id", "org.example.tool", "-o", out}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	tests := []struct {
		name string
		args []string
		code int
	}{
		{"no binary", base, 2},
		{"no identifier", []string{"-name", "Tool", "-o", out, binary}, 2},
		{"bad identifier", with("-id", "tool", binary), 1},
		{"name with a slash", with("-name", "a/b", binary), 1},
		{"missing binary", with(filepath.Join(dir, "none")), 1},
		{"icon not square", with("-icon", writePNG(t, 256, 128), binary), 1},
		{"icon of an odd size", with("-icon", writePNG(t, 100, 100), binary), 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if code := run(tc.args, io.Discard, io.Discard); code != tc.code {
				t.Errorf("exit %d, want %d", code, tc.code)
			}
		})
	}
}

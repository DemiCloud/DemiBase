package demibase

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type appConfig struct {
	Name    string `toml:"name" json:"name"`
	Version string `toml:"version" json:"version"`
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// checkPerm verifies the permission bits of path. Windows has no such bits.
func checkPerm(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Errorf("%s: permissions = %v, want %v", path, got, want)
	}
}

// assertNoTemp fails if dir holds a leftover temporary file.
func assertNoTemp(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temp file left behind: %s", filepath.Join(dir, e.Name()))
		}
	}
}

func isSymlink(t *testing.T, path string) bool {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()&fs.ModeSymlink != 0
}

func TestWriteFileNewAndOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a", "b", "file.txt")

	if err := WriteFile(path, []byte("one"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if got := readFile(t, path); got != "one" {
		t.Errorf("content = %q, want %q", got, "one")
	}
	checkPerm(t, path, 0o600)
	checkPerm(t, filepath.Dir(path), 0o700)

	if err := WriteFile(path, []byte("two"), 0o640); err != nil {
		t.Fatalf("WriteFile overwrite: %v", err)
	}
	if got := readFile(t, path); got != "two" {
		t.Errorf("content = %q, want %q", got, "two")
	}
	checkPerm(t, path, 0o640)
	assertNoTemp(t, filepath.Dir(path))
}

func TestWriteFileEmptyPath(t *testing.T) {
	if err := WriteFile("", []byte("x"), 0o600); err == nil {
		t.Error("expected error for empty path")
	}
}

func TestWriteFileRelativeSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	mustWrite(t, target, "old")
	link := filepath.Join(dir, "link.txt")
	mustSymlink(t, "target.txt", link)

	if err := WriteFile(link, []byte("new"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if !isSymlink(t, link) {
		t.Error("link was replaced by a regular file")
	}
	if dest, _ := os.Readlink(link); dest != "target.txt" {
		t.Errorf("link target = %q, want %q", dest, "target.txt")
	}
	if got := readFile(t, target); got != "new" {
		t.Errorf("target content = %q, want %q", got, "new")
	}
	assertNoTemp(t, dir)
}

func TestWriteFileSymlinkChain(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	linkDir := filepath.Join(root, "links")
	mustMkdir(t, realDir)
	mustMkdir(t, linkDir)

	target := filepath.Join(realDir, "data.txt")
	mustWrite(t, target, "old")
	mid := filepath.Join(linkDir, "mid")
	mustSymlink(t, target, mid) // absolute
	outer := filepath.Join(linkDir, "outer")
	mustSymlink(t, "mid", outer) // relative to linkDir

	if err := WriteFile(outer, []byte("new"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if !isSymlink(t, outer) || !isSymlink(t, mid) {
		t.Error("a link in the chain was replaced")
	}
	if got := readFile(t, target); got != "new" {
		t.Errorf("target content = %q, want %q", got, "new")
	}
	assertNoTemp(t, realDir)
	assertNoTemp(t, linkDir)
}

func TestWriteFileDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	// The relative target's parent directory does not exist yet.
	mustSymlink(t, filepath.Join("sub", "new.txt"), link)

	if err := WriteFile(link, []byte("hi"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if !isSymlink(t, link) {
		t.Error("dangling link was replaced by a regular file")
	}
	if got := readFile(t, filepath.Join(dir, "sub", "new.txt")); got != "hi" {
		t.Errorf("created target content = %q, want %q", got, "hi")
	}
	assertNoTemp(t, filepath.Join(dir, "sub"))
	assertNoTemp(t, dir)
}

// A ".." in a link is relative to the folder the link is really in, which is
// not the one in its path when a parent is itself a link.
func TestWriteFileSymlinkedParent(t *testing.T) {
	tests := []struct {
		name, dest, want string
	}{
		{"up from the link", "../file", "real/file"},
		{"up through another link", "other/../file", "elsewhere/file"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.HasPrefix(tc.dest, "other/") {
				t.Skip("Windows drops .. from a link by name")
			}
			dir := t.TempDir()
			sub := filepath.Join(dir, "real", "sub")
			mustMkdir(t, sub)
			mustMkdir(t, filepath.Join(dir, "elsewhere", "deep"))
			mustSymlink(t, sub, filepath.Join(dir, "alias"))
			mustSymlink(t, filepath.Join(dir, "elsewhere", "deep"), filepath.Join(sub, "other"))
			mustSymlink(t, filepath.FromSlash(tc.dest), filepath.Join(sub, "link"))

			if err := WriteFile(filepath.Join(dir, "alias", "link"), []byte("new"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			if got := readFile(t, filepath.Join(dir, filepath.FromSlash(tc.want))); got != "new" {
				t.Errorf("content = %q, want %q", got, "new")
			}
		})
	}
}

func TestLoadSkipsByteOrderMark(t *testing.T) {
	loads := map[string]struct {
		load    func(string, any) error
		content string
	}{
		"LoadTOML":       {LoadTOML, `name = "x"`},
		"LoadTOMLStrict": {LoadTOMLStrict, `name = "x"`},
		"LoadJSON":       {LoadJSON, `{"name":"x"}`},
		"LoadJSONStrict": {LoadJSONStrict, `{"name":"x"}`},
	}
	for name, tc := range loads {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config")
			mustWrite(t, path, "\ufeff"+tc.content)
			var v appConfig
			if err := tc.load(path, &v); err != nil {
				t.Fatal(err)
			}
			if v.Name != "x" {
				t.Errorf("Name = %q, want %q", v.Name, "x")
			}
		})
	}
}

func TestWriteFileSymlinkLoop(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	mustSymlink(t, "b", a)
	mustSymlink(t, "a", b)

	if err := WriteFile(a, []byte("x"), 0o600); err == nil {
		t.Error("expected error for symlink loop")
	}
	assertNoTemp(t, dir)
}

func TestWriteFileSymlinkLimit(t *testing.T) {
	for _, n := range []int{maxSymlinks, maxSymlinks + 1} {
		t.Run(fmt.Sprintf("%d links", n), func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target.txt")
			mustWrite(t, target, "old")

			// s0 -> s1 -> ... -> s(n-1) -> target.txt
			next := "target.txt"
			for i := n - 1; i >= 0; i-- {
				name := fmt.Sprintf("s%d", i)
				mustSymlink(t, next, filepath.Join(dir, name))
				next = name
			}

			err := WriteFile(filepath.Join(dir, "s0"), []byte("new"), 0o600)
			if n <= maxSymlinks {
				if err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				if got := readFile(t, target); got != "new" {
					t.Errorf("target content = %q, want %q", got, "new")
				}
			} else {
				if err == nil {
					t.Fatal("expected error past the link limit")
				}
				if got := readFile(t, target); got != "old" {
					t.Errorf("target changed despite error: %q", got)
				}
			}
			assertNoTemp(t, dir)
		})
	}
}

func TestWriteFileRemovesTempOnRenameFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "is-a-dir")
	mustMkdir(t, path) // renaming a file over a directory fails

	if err := WriteFile(path, []byte("x"), 0o600); err == nil {
		t.Fatal("expected rename error")
	}
	assertNoTemp(t, dir)
}

func TestLoadMissingLeavesValue(t *testing.T) {
	dir := t.TempDir()
	loads := map[string]func(string, any) error{
		"nope.toml": LoadTOML,
		"nope.json": LoadJSON,
	}
	for name, load := range loads {
		v := appConfig{Name: "keep"}
		if err := load(filepath.Join(dir, name), &v); err != nil {
			t.Errorf("%s: missing file returned error: %v", name, err)
		}
		if v.Name != "keep" {
			t.Errorf("%s: value changed to %+v", name, v)
		}
	}
}

func TestLoadCorruptNamesFile(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name    string
		load    func(string, any) error
		content string
	}{
		{"bad.toml", LoadTOML, "invalid toml content"},
		{"bad.json", LoadJSON, "invalid json content"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			mustWrite(t, path, tc.content)
			var v appConfig
			err := tc.load(path, &v)
			if err == nil {
				t.Fatal("expected parse error")
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("error does not name the file: %v", err)
			}
		})
	}
}

func TestSaveTOMLRoundTripAndBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")

	if err := SaveTOML(path, appConfig{Name: "one", Version: "1.0"}); err != nil {
		t.Fatalf("SaveTOML: %v", err)
	}
	if _, err := os.Stat(path + ".bak"); !errors.Is(err, fs.ErrNotExist) {
		t.Error("backup created for a new file")
	}
	first := readFile(t, path)

	if err := SaveTOML(path, appConfig{Name: "two", Version: "2.0"}); err != nil {
		t.Fatalf("SaveTOML overwrite: %v", err)
	}
	if got := readFile(t, path+".bak"); got != first {
		t.Errorf(".bak content = %q, want old content %q", got, first)
	}
	checkPerm(t, path, 0o600)
	checkPerm(t, path+".bak", 0o600)

	var got appConfig
	if err := LoadTOML(path, &got); err != nil {
		t.Fatalf("LoadTOML: %v", err)
	}
	if got.Name != "two" {
		t.Errorf("Name = %q, want %q", got.Name, "two")
	}
	assertNoTemp(t, dir)
}

func TestSaveJSONFormat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	if err := SaveJSON(path, appConfig{Name: "test", Version: "1.0"}); err != nil {
		t.Fatalf("SaveJSON: %v", err)
	}
	if err := SaveJSON(path, appConfig{Name: "test", Version: "1.1"}); err != nil {
		t.Fatalf("SaveJSON overwrite: %v", err)
	}

	want := "{\n  \"name\": \"test\",\n  \"version\": \"1.1\"\n}\n"
	if got := readFile(t, path); got != want {
		t.Errorf("content = %q, want %q", got, want)
	}
	checkPerm(t, path, 0o600)
	if _, err := os.Stat(path + ".bak"); !errors.Is(err, fs.ErrNotExist) {
		t.Error("SaveJSON must not write a backup")
	}
	assertNoTemp(t, dir)
}

func TestSaveErrorNotDoubleWrapped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	mustMkdir(t, path) // a directory at path makes the final rename fail

	saves := map[string]func(string, any) error{
		"SaveJSON": SaveJSON,
		"SaveTOML": SaveTOML,
	}
	for name, save := range saves {
		err := save(path, appConfig{Name: "x"})
		if err == nil {
			t.Fatalf("%s: expected error", name)
		}
		msg := err.Error()
		if !strings.HasPrefix(msg, path+": ") {
			t.Errorf("%s: error does not start with the path: %q", name, msg)
		}
		if strings.Contains(msg, path+": "+path) {
			t.Errorf("%s: error wraps the path twice: %q", name, msg)
		}
	}
	assertNoTemp(t, dir)
}

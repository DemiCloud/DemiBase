package wsl

import (
	"encoding/binary"
	"reflect"
	"runtime"
	"testing"
	"unicode/utf16"
)

func utf16le(s string, bom bool) []byte {
	var b []byte
	if bom {
		b = []byte{0xff, 0xfe}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func TestIsWSLEnv(t *testing.T) {
	t.Setenv("WSL_DISTRO_NAME", "Ubuntu")
	if got, want := IsWSL(), runtime.GOOS == "linux"; got != want {
		t.Errorf("IsWSL() = %v, want %v", got, want)
	}
}

func TestDecode(t *testing.T) {
	const text = "Ubuntu\r\nDébian\r\n"
	tests := []struct {
		name string
		in   []byte
		want string
	}{
		{"utf16", utf16le(text, false), text},
		{"utf16 with BOM", utf16le(text, true), text},
		{"utf16 odd length", append(utf16le("a", false), 0), "a"},
		{"utf8", []byte(text), text},
		{"utf8 with BOM", append([]byte{0xef, 0xbb, 0xbf}, text...), text},
		{"empty", nil, ""},
	}
	for _, tt := range tests {
		if got := decode(tt.in); got != tt.want {
			t.Errorf("%s: decode = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestParseList(t *testing.T) {
	const verbose = "  NAME              STATE           VERSION\r\n" +
		"* Ubuntu            Running         2\r\n" +
		"  Debian            Wird ausgeführt 1\r\n" +
		"  Ubuntu-22.04      Stopped         2\r\n" +
		"  docker-desktop    Running         2\r\n" +
		"\r\n"
	tests := []struct {
		name, verbose, running string
		want                   []Distro
	}{
		{"mixed", verbose, "Ubuntu\r\nDebian\r\ndocker-desktop\r\n", []Distro{
			{Name: "Ubuntu", Running: true, Default: true, Version: 2},
			{Name: "Debian", Running: true, Version: 1},
			{Name: "Ubuntu-22.04", Version: 2},
		}},
		{"nothing running", "NAME STATE VERSION\n* Ubuntu Stopped 2\n", "", []Distro{
			{Name: "Ubuntu", Default: true, Version: 2},
		}},
		{"empty", "", "", nil},
	}
	for _, tt := range tests {
		if got := parseList(tt.verbose, tt.running); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: parseList = %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

func TestUNC(t *testing.T) {
	tests := []struct{ path, want string }{
		{"/home/alice", `\\wsl.localhost\Ubuntu\home\alice`},
		{"home/alice", `\\wsl.localhost\Ubuntu\home\alice`},
		{"/", `\\wsl.localhost\Ubuntu\`},
	}
	for _, tt := range tests {
		if got := UNC("Ubuntu", tt.path); got != tt.want {
			t.Errorf("UNC(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestToWindows(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"/mnt/c/x/y", `C:\x\y`, true},
		{"/mnt/D/x", `D:\x`, true},
		{"/mnt/c", `C:\`, true},
		{"/mnt/c/", `C:\`, true},
		{"/home/alice", "", false},
		{"/mnt/", "", false},
		{"/mnt/cd/x", "", false},
		{"/mnt/1/x", "", false},
		{"relative", "", false},
	}
	for _, tt := range tests {
		if got, ok := ToWindows(tt.in); got != tt.want || ok != tt.ok {
			t.Errorf("ToWindows(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestToWSL(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{`C:\x\y`, "/mnt/c/x/y", true},
		{`c:/x/y/`, "/mnt/c/x/y", true},
		{`C:\`, "/mnt/c", true},
		{`C:`, "/mnt/c", true},
		{`\\wsl.localhost\Ubuntu\home\alice`, "/home/alice", true},
		{`\\WSL$\Ubuntu\home\alice`, "/home/alice", true},
		{`\\wsl.localhost\Ubuntu`, "/", true},
		{`\\wsl.localhost\Ubuntu\`, "/", true},
		{`\\wsl.localhost\`, "", false},
		{`\\server\share\x`, "", false},
		{`C:x`, "", false},
		{`\x`, "", false},
		{`x\y`, "", false},
		{"", "", false},
	}
	for _, tt := range tests {
		if got, ok := ToWSL(tt.in); got != tt.want || ok != tt.ok {
			t.Errorf("ToWSL(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

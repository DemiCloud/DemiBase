// Package wsl detects the Windows Subsystem for Linux, lists distributions and converts paths.
package wsl

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Distro is an installed distribution.
type Distro struct {
	Name    string
	Running bool
	Default bool
	Version int // WSL version, 1 or 2
}

var errNotWindows = errors.New("wsl: needs Windows")

// IsWSL reports whether this process is a Linux program running under WSL.
func IsWSL() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if os.Getenv("WSL_DISTRO_NAME") != "" || os.Getenv("WSL_INTEROP") != "" {
		return true
	}
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	return err == nil && strings.Contains(strings.ToLower(string(release)), "microsoft")
}

// Distros lists the installed distributions, leaving out Docker Desktop's.
// It starts none of them. It works on Windows only.
func Distros(ctx context.Context) ([]Distro, error) {
	if runtime.GOOS != "windows" {
		return nil, errNotWindows
	}
	verbose, err := exec.CommandContext(ctx, "wsl.exe", "-l", "-v").Output()
	if err != nil {
		return nil, fmt.Errorf("wsl: listing distributions: %w", err)
	}
	// The STATE column above is translated by Windows, so ask separately.
	// wsl.exe exits non-zero when nothing is running.
	running, err := exec.CommandContext(ctx, "wsl.exe", "-l", "--running", "-q").Output()
	if err != nil {
		var exit *exec.ExitError
		if ctx.Err() != nil || !errors.As(err, &exit) {
			return nil, fmt.Errorf("wsl: listing running distributions: %w", errors.Join(ctx.Err(), err))
		}
		running = nil
	}
	return parseList(decode(verbose), decode(running)), nil
}

// decode reads wsl.exe's own messages: UTF-16LE, or UTF-8 when WSL_UTF8=1.
func decode(b []byte) string {
	if !bytes.HasPrefix(b, []byte{0xff, 0xfe}) && bytes.IndexByte(b, 0) < 0 {
		return string(bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf}))
	}
	b = bytes.TrimPrefix(b, []byte{0xff, 0xfe})
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(units))
}

// parseList combines the output of "wsl.exe -l -v" and "wsl.exe -l --running -q".
func parseList(verbose, running string) []Distro {
	up := map[string]bool{}
	for line := range strings.SplitSeq(running, "\n") {
		up[strings.TrimSpace(line)] = true
	}

	var distros []Distro
	header := true
	for line := range strings.SplitSeq(verbose, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if header {
			header = false
			continue
		}
		rest, isDefault := strings.CutPrefix(line, "*")
		fields := strings.Fields(rest)
		// Name, a state of one or more words, version.
		if len(fields) < 3 || strings.HasPrefix(fields[0], "docker-desktop") {
			continue
		}
		version, err := strconv.Atoi(fields[len(fields)-1])
		if err != nil {
			continue
		}
		distros = append(distros, Distro{Name: fields[0], Running: up[fields[0]], Default: isDefault, Version: version})
	}
	return distros
}

// UNC returns the path under which Windows reaches linuxPath in distro.
// Opening it starts the distribution.
func UNC(distro, linuxPath string) string {
	if !strings.HasPrefix(linuxPath, "/") {
		linuxPath = "/" + linuxPath
	}
	return `\\wsl.localhost\` + distro + strings.ReplaceAll(linuxPath, "/", `\`)
}

// Home returns the default user's home directory in distro, as a Linux path.
// It starts the distribution, which can take seconds, and works on Windows only.
func Home(ctx context.Context, distro string) (string, error) {
	if runtime.GOOS != "windows" {
		return "", errNotWindows
	}
	// The Linux program's output is UTF-8, unlike wsl.exe's own messages.
	out, err := exec.CommandContext(ctx, "wsl.exe", "-d", distro, "-e", "sh", "-c", `printf %s "$HOME"`).Output()
	if err != nil {
		return "", fmt.Errorf("wsl: home of %s: %w", distro, errors.Join(ctx.Err(), err))
	}
	home := strings.TrimSpace(string(out))
	if home == "" {
		return "", fmt.Errorf("wsl: home of %s: HOME is empty", distro)
	}
	return home, nil
}

// ToWindows converts a path on a mounted Windows drive, such as /mnt/c/x, to
// C:\x. It reports false for other paths.
func ToWindows(linuxPath string) (string, bool) {
	rest, ok := strings.CutPrefix(linuxPath, "/mnt/")
	if !ok || rest == "" || !isDrive(rest[0]) || (len(rest) > 1 && rest[1] != '/') {
		return "", false
	}
	tail := strings.TrimPrefix(rest[1:], "/")
	return strings.ToUpper(rest[:1]) + `:\` + strings.ReplaceAll(tail, "/", `\`), true
}

// ToWSL converts a drive path or a \\wsl.localhost path to the Linux path.
// It reports false for relative paths and other network paths.
func ToWSL(winPath string) (string, bool) {
	p := strings.ReplaceAll(winPath, `\`, "/")

	if unc, ok := strings.CutPrefix(p, "//"); ok {
		server, share, _ := strings.Cut(unc, "/")
		if !strings.EqualFold(server, "wsl.localhost") && !strings.EqualFold(server, "wsl$") {
			return "", false
		}
		distro, path, _ := strings.Cut(share, "/")
		if distro == "" {
			return "", false
		}
		return "/" + strings.TrimRight(path, "/"), true
	}

	if len(p) < 2 || !isDrive(p[0]) || p[1] != ':' || (len(p) > 2 && p[2] != '/') {
		return "", false
	}
	mount := "/mnt/" + strings.ToLower(p[:1])
	if tail := strings.Trim(p[2:], "/"); tail != "" {
		return mount + "/" + tail, true
	}
	return mount, true
}

func isDrive(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

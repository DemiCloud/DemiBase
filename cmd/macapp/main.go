// Command macapp puts a macOS program in an .app bundle and zips it. It runs on
// any system.
package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"image/png"
	"io"
	"os"
	"regexp"
	"strings"
)

const (
	description = "macapp: zip a macOS program as an .app bundle"
	usageLine   = "usage: macapp -name NAME -id ID -o FILE [-exe NAME] [-version VERSION] [-icon PNG] binary"
)

type options struct {
	name, id, exe, version, icon, out, binary string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	var o options
	fset := flag.NewFlagSet("macapp", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	fset.StringVar(&o.name, "name", "", "bundle name NAME")
	fset.StringVar(&o.id, "id", "", "bundle identifier ID")
	fset.StringVar(&o.exe, "exe", "", "program name NAME inside the bundle (default: bundle name)")
	fset.StringVar(&o.version, "version", "", "bundle version VERSION")
	fset.StringVar(&o.icon, "icon", "", "square PNG icon")
	fset.StringVar(&o.out, "o", "", "write the zip to FILE")
	fset.Usage = func() {
		fmt.Fprintf(stdout, "%s\n%s\n", description, usageLine)
		fset.VisitAll(func(f *flag.Flag) { fmt.Fprintf(stdout, "  -%-8s %s\n", f.Name, f.Usage) })
	}
	err := fset.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err == nil && (fset.NArg() != 1 || o.name == "" || o.id == "" || o.out == "") {
		err = errors.New(usageLine)
	}
	if err != nil {
		fmt.Fprintf(stderr, "macapp: %v\n", err)
		return 2
	}
	o.binary = fset.Arg(0)
	if o.exe == "" {
		o.exe = o.name
	}
	if err := bundle(o); err != nil {
		fmt.Fprintf(stderr, "macapp: %v\n", err)
		return 1
	}
	return 0
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

type entry struct {
	name string
	mode os.FileMode
	data []byte
}

func bundle(o options) error {
	for _, n := range []string{o.name, o.exe} {
		if n == "." || n == ".." || strings.ContainsAny(n, `/\`) {
			return fmt.Errorf("%q is not a file name", n)
		}
	}
	if !identifier.MatchString(o.id) {
		return fmt.Errorf("identifier %q is not a reverse domain name, such as org.example.tool", o.id)
	}
	program, err := os.ReadFile(o.binary)
	if err != nil {
		return err
	}
	info, err := os.Stat(o.binary)
	if err != nil {
		return err
	}
	var icon []byte
	if o.icon != "" {
		if icon, err = icns(o.icon); err != nil {
			return err
		}
	}

	root := o.name + ".app/Contents/"
	entries := []entry{
		{root + "Info.plist", 0o644, plist(o, icon != nil)},
		{root + "MacOS/" + o.exe, 0o755, program},
	}
	if icon != nil {
		entries = append(entries, entry{root + "Resources/icon.icns", 0o644, icon})
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		// The program's time, so that the same input gives the same zip.
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: info.ModTime()}
		h.SetMode(e.mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		if _, err := w.Write(e.data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(o.out, buf.Bytes(), 0o644)
}

// numeric matches the part of a version that macOS accepts: a leading v and
// anything after the numbers, as git describe adds, are dropped.
var numeric = regexp.MustCompile(`^v?(\d+\.\d+(\.\d+)?)`)

func plist(o options, hasIcon bool) []byte {
	version := "0.0.0"
	if m := numeric.FindStringSubmatch(o.version); m != nil {
		version = m[1]
	}
	pairs := [][2]string{
		{"CFBundleName", o.name},
		{"CFBundleIdentifier", o.id},
		{"CFBundleExecutable", o.exe},
		{"CFBundlePackageType", "APPL"},
		{"CFBundleShortVersionString", version},
		{"CFBundleVersion", version},
		// The oldest macOS that Go 1.26 supports.
		{"LSMinimumSystemVersion", "12.0"},
	}
	if hasIcon {
		pairs = append(pairs, [2]string{"CFBundleIconFile", "icon"})
	}

	var b bytes.Buffer
	b.WriteString(xml.Header)
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	for _, p := range pairs {
		b.WriteString("\t<key>" + p[0] + "</key>\n\t<string>")
		_ = xml.EscapeText(&b, []byte(p[1])) // writing to a Buffer cannot fail
		b.WriteString("</string>\n")
	}
	b.WriteString("\t<key>NSHighResolutionCapable</key>\n\t<true/>\n</dict>\n</plist>\n")
	return b.Bytes()
}

// iconTypes names the icns entry that holds a PNG of each size.
var iconTypes = map[int]string{
	16: "icp4", 32: "icp5", 64: "icp6", 128: "ic07", 256: "ic08", 512: "ic09", 1024: "ic10",
}

// icns wraps the PNG at path in an icon file. macOS scales it as needed.
func icns(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	kind, ok := iconTypes[c.Width]
	if !ok || c.Width != c.Height {
		return nil, fmt.Errorf("%s: %dx%d icon: need a square of 16, 32, 64, 128, 256, 512 or 1024", path, c.Width, c.Height)
	}
	out := binary.BigEndian.AppendUint32([]byte("icns"), uint32(16+len(data)))
	out = binary.BigEndian.AppendUint32(append(out, kind...), uint32(8+len(data)))
	return append(out, data...), nil
}

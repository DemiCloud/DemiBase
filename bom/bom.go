// Package bom lists what a program is built from: its bill of materials.
package bom

import (
	"runtime/debug"
	"strings"
)

// Component is one part of a program.
type Component struct {
	Name    string `json:"name" toml:"name" yaml:"name"`
	Version string `json:"version" toml:"version" yaml:"version"` // "" if unknown
	URL     string `json:"url" toml:"url" yaml:"url"`
	Missing bool   `json:"missing,omitempty" toml:"missing,omitempty" yaml:"missing,omitempty"` // this build doesn't carry it
}

// List returns extra, followed by Go and the modules linked into the running
// binary. Pass the parts Go doesn't know about, such as embedded programs and
// fonts, as extra.
func List(extra ...Component) []Component {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return extra
	}
	return append(extra[:len(extra):len(extra)], fromInfo(info)...)
}

func fromInfo(info *debug.BuildInfo) []Component {
	// Drop a toolchain experiment suffix, as in go1.26.0-X:nodwarf5.
	goVersion, _, _ := strings.Cut(strings.TrimPrefix(info.GoVersion, "go"), "-X:")
	list := []Component{{Name: "Go", Version: goVersion, URL: "https://go.dev"}}
	for _, m := range info.Deps {
		version := m.Version
		if m.Replace != nil {
			version = m.Replace.Version // "" for a local directory
		}
		list = append(list, Component{Name: m.Path, Version: version, URL: "https://pkg.go.dev/" + m.Path})
	}
	return list
}

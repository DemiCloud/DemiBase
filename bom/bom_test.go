package bom

import (
	"runtime/debug"
	"slices"
	"testing"
)

func TestFromInfo(t *testing.T) {
	got := fromInfo(&debug.BuildInfo{
		GoVersion: "go1.25.0-X:nodwarf5",
		Deps: []*debug.Module{
			{Path: "example.com/a/v2", Version: "v2.1.0"},
			{Path: "example.com/b", Version: "v1.0.0", Replace: &debug.Module{Path: "example.com/fork", Version: "v1.0.1"}},
			{Path: "example.com/c", Version: "v1.0.0", Replace: &debug.Module{Path: "../c"}},
		},
	})
	want := []Component{
		{Name: "Go", Version: "1.25.0", URL: "https://go.dev"},
		{Name: "example.com/a/v2", Version: "v2.1.0", URL: "https://pkg.go.dev/example.com/a/v2"},
		{Name: "example.com/b", Version: "v1.0.1", URL: "https://pkg.go.dev/example.com/b"},
		{Name: "example.com/c", URL: "https://pkg.go.dev/example.com/c"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestListKeepsExtraFirst(t *testing.T) {
	extra := make([]Component, 1, 8)
	extra[0] = Component{Name: "tool", Missing: true}
	got := List(extra...)
	if len(got) < 2 || got[0] != extra[0] || got[1].Name != "Go" {
		t.Errorf("got %+v", got)
	}
	if spare := extra[:2][1]; spare != (Component{}) {
		t.Errorf("caller's array changed: %+v", spare)
	}
}

package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const mainSrc = "package main\n\nfunc main() {}\n"

func TestExpandPattern(t *testing.T) {
	tests := []struct{ in, want string }{
		{"./cmd/*", "./cmd/..."},
		{"./cmd/...", "./cmd/..."},
		{"./cmd/a", "./cmd/a"},
		{"./x/*/y", "./x/*/y"},
	}
	for _, tt := range tests {
		if got := expandPattern(tt.in); got != tt.want {
			t.Errorf("expandPattern(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestPctChange(t *testing.T) {
	tests := []struct {
		base, size int64
		want       float64
	}{
		{100, 110, 10},
		{200, 150, -25},
		{100, 100, 0},
		{0, 50, 0},
	}
	for _, tt := range tests {
		if got := pctChange(tt.base, tt.size); got != tt.want {
			t.Errorf("pctChange(%d, %d) = %v, want %v", tt.base, tt.size, got, tt.want)
		}
	}
}

func TestLines(t *testing.T) {
	if got, want := sizeLine("a", 5, 2), "a: 5 bytes, 2 linked modules"; got != want {
		t.Errorf("sizeLine = %q, want %q", got, want)
	}
	if got, want := compareLine("a", 110, 100), "a: 110 bytes (base 100, +10.0%)"; got != want {
		t.Errorf("compareLine = %q, want %q", got, want)
	}
	if got, want := compareLine("a", 90, 100), "a: 90 bytes (base 100, -10.0%)"; got != want {
		t.Errorf("compareLine = %q, want %q", got, want)
	}
}

func TestGrowthWarning(t *testing.T) {
	tests := []struct {
		pct, warn float64
		want      string
	}{
		{10, 10, ""},
		{5, 10, ""},
		{10.5, 10, "::warning::a grew 10.5% (threshold 10%)"},
	}
	for _, tt := range tests {
		if got := growthWarning("a", tt.pct, tt.warn); got != tt.want {
			t.Errorf("growthWarning(%v, %v) = %q, want %q", tt.pct, tt.warn, got, tt.want)
		}
	}
}

func TestNewModules(t *testing.T) {
	tests := []struct {
		name       string
		base, head []string
		want       string
	}{
		{"mixed", []string{"a", "b"}, []string{"b", "d", "a", "c"}, "c,d"},
		{"none", []string{"a"}, []string{"a"}, ""},
		{"all", nil, []string{"x", "w"}, "w,x"},
		{"duplicates", nil, []string{"z", "z"}, "z"},
	}
	for _, tt := range tests {
		if got := strings.Join(newModules(tt.base, tt.head), ","); got != tt.want {
			t.Errorf("%s: newModules = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestParseArgsDefaults(t *testing.T) {
	o, err := parseArgs(nil, io.Discard)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if o.ldflags != "-s -w" {
		t.Errorf("ldflags = %q, want %q", o.ldflags, "-s -w")
	}
	if o.warn != 10 {
		t.Errorf("warn = %v, want 10", o.warn)
	}
	if o.base != "" || len(o.patterns) != 0 {
		t.Errorf("base = %q, patterns = %v, want empty", o.base, o.patterns)
	}
}

func TestHelp(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-h"}, &out, &errb); code != 0 {
		t.Fatalf("-h exit = %d, want 0", code)
	}
	if errb.Len() != 0 {
		t.Errorf("-h wrote to stderr: %q", errb.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	const flags = 6
	if len(lines) != 2+flags {
		t.Fatalf("-h gave %d lines, want %d:\n%s", len(lines), 2+flags, out.String())
	}
	if !strings.HasPrefix(lines[1], "usage: sizecheck ") {
		t.Errorf("usage line = %q", lines[1])
	}
	for _, l := range lines[2:] {
		if !strings.HasPrefix(l, "  -") {
			t.Errorf("flag line = %q", l)
		}
	}
}

func TestBadFlag(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-nosuch"}, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "sizecheck: flag provided but not defined: -nosuch") {
		t.Errorf("stderr = %q", errb.String())
	}
}

func mustWrite(t *testing.T, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustGit(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestRunEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	t.Chdir(dir)

	mustWrite(t, "go.mod", "module example.com/t\n\ngo 1.26\n")
	mustWrite(t, filepath.Join("cmd", "a", "main.go"), mainSrc)
	mustGit(t, "init", "-q")
	mustGit(t, "add", "-A")
	mustGit(t, "-c", "user.name=Test", "-c", "user.email=test@example.com",
		"-c", "commit.gpgsign=false", "commit", "-q", "-m", "init")
	mustWrite(t, filepath.Join("cmd", "b", "main.go"), mainSrc)

	var out, errb bytes.Buffer
	if code := run([]string{"-base", "HEAD"}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d, stderr: %s", code, errb.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2:\n%s", len(lines), out.String())
	}
	if !strings.HasPrefix(lines[0], "a: ") || !strings.Contains(lines[0], "base") {
		t.Errorf("a line = %q, want a comparison", lines[0])
	}
	if !strings.HasPrefix(lines[1], "b: ") || !strings.HasSuffix(lines[1], "(new)") {
		t.Errorf("b line = %q, want (new)", lines[1])
	}

	wt, err := exec.CommandContext(t.Context(), "git", "worktree", "list", "--porcelain").Output()
	if err != nil {
		t.Fatalf("git worktree list: %v", err)
	}
	if n := strings.Count(string(wt), "worktree "); n != 1 {
		t.Errorf("worktrees after run = %d, want 1 (base worktree not removed)", n)
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"-base", "nosuchref"}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d, stderr: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "sizecheck: base nosuchref not found; not comparing") {
		t.Errorf("stdout = %q, want not-found line", out.String())
	}
	if !strings.Contains(out.String(), "a: ") || strings.Contains(out.String(), "(base") {
		t.Errorf("stdout = %q, want uncompared lines", out.String())
	}
}

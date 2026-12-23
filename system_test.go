package demibase

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func put(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFindWithSystem(t *testing.T) {
	sys, user := t.TempDir(), t.TempDir()
	e := fakeEnv("linux", nil)
	e.userConfig = func() (string, error) { return user, nil }
	check := func(want Dirs) {
		t.Helper()
		got, err := findWithSystem(e, "myapp", sys, []string{"config.toml"})
		if err != nil || !samePaths(got, want) {
			t.Fatalf("got %+v, %v; want %+v", got, err, want)
		}
	}
	personal := linuxDefaults
	personal.Config = filepath.Join(user, "myapp")

	check(personal)

	put(t, filepath.Join(sys, "config.toml"))
	system := Dirs{
		Config:  sys,
		State:   "/var/lib/myapp",
		Data:    "/var/lib/myapp/data",
		Cache:   "/var/cache/myapp",
		Logs:    "/var/log/myapp",
		Runtime: "/run/myapp",
		System:  true,
	}
	check(system)

	// Windows does not take /s/one to be absolute.
	if runtime.GOOS != "windows" {
		e.getenv = func(k string) string {
			return map[string]string{"STATE_DIRECTORY": "/s/one:/s/two", "CACHE_DIRECTORY": "relative"}[k]
		}
		system.State, system.Data = "/s/one", "/s/one/data"
		check(system)
	}

	e.getenv = func(string) string { return "" }
	put(t, filepath.Join(user, "myapp", "config.toml"))
	check(personal)
}

func TestFindWithSystemIgnored(t *testing.T) {
	sys := t.TempDir()
	put(t, filepath.Join(sys, "config.toml"))
	for _, c := range []struct {
		goos, dir string
		names     []string
	}{
		{"windows", sys, []string{"config.toml"}},
		{"linux", "", []string{"config.toml"}},
		{"linux", sys, nil},
	} {
		d, err := findWithSystem(fakeEnv(c.goos, nil), "myapp", c.dir, c.names)
		if err != nil || d.System {
			t.Errorf("%+v: got %+v, %v", c, d, err)
		}
	}
	if _, err := findWithSystem(fakeEnv("linux", nil), "myapp", "etc/myapp", []string{"config.toml"}); err == nil {
		t.Error("relative folder: no error")
	}
}

func TestShareDir(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for bin, want := range map[string]string{
		"bin":   filepath.Join(root, "share", "myapp"),
		"sbin":  filepath.Join(root, "share", "myapp"),
		"tools": "",
	} {
		exe := filepath.Join(root, bin, "app")
		put(t, exe)
		e := fakeEnv("linux", nil)
		e.executable = func() (string, error) { return exe, nil }
		if got := shareDir(e, "myapp"); got != want {
			t.Errorf("%s: got %q, want %q", bin, got, want)
		}
	}
}

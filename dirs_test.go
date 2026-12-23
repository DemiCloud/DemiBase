package demibase

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// fakeEnv returns a host with the given GOOS and environment variables. Its
// executable does not exist, so portable mode is off unless a test changes it.
func fakeEnv(goos string, vars map[string]string) env {
	return env{
		goos:       goos,
		getenv:     func(k string) string { return vars[k] },
		home:       func() (string, error) { return "/home/u", nil },
		userConfig: func() (string, error) { return "/home/u/.config", nil },
		userCache:  func() (string, error) { return "/home/u/.cache", nil },
		executable: func() (string, error) { return "/nonexistent/bin/app", nil },
	}
}

// samePaths reports whether the folders match, whatever separator they use: the
// fake hosts are given slash paths, which Windows rewrites.
func samePaths(a, b Dirs) bool { return slashed(a) == slashed(b) }

func slashed(d Dirs) Dirs {
	for _, p := range []*string{&d.Config, &d.State, &d.Data, &d.Cache, &d.Logs, &d.Runtime, &d.Share} {
		*p = filepath.ToSlash(*p)
	}
	return d
}

// skipUnixPaths skips a fake Linux host that sets XDG folders: Windows does not
// take a path like /xs to be absolute, so they would be ignored.
func skipUnixPaths(t *testing.T, goos string, vars map[string]string) {
	t.Helper()
	if runtime.GOOS == "windows" && goos == "linux" && filepath.ToSlash(vars["XDG_STATE_HOME"]) == "/xs" {
		t.Skip("needs Unix absolute paths")
	}
}

var errFake = errors.New("lookup failed")

func failing() (string, error) { return "", errFake }

var linuxDefaults = Dirs{
	Config: "/home/u/.config/myapp",
	State:  "/home/u/.local/state/myapp",
	Data:   "/home/u/.local/share/myapp",
	Cache:  "/home/u/.cache/myapp",
	Logs:   "/home/u/.local/state/myapp/logs",
}

func TestFindFolders(t *testing.T) {
	tests := []struct {
		name string
		goos string
		vars map[string]string
		edit func(*env)
		want Dirs
	}{
		{
			name: "linux defaults",
			goos: "linux",
			want: linuxDefaults,
		},
		{
			name: "linux absolute XDG",
			goos: "linux",
			vars: map[string]string{"XDG_STATE_HOME": "/xs", "XDG_DATA_HOME": "/xd"},
			want: Dirs{
				Config: "/home/u/.config/myapp",
				State:  "/xs/myapp",
				Data:   "/xd/myapp",
				Cache:  "/home/u/.cache/myapp",
				Logs:   "/xs/myapp/logs",
			},
		},
		{
			name: "linux relative XDG ignored",
			goos: "linux",
			vars: map[string]string{"XDG_STATE_HOME": "state", "XDG_DATA_HOME": "../data"},
			want: linuxDefaults,
		},
		{
			name: "windows",
			goos: "windows",
			vars: map[string]string{"LOCALAPPDATA": "/loc"},
			edit: func(e *env) {
				e.userConfig = func() (string, error) { return "/roam", nil }
				e.userCache = func() (string, error) { return "/cache", nil }
			},
			want: Dirs{
				Config: "/roam/myapp",
				State:  "/loc/myapp",
				Data:   "/loc/myapp/data",
				Cache:  "/loc/myapp/cache",
				Logs:   "/loc/myapp/logs",
			},
		},
		{
			name: "darwin is not XDG",
			goos: "darwin",
			vars: map[string]string{"XDG_STATE_HOME": "/xs", "XDG_DATA_HOME": "/xd"},
			edit: func(e *env) {
				e.userConfig = func() (string, error) { return "/home/u/Library/Application Support", nil }
				e.userCache = func() (string, error) { return "/home/u/Library/Caches", nil }
			},
			want: Dirs{
				Config: "/home/u/Library/Application Support/myapp",
				State:  "/home/u/Library/Application Support/myapp",
				Data:   "/home/u/Library/Application Support/myapp",
				Cache:  "/home/u/Library/Caches/myapp",
				Logs:   "/home/u/Library/Application Support/myapp/logs",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			skipUnixPaths(t, tc.goos, tc.vars)
			e := fakeEnv(tc.goos, tc.vars)
			if tc.edit != nil {
				tc.edit(&e)
			}
			got, err := find(e, "myapp", nil)
			if err != nil {
				t.Fatalf("find: %v", err)
			}
			if !samePaths(got, tc.want) {
				t.Errorf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestFindFailedLookups(t *testing.T) {
	tests := []struct {
		name string
		goos string
		vars map[string]string
		edit func(*env)
		want Dirs
	}{
		{
			name: "linux all lookups fail",
			goos: "linux",
			edit: func(e *env) {
				e.home, e.userConfig, e.userCache = failing, failing, failing
			},
			want: Dirs{},
		},
		{
			name: "linux home fails but absolute XDG set",
			goos: "linux",
			vars: map[string]string{"XDG_STATE_HOME": "/xs", "XDG_DATA_HOME": "/xd"},
			edit: func(e *env) { e.home = failing },
			want: Dirs{
				Config: "/home/u/.config/myapp",
				State:  "/xs/myapp",
				Data:   "/xd/myapp",
				Cache:  "/home/u/.cache/myapp",
				Logs:   "/xs/myapp/logs",
			},
		},
		{
			name: "linux config lookup fails",
			goos: "linux",
			edit: func(e *env) { e.userConfig = failing },
			want: Dirs{
				State: "/home/u/.local/state/myapp",
				Data:  "/home/u/.local/share/myapp",
				Cache: "/home/u/.cache/myapp",
				Logs:  "/home/u/.local/state/myapp/logs",
			},
		},
		{
			name: "linux cache lookup returns empty",
			goos: "linux",
			edit: func(e *env) {
				e.userCache = func() (string, error) { return "", nil }
			},
			want: Dirs{
				Config: "/home/u/.config/myapp",
				State:  "/home/u/.local/state/myapp",
				Data:   "/home/u/.local/share/myapp",
				Logs:   "/home/u/.local/state/myapp/logs",
			},
		},
		{
			name: "windows without LOCALAPPDATA",
			goos: "windows",
			edit: func(e *env) { e.userConfig = failing },
			want: Dirs{Cache: "/home/u/.cache/myapp"},
		},
		{
			name: "darwin config lookup fails",
			goos: "darwin",
			edit: func(e *env) { e.userConfig = failing },
			want: Dirs{Cache: "/home/u/.cache/myapp"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			skipUnixPaths(t, tc.goos, tc.vars)
			e := fakeEnv(tc.goos, tc.vars)
			tc.edit(&e)
			got, err := find(e, "myapp", nil)
			if err != nil {
				t.Fatalf("find returned error for a failed lookup: %v", err)
			}
			if !samePaths(got, tc.want) {
				t.Errorf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestFindInvalidAndNestedIDs(t *testing.T) {
	e := fakeEnv("linux", nil)

	for _, id := range []string{"", ".", "..", "../x", "/abs", "a/../../b"} {
		if _, err := find(e, id, nil); err == nil {
			t.Errorf("id %q: expected error", id)
		}
	}

	got, err := find(e, "acme/tool", nil)
	if err != nil {
		t.Fatalf("nested id: %v", err)
	}
	if want := "/home/u/.config/acme/tool"; filepath.ToSlash(got.Config) != want {
		t.Errorf("Config = %q, want %q", got.Config, want)
	}
	if want := "/home/u/.local/state/acme/tool/logs"; filepath.ToSlash(got.Logs) != want {
		t.Errorf("Logs = %q, want %q", got.Logs, want)
	}
}

// makeInstall creates a real executable and config file inside a temp dir.
// It returns the executable path and its directory.
func makeInstall(t *testing.T) (string, string) {
	t.Helper()
	// Resolved, as find resolves the executable: a temp dir can be reached through
	// a link, or on Windows through a short name such as RUNNER~1.
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(tmp, "bin")
	mustMkdir(t, binDir)
	exe := filepath.Join(binDir, "app")
	mustWrite(t, exe, "")
	mustWrite(t, filepath.Join(binDir, "config.toml"), "")
	return exe, binDir
}

func TestFindPortable(t *testing.T) {
	exe, binDir := makeInstall(t)
	mustMkdir(t, filepath.Join(binDir, "conf.d")) // a directory does not count

	portable := Dirs{
		Config:   binDir,
		State:    filepath.Join(binDir, "state"),
		Data:     filepath.Join(binDir, "data"),
		Cache:    filepath.Join(binDir, "cache"),
		Logs:     filepath.Join(binDir, "state", "logs"),
		Runtime:  filepath.Join(binDir, "state", "run"),
		Share:    binDir,
		Portable: true,
	}

	// The executable is in a bin directory, so there is a share directory.
	installed := linuxDefaults
	installed.Share = filepath.Join(filepath.Dir(binDir), "share", "myapp")

	tests := []struct {
		name        string
		configNames []string
		want        Dirs
	}{
		{"config file found", []string{"missing.toml", "config.toml"}, portable},
		{"only a directory matches", []string{"conf.d"}, installed},
		{"no config names", nil, installed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := fakeEnv("linux", nil)
			e.executable = func() (string, error) { return exe, nil }
			got, err := find(e, "myapp", tc.configNames)
			if err != nil {
				t.Fatalf("find: %v", err)
			}
			if !samePaths(got, tc.want) {
				t.Errorf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestFindPortableFollowsSymlink(t *testing.T) {
	_, binDir := makeInstall(t)
	linkDir := filepath.Join(filepath.Dir(binDir), "links")
	mustMkdir(t, linkDir)
	link := filepath.Join(linkDir, "app")
	mustSymlink(t, filepath.Join("..", "bin", "app"), link)

	resolved, err := filepath.EvalSymlinks(binDir)
	if err != nil {
		t.Fatal(err)
	}

	e := fakeEnv("linux", nil)
	e.executable = func() (string, error) { return link, nil }
	got, err := find(e, "myapp", []string{"config.toml"})
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if !got.Portable || got.Config != resolved {
		t.Errorf("Config = %q (portable %v), want portable at %q", got.Config, got.Portable, resolved)
	}
}

func TestFindExecutableFailureIsNotPortable(t *testing.T) {
	_, binDir := makeInstall(t)

	tests := []struct {
		name string
		exe  func() (string, error)
	}{
		{"executable returns error", func() (string, error) { return "", errFake }},
		{"executable path missing", func() (string, error) { return filepath.Join(binDir, "gone"), nil }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := fakeEnv("linux", nil)
			e.executable = tc.exe
			got, err := find(e, "myapp", []string{"config.toml"})
			if err != nil {
				t.Fatalf("find returned error, want not portable: %v", err)
			}
			if !samePaths(got, linuxDefaults) {
				t.Errorf("got %+v, want installed defaults", got)
			}
		})
	}
}

func listTree(t *testing.T, root string) []string {
	t.Helper()
	var paths []string
	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		paths = append(paths, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

func TestFindCreatesNothing(t *testing.T) {
	root := t.TempDir()
	exe, _ := makeInstall(t)
	e := fakeEnv("linux", nil)
	e.home = func() (string, error) { return filepath.Join(root, "home"), nil }
	e.userConfig = func() (string, error) { return filepath.Join(root, "cfg"), nil }
	e.userCache = func() (string, error) { return filepath.Join(root, "cache"), nil }
	e.executable = func() (string, error) { return exe, nil }

	before := listTree(t, root)
	if _, err := find(e, "myapp", []string{"missing.toml"}); err != nil {
		t.Fatalf("find: %v", err)
	}
	after := listTree(t, root)

	if len(before) != len(after) {
		t.Fatalf("find changed the disk: before %v, after %v", before, after)
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("find changed the disk: before %v, after %v", before, after)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "home")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("find created a directory")
	}
}

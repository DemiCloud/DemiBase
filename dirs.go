package demibase

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Dirs holds an application's folders. A field is "" if the system has no
// such place.
type Dirs struct {
	Config, State, Data, Cache, Logs string
	// Runtime holds sockets and other files that do not outlive a restart.
	Runtime string
	// Share holds read-only files installed with the application.
	Share            string
	Portable, System bool
}

// env abstracts the host environment so that find can be tested.
type env struct {
	goos       string
	getenv     func(string) string
	home       func() (string, error)
	userConfig func() (string, error)
	userCache  func() (string, error)
	executable func() (string, error)
}

// Find resolves an application's per-user folders. It creates nothing on disk.
// Portable mode is used when any of configNames is a regular file next to the
// executable.
func Find(id string, configNames ...string) (Dirs, error) {
	return find(realEnv(), id, configNames)
}

// find resolves an application's per-user folders using the given environment.
func find(e env, id string, configNames []string) (Dirs, error) {
	if id == "" || id == "." || !filepath.IsLocal(filepath.FromSlash(id)) {
		return Dirs{}, fmt.Errorf("invalid id: %q", id)
	}

	if dir, ok := executableDir(e); ok {
		for _, name := range configNames {
			info, err := os.Stat(filepath.Join(dir, name))
			if err == nil && info.Mode().IsRegular() {
				return portableDirs(dir), nil
			}
		}
	}

	return installedDirs(e, id), nil
}

// executableDir returns the directory of the executable with symlinks resolved.
// It reports false if the executable cannot be found, which means not portable.
func executableDir(e env) (string, bool) {
	exe, err := e.executable()
	if err != nil || exe == "" {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil || resolved == "" {
		return "", false
	}
	return filepath.Dir(resolved), true
}

// portableDirs returns the folders used when the application runs from dir.
func portableDirs(dir string) Dirs {
	state := filepath.Join(dir, "state")
	return Dirs{
		Config:   dir,
		State:    state,
		Data:     filepath.Join(dir, "data"),
		Cache:    filepath.Join(dir, "cache"),
		Logs:     filepath.Join(state, "logs"),
		Runtime:  filepath.Join(state, "run"),
		Share:    dir,
		Portable: true,
	}
}

// installedDirs returns the per-user folders for an installed application.
func installedDirs(e env, id string) Dirs {
	var d Dirs

	if config := lookup(e.userConfig); config != "" {
		d.Config = filepath.Join(config, id)
	}
	if cache := lookup(e.userCache); cache != "" {
		d.Cache = filepath.Join(cache, id)
	}

	switch e.goos {
	case "windows":
		if local := e.getenv("LOCALAPPDATA"); local != "" {
			d.State = filepath.Join(local, id)
			d.Data = filepath.Join(d.State, "data")
			// UserCacheDir is LOCALAPPDATA itself, so keep the cache apart
			// from state and data: it can be deleted at any time.
			d.Cache = filepath.Join(d.State, "cache")
		}
	case "linux":
		home := lookup(e.home)
		d.State = xdgPath(e.getenv("XDG_STATE_HOME"), home, filepath.Join(".local", "state"), id)
		d.Data = xdgPath(e.getenv("XDG_DATA_HOME"), home, filepath.Join(".local", "share"), id)
		if run := e.getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(run) {
			d.Runtime = filepath.Join(run, id)
		}
		d.Share = shareDir(e, id)
	default:
		// macOS and other systems: State and Data live with Config.
		d.State = d.Config
		d.Data = d.Config
	}

	if d.State != "" {
		d.Logs = filepath.Join(d.State, "logs")
	}
	return d
}

// xdgPath returns xdg/id when xdg is absolute. Otherwise it returns
// home/rel/id, or "" when home is also unknown. Relative xdg values are ignored.
func xdgPath(xdg, home, rel, id string) string {
	if filepath.IsAbs(xdg) {
		return filepath.Join(xdg, id)
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, rel, id)
}

// lookup calls f and returns its value, or "" if f fails or is nil.
func lookup(f func() (string, error)) string {
	if f == nil {
		return ""
	}
	v, err := f()
	if err != nil {
		return ""
	}
	return v
}

// realEnv returns the environment of the running process.
func realEnv() env {
	return env{
		goos:       runtime.GOOS,
		getenv:     os.Getenv,
		home:       os.UserHomeDir,
		userConfig: os.UserConfigDir,
		userCache:  os.UserCacheDir,
		executable: os.Executable,
	}
}

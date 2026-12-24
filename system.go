package demibase

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// FindWithSystem is Find for an application that also supports a system
// install on Linux, with its config in systemConfig, such as "/etc/tool".
// The system folders are used when one of configNames is a regular file in
// systemConfig, unless the application is portable or the user has one of
// those files in their own config folder. A system config that may not be
// read is an error. An empty systemConfig, and other systems, act like Find.
// It creates nothing on disk.
func FindWithSystem(id, systemConfig string, configNames ...string) (Dirs, error) {
	return findWithSystem(realEnv(), id, systemConfig, configNames)
}

func findWithSystem(e env, id, systemConfig string, configNames []string) (Dirs, error) {
	d, err := find(e, id, configNames)
	if err != nil || d.Portable || systemConfig == "" || e.goos != "linux" {
		return d, err
	}
	if !filepath.IsAbs(systemConfig) {
		return Dirs{}, fmt.Errorf("system config folder is not absolute: %q", systemConfig)
	}
	if d.Config != "" {
		// An unreadable personal config still counts as the user's choice.
		if ok, err := hasFile(d.Config, configNames); ok || err != nil {
			return d, nil //nolint:nilerr // see above
		}
	}
	ok, err := hasFile(systemConfig, configNames)
	if err != nil {
		return Dirs{}, err
	}
	if !ok {
		return d, nil
	}
	return systemDirs(e, d, id, filepath.Clean(systemConfig)), nil
}

// hasFile reports whether one of names is a regular file in dir. The error is
// set only when permissions prevent the check.
func hasFile(dir string, names []string) (bool, error) {
	var denied error
	for _, name := range names {
		info, err := os.Stat(filepath.Join(dir, name))
		if err == nil && info.Mode().IsRegular() {
			return true, nil
		}
		if errors.Is(err, fs.ErrPermission) {
			denied = err
		}
	}
	return false, denied
}

// systemDirs returns the folders of a system install. The folders that systemd
// made for the service take priority. Share is the same as for any install.
func systemDirs(e env, user Dirs, id, config string) Dirs {
	dir := func(variable, parent string) string {
		first, _, _ := strings.Cut(e.getenv(variable), ":")
		if filepath.IsAbs(first) {
			return first
		}
		return filepath.Join(parent, id)
	}
	state := dir("STATE_DIRECTORY", "/var/lib")
	return Dirs{
		Config:  config,
		State:   state,
		Data:    filepath.Join(state, "data"),
		Cache:   dir("CACHE_DIRECTORY", "/var/cache"),
		Logs:    dir("LOGS_DIRECTORY", "/var/log"),
		Runtime: dir("RUNTIME_DIRECTORY", "/run"),
		Share:   user.Share,
		System:  true,
	}
}

// shareDir returns <prefix>/share/id for a program in <prefix>/bin or
// <prefix>/sbin, else "".
func shareDir(e env, id string) string {
	bin, ok := executableDir(e)
	if !ok {
		return ""
	}
	if base := filepath.Base(bin); base != "bin" && base != "sbin" {
		return ""
	}
	prefix := filepath.Dir(bin)
	if prefix == string(filepath.Separator) {
		prefix = "/usr" // /bin and /sbin keep their shared files in /usr/share
	}
	return filepath.Join(prefix, "share", id)
}

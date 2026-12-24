package demibase

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// maxSymlinks is the number of symbolic links WriteFile follows before failing.
const maxSymlinks = 40

// WriteFile atomically replaces the file at path with data and sets its
// permissions to perm. A symbolic link at path is kept, and its target is
// replaced. A dangling link gets its target created. The parent directory is
// created with mode 0700 if it is missing.
//
// Windows has no Unix modes. There, a perm that gives nothing to group or others
// also limits the file to the current user, SYSTEM and Administrators, where the
// volume supports access lists. See CheckPrivate.
func WriteFile(path string, data []byte, perm fs.FileMode) error {
	if path == "" {
		return errors.New("empty path")
	}

	target, err := resolveLinks(path)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	tmp, err := os.CreateTemp(parent, ".*.tmp")
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()

	restrict(tmpName, perm) // before the data is in the file
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	done = true
	syncDir(parent)
	return nil
}

// syncDir makes a rename in dir survive a power cut, where the system can sync a
// folder. The file is already in place, so a failure is not reported.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// readConfig is os.ReadFile without a leading UTF-8 byte order mark, which some
// Windows editors add and the decoders reject.
func readConfig(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	return bytes.TrimPrefix(data, []byte("\ufeff")), err
}

// resolveLinks follows symbolic links starting at path and returns the final
// path. A final path that does not exist is returned as is, so a dangling link
// resolves to the path it points at. Relative link targets start from the folder
// the link is really in, which may not be the one in its path.
func resolveLinks(path string) (string, error) {
	target := path
	for links := 0; ; links++ {
		info, err := os.Lstat(target)
		if errors.Is(err, fs.ErrNotExist) {
			return target, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			return target, nil
		}
		if links == maxSymlinks {
			return "", errors.New("too many levels of symbolic links")
		}
		dest, err := os.Readlink(target)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(dest) {
			dir, _ := filepath.Split(target)
			if runtime.GOOS == "windows" {
				// Windows drops ".." from a link by name, as Join does.
				dest = filepath.Join(realDir(dir), dest)
			} else {
				// Not Join: it drops ".." before the links ahead of it are followed.
				dest = realDir(dir) + string(os.PathSeparator) + dest
			}
		}
		dir, name := filepath.Split(dest)
		target = filepath.Join(realDir(dir), name)
	}
}

// realDir returns dir with its symbolic links followed, or dir itself when that
// fails, as it does for a folder that does not exist yet.
func realDir(dir string) string {
	if dir == "" {
		dir = "."
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		return resolved
	}
	return dir
}

// LoadTOML loads a TOML file into v. A missing file is not an error, and v is
// left untouched.
func LoadTOML(path string, v any) error {
	data, err := readConfig(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := toml.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// LoadTOMLStrict is LoadTOML, but a key with no matching field in v is an
// error. Keys match fields without regard to case. A key missing from the file
// leaves its field as it was: set defaults in v before loading, or use pointer
// fields to tell a missing key from a zero value.
func LoadTOMLStrict(path string, v any) error {
	data, err := readConfig(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	err = toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(v)
	if strict, ok := errors.AsType[*toml.StrictMissingError](err); ok {
		// Name the keys only: the library's own report quotes the file, which
		// may hold secrets.
		keys := make([]string, len(strict.Errors))
		for i, e := range strict.Errors {
			row, _ := e.Position()
			keys[i] = fmt.Sprintf("%q (line %d)", strings.Join(e.Key(), "."), row)
		}
		return fmt.Errorf("%s: unknown keys: %s", path, strings.Join(keys, ", "))
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// SaveTOML atomically saves v to a TOML file with mode 0600. If the file
// already exists, its old content is first copied to path + ".bak".
func SaveTOML(path string, v any) error {
	data, err := toml.Marshal(v)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	old, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := WriteFile(path+".bak", old, 0o600); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s: %w", path, err)
	}

	return WriteFile(path, data, 0o600)
}

// LoadJSON loads a JSON file into v. A missing file is not an error, and v is
// left untouched.
func LoadJSON(path string, v any) error {
	data, err := readConfig(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// LoadJSONStrict is LoadJSON, but a key with no matching field in v is an
// error, and so is anything after the first JSON value. Missing keys behave as
// in LoadTOMLStrict.
func LoadJSONStrict(path string, v any) error {
	data, err := readConfig(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%s: data after the JSON value", path)
	}
	return nil
}

// SaveJSON atomically saves v to a JSON file with 2-space indentation, a
// trailing newline and mode 0600. It writes no backup.
func SaveJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	data = append(data, '\n')
	return WriteFile(path, data, 0o600)
}

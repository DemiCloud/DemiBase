package demibase

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/pelletier/go-toml/v2"
)

// maxSymlinks is the number of symbolic links WriteFile follows before failing.
const maxSymlinks = 40

// WriteFile atomically replaces the file at path with data and sets its
// permissions to perm. A symbolic link at path is kept, and its target is
// replaced. A dangling link gets its target created. The parent directory is
// created with mode 0700 if it is missing.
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
	return nil
}

// resolveLinks follows symbolic links starting at path and returns the final
// path. A final path that does not exist is returned as is, so a dangling link
// resolves to the path it points at. Relative link targets are joined onto the
// directory of the link.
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
			dest = filepath.Join(filepath.Dir(target), dest)
		}
		target = dest
	}
}

// LoadTOML loads a TOML file into v. A missing file is not an error, and v is
// left untouched.
func LoadTOML(path string, v any) error {
	data, err := os.ReadFile(path)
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
	data, err := os.ReadFile(path)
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

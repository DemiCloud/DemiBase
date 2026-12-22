package demibase

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const crashPathEnv = "DEMIBASE_TEST_CRASH_PATH"

func TestCaptureCrashesEmptyPath(t *testing.T) {
	if _, err := CaptureCrashes(""); err == nil {
		t.Fatal("want error for empty path")
	}
}

func TestCaptureCrashesStop(t *testing.T) {
	for name, existing := range map[string]string{
		"new file is removed": "",
		"old content is kept": "earlier crash\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "logs", "crash.log")
			if existing != "" {
				if err := WriteFile(path, []byte(existing), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			stop, err := CaptureCrashes(path)
			if err != nil {
				t.Fatal(err)
			}
			stop()

			data, err := os.ReadFile(path)
			if existing == "" {
				if !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("empty file remains: %v", err)
				}
				return
			}
			if err != nil || string(data) != existing {
				t.Fatalf("content %q, error %v", data, err)
			}
		})
	}
}

func TestCaptureCrashesPanic(t *testing.T) {
	if path := os.Getenv(crashPathEnv); path != "" {
		if _, err := CaptureCrashes(path); err != nil {
			t.Fatal(err)
		}
		go panic("test panic message")
		select {}
	}

	path := filepath.Join(t.TempDir(), "crash.log")
	cmd := exec.Command(os.Args[0], "-test.run=^TestCaptureCrashesPanic$")
	cmd.Env = append(os.Environ(), crashPathEnv+"="+path)
	if err := cmd.Run(); err == nil {
		t.Fatal("child did not crash")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "test panic message") {
		t.Fatalf("panic missing from log: %q", data)
	}
}

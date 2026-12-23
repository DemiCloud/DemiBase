package demibase

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadStrict(t *testing.T) {
	type config struct {
		Name string `toml:"name" json:"name"`
		Port int    `toml:"port" json:"port"`
	}
	tests := []struct {
		name, file, data, wantErr string
	}{
		{"toml ok", "a.toml", "name = 'a'\n", ""},
		{"toml unknown", "a.toml", "nmae = 'hunter2'\nx = 1\n", `"nmae" (line 1), "x" (line 2)`},
		{"toml syntax", "a.toml", "name =\n", "a.toml"},
		{"json ok", "a.json", `{"name":"a"}`, ""},
		{"json unknown", "a.json", `{"nmae":"a"}`, `unknown field "nmae"`},
		{"json trailing", "a.json", `{"name":"a"} {}`, "data after"},
		{"missing file", "none.toml", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.file)
			if tc.data != "" {
				if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			load := LoadTOMLStrict
			if filepath.Ext(path) == ".json" {
				load = LoadJSONStrict
			}
			c := config{Port: 80}
			err := load(path, &c)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatal(err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error %v, want %q", err, tc.wantErr)
			case err != nil && strings.Contains(err.Error(), "hunter2"):
				t.Fatalf("error quotes a value: %v", err)
			}
			if c.Port != 80 {
				t.Errorf("default lost: %d", c.Port)
			}
		})
	}
}

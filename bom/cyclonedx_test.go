package bom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAddToCycloneDX(t *testing.T) {
	extra := []Component{
		{Name: "tool", Version: "1.0", URL: "https://example.com/tool"},
		{Name: "font"},
		{Name: "absent", Missing: true},
	}
	const added = `{"type":"library","name":"tool","version":"1.0","externalReferences":[{"type":"website","url":"https://example.com/tool"}]},{"type":"library","name":"font"}`

	tests := []struct {
		name, in, want string // want "" means an error
		comps          []Component
	}{
		{"appends", `{"bomFormat":"CycloneDX","serial":12345678901234567890,"components":[{"name":"mod"}]}`,
			`{"bomFormat":"CycloneDX","serial":12345678901234567890,"components":[{"name":"mod"},` + added + `]}`, extra},
		{"no components yet", `{"bomFormat":"CycloneDX"}`,
			`{"bomFormat":"CycloneDX","components":[` + added + `]}`, extra},
		{"nothing to add", `{"bomFormat":"CycloneDX"}`, `{"bomFormat":"CycloneDX"}`, nil},
		{"other format", `{"spdxVersion":"SPDX-2.3"}`, "", extra},
		{"not JSON", `<bom/>`, "", extra},
		{"unnamed", `{"bomFormat":"CycloneDX"}`, "", []Component{{Version: "1"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "tool.cdx.json")
			if err := os.WriteFile(path, []byte(test.in), 0o644); err != nil {
				t.Fatal(err)
			}
			err := AddToCycloneDX(path, test.comps...)
			got, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if test.want == "" {
				if err == nil || string(got) != test.in {
					t.Fatalf("err = %v, file = %s; want an error and no change", err, got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(parsed(t, got), parsed(t, []byte(test.want))) {
				t.Errorf("got %s\nwant %s", got, test.want)
			}
		})
	}
}

func parsed(t *testing.T, data []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

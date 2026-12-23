package bom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

type cdxComponent struct {
	Type    string         `json:"type"`
	Name    string         `json:"name"`
	Version string         `json:"version,omitempty"`
	Refs    []cdxReference `json:"externalReferences,omitempty"`
}

type cdxReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// AddToCycloneDX adds comps to the CycloneDX JSON file at path, for the parts
// of a program that a Go SBOM tool cannot see. Components marked Missing are
// left out. The rest of the document keeps its content, though not its layout.
func AddToCycloneDX(path string, comps ...Component) error {
	if err := addToCycloneDX(path, comps); err != nil {
		return fmt.Errorf("bom: %s: %w", path, err)
	}
	return nil
}

func addToCycloneDX(path string, comps []Component) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if string(doc["bomFormat"]) != `"CycloneDX"` {
		return errors.New("not a CycloneDX JSON document")
	}
	var list []json.RawMessage
	if old, ok := doc["components"]; ok {
		if err := json.Unmarshal(old, &list); err != nil {
			return fmt.Errorf("components: %w", err)
		}
	}
	for _, c := range comps {
		if c.Missing {
			continue
		}
		if c.Name == "" {
			return errors.New("component with no name")
		}
		add := cdxComponent{Type: "library", Name: c.Name, Version: c.Version}
		if c.URL != "" {
			add.Refs = []cdxReference{{"website", c.URL}}
		}
		raw, err := json.Marshal(add)
		if err != nil {
			return err
		}
		list = append(list, raw)
	}
	if len(list) > 0 {
		if doc["components"], err = json.Marshal(list); err != nil {
			return err
		}
	}

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	return os.WriteFile(path, out.Bytes(), 0o644)
}

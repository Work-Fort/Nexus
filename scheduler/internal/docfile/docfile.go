// Package docfile reads a document that a person wrote as JSON or as YAML and returns it
// as JSON, so that everything after it has one format to check.
package docfile

import (
	"bytes"
	"encoding/json"
	"errors"

	"go.yaml.in/yaml/v3"
)

// ToJSON returns raw as JSON. Text that starts with "{" is taken as JSON already.
func ToJSON(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("the file is empty")
	}
	if trimmed[0] == '{' {
		if !json.Valid(trimmed) {
			return nil, errors.New("the file is not valid JSON")
		}
		return trimmed, nil
	}
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("the file is not valid YAML")
	}
	if _, ok := doc.(map[string]any); !ok {
		return nil, errors.New("the file must hold one object (a mapping)")
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, errors.New("the file uses keys that are not text")
	}
	return out, nil
}

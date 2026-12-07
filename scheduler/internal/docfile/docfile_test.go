package docfile_test

import (
	"encoding/json"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/docfile"
)

func TestToJSON(t *testing.T) {
	yaml := "states:\n  - name: a\n    description: one\n    server:\n      flags:\n        \"--sessions\": 8\n        \"--bare\": true\n        \"--gone\": null\ndefault: a\n"
	out, err := docfile.ToJSON([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		States []struct {
			Name   string
			Server struct{ Flags map[string]any }
		}
		Default string
	}
	if err := json.Unmarshal(out, &doc); err != nil || doc.Default != "a" || len(doc.States) != 1 {
		t.Fatalf("%s %v", out, err)
	}
	flags := doc.States[0].Server.Flags
	if flags["--sessions"] != 8.0 || flags["--bare"] != true || flags["--gone"] != nil || len(flags) != 3 {
		t.Errorf("flags %v", flags)
	}
	if out, err := docfile.ToJSON([]byte(` {"a": 1} `)); err != nil || string(out) != `{"a": 1}` {
		t.Errorf("JSON passes through: %s %v", out, err)
	}
	for what, text := range map[string]string{"empty": "  ", "broken JSON": "{", "a list": "- a\n- b\n", "broken YAML": "a: [1,\n", "a number key": "1: a\n"} {
		if _, err := docfile.ToJSON([]byte(text)); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

package client

import (
	"encoding/json"
	"testing"
)

func TestWithKindSetsAndOverridesTheKind(t *testing.T) {
	for _, doc := range []string{`{"owner":"o"}`, `{"owner":"o","kind":"eval"}`} {
		b, err := withKind([]byte(doc), "speed")
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil || m["kind"] != "speed" || m["owner"] != "o" {
			t.Errorf("%s -> %s %v", doc, b, err)
		}
	}
	if b, _ := withKind([]byte(`{"owner":"o"}`), ""); string(b) != `{"owner":"o"}` {
		t.Errorf("no flag changes the document: %s", b)
	}
	if _, err := withKind([]byte(`[1]`), "speed"); err == nil {
		t.Error("a document that is not an object was accepted")
	}
}

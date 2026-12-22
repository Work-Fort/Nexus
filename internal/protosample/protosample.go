// SPDX-License-Identifier: Apache-2.0

// Package protosample loads the JSON samples shipped with the pinned
// github.com/Work-Fort/Proto module (samples/<package>/<version>/*.json), so
// tests can check that what Nexus sends has the shape Proto documents.
package protosample

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

const module = "github.com/Work-Fort/Proto"

var (
	dirOnce sync.Once
	dir     string
	dirErr  error
)

// moduleDir is the pinned Proto module's directory in the module cache.
func moduleDir() (string, error) {
	dirOnce.Do(func() {
		out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", module).Output()
		if err != nil {
			dirErr = err
			return
		}
		dir = strings.TrimSpace(string(out))
	})
	return dir, dirErr
}

// Load reads samples/<name> (for example "nexus/v1/vm_ref_held.json") from the
// pinned Proto module and decodes it as JSON.
func Load(t testing.TB, name string) map[string]any {
	t.Helper()
	d, err := moduleDir()
	if err != nil || d == "" {
		t.Fatalf("locate %s: %v", module, err)
	}
	b, err := os.ReadFile(filepath.Join(d, "samples", filepath.FromSlash(name)))
	if err != nil {
		t.Fatalf("read Proto sample: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("decode Proto sample %s: %v", name, err)
	}
	return m
}

// SameShape fails t unless got has every key of want with a value of the same
// JSON type, recursively through objects. Extra keys in got are allowed
// (Nexus's REST objects carry more than Proto's).
func SameShape(t testing.TB, what string, want, got map[string]any) {
	t.Helper()
	for _, k := range sortedKeys(want) {
		g, ok := got[k]
		if !ok {
			t.Errorf("%s: missing %q (got keys %v)", what, k, sortedKeys(got))
			continue
		}
		w := want[k]
		if wm, ok := w.(map[string]any); ok {
			gm, ok := g.(map[string]any)
			if !ok {
				t.Errorf("%s.%s: got %T, want an object", what, k, g)
				continue
			}
			SameShape(t, what+"."+k, wm, gm)
			continue
		}
		if jsonType(w) != jsonType(g) {
			t.Errorf("%s.%s: got %s %v, want %s like %v", what, k, jsonType(g), g, jsonType(w), w)
		}
	}
}

func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64, json.Number:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

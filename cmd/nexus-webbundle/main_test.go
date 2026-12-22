// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// copyTree copies the plain static site fixture so the outputs land beside it.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestRunStaticSite indexes a plain HTML/JS/CSS build with launch metadata from a
// generic nexus-launch.json.
func TestRunStaticSite(t *testing.T) {
	work, proj := t.TempDir(), t.TempDir()
	dir := filepath.Join(work, "web")
	copyTree(t, "../../pkg/webbundle/testdata/static-site", dir)
	if err := os.WriteFile(filepath.Join(proj, "nexus-launch.json"), []byte(`{"title":"Docs site"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--dir", dir, "--project", proj}); err != nil {
		t.Fatal(err)
	}
	var idx struct{ Files []struct{ Path string } }
	b, err := os.ReadFile(filepath.Join(work, "web-index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &idx); err != nil || len(idx.Files) != 3 {
		t.Fatalf("index = %s (%v)", b, err)
	}
	var launch map[string]any
	// The launch metadata lands inside the bundle dir, and the index does not list it.
	for _, f := range idx.Files {
		if f.Path == "workfort-bundle.json" {
			t.Error("index lists workfort-bundle.json")
		}
	}
	b, err = os.ReadFile(filepath.Join(dir, "workfort-bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &launch); err != nil || launch["entry_point"] != "index.html" || launch["title"] != "Docs site" {
		t.Fatalf("launch = %s (%v)", b, err)
	}
	// A build that already holds a workfort-bundle.json is refused (here: the one
	// the first run wrote).
	if err := run([]string{"--dir", dir}); err == nil {
		t.Error("existing workfort-bundle.json: want error")
	}
	if err := os.Remove(filepath.Join(dir, "workfort-bundle.json")); err != nil {
		t.Fatal(err)
	}
	// The index may not be written into the bundle itself.
	if err := run([]string{"--dir", dir, "--index", filepath.Join(dir, "i.json")}); err == nil {
		t.Error("index inside the bundle: want error")
	}
	if err := run([]string{}); err == nil {
		t.Error("no --dir: want error")
	}
}

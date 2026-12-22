// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRedot stands in for the editor: on --export-release it writes what $FAKE_MODE says.
const fakeRedot = `#!/bin/sh
for a; do last=$a; done
case " $* " in *" --export-release "*) ;; *) exit 0 ;; esac
d=$(dirname "$last")
case "$FAKE_MODE" in
  ok) for e in html js wasm pck png; do echo "$e" >"$d/index.$e"; done ;;
  nothing) ;;
  many) echo x >"$d/index.html"; i=0; while [ $i -lt 300 ]; do echo $i >"$d/f$i.js"; i=$((i+1)); done ;;
  fail) exit 3 ;;
esac
`

func setup(t *testing.T) (bin, project string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bin = t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "nexus-webbundle"), ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(bin, "redot"), []byte(fakeRedot), 0o755); err != nil {
		t.Fatal(err)
	}
	project = t.TempDir()
	src, _ := filepath.Abs("../../testdata/redot/minimal-2d")
	for _, f := range []string{"project.godot", "export_presets.cfg", "nexus-launch.json"} {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return bin, project
}

func runScript(t *testing.T, bin, mode string, args ...string) (string, error) {
	t.Helper()
	script, _ := filepath.Abs("../../images/redot-export/redot-web-export")
	cmd := exec.Command("sh", append([]string{script}, args...)...)
	cmd.Env = append(os.Environ(), "REDOT_BIN="+filepath.Join(bin, "redot"), "NEXUS_WEBBUNDLE_BIN="+filepath.Join(bin, "nexus-webbundle"), "FAKE_MODE="+mode)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestEntryScript(t *testing.T) {
	bin, project := setup(t)
	art := t.TempDir()
	out := filepath.Join(art, "web")
	// A stale file from an earlier run must not end up in the bundle.
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "stale.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if o, err := runScript(t, bin, "ok", "--project", project, "--out", out); err != nil {
		t.Fatalf("script: %v\n%s", err, o)
	}
	var idx struct {
		Files []struct {
			Path, Sha256, MediaType string
			Size                    json.Number
		}
	}
	b, err := os.ReadFile(filepath.Join(art, "web-index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &idx); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range idx.Files {
		paths = append(paths, f.Path)
	}
	if got := strings.Join(paths, ","); got != "index.html,index.js,index.pck,index.png,index.wasm" {
		t.Errorf("index paths = %s", got)
	}
	var launch map[string]any
	b, err = os.ReadFile(filepath.Join(art, "launch.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &launch); err != nil {
		t.Fatal(err)
	}
	if launch["entry_point"] != "index.html" || launch["title"] != "Minimal 2D" {
		t.Errorf("launch = %v", launch)
	}
}

func TestEntryScriptRefuses(t *testing.T) {
	bin, project := setup(t)
	noPresets := t.TempDir()
	if err := os.WriteFile(filepath.Join(noPresets, "project.godot"), []byte("config_version=5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, mode, want string
		args             []string
	}{
		{"no presets file", "ok", "export_presets.cfg not found", []string{"--project", noPresets}},
		{"no such preset", "ok", `export preset "Android" not found`, []string{"--project", project, "--preset", "Android"}},
		{"nothing written", "nothing", "wrote no", []string{"--project", project}},
		{"export fails", "fail", "export of preset", []string{"--project", project}},
		{"too many files", "many", "more than 256 files", []string{"--project", project}},
		{"bad arg", "ok", "unknown argument", []string{"--bogus"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := append([]string{"--out", filepath.Join(t.TempDir(), "web")}, c.args...)
			o, err := runScript(t, bin, c.mode, args...)
			if err == nil || !strings.Contains(o, c.want) {
				t.Fatalf("err = %v, output %q, want failure containing %q", err, o, c.want)
			}
		})
	}
}

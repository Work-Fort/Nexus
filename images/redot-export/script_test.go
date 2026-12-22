// SPDX-License-Identifier: Apache-2.0

// Package redotexport holds the tests of the example Redot web export image's entry
// script. The image is one example toolchain image; no Nexus code depends on it.
package redotexport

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
  many) for e in html js wasm pck; do echo "$e" >"$d/index.$e"; done; i=0; while [ $i -lt 300 ]; do echo $i >"$d/f$i.js"; i=$((i+1)); done ;;
  fail) exit 3 ;;
esac
`

func setup(t *testing.T) (bin, project string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bin = t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "nexus-webbundle"), "../../cmd/nexus-webbundle")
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
	script, _ := filepath.Abs("redot-web-export")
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
	// The launch metadata sits inside the bundle dir (the index above does not list it).
	var launch map[string]any
	b, err = os.ReadFile(filepath.Join(art, "web", "workfort-bundle.json"))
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

// TestEntryScriptInProject: the profile layout, output under <project>/nexus-out, with a
// cover copied from the project and a CRLF export_presets.cfg.
func TestEntryScriptInProject(t *testing.T) {
	bin, project := setup(t)
	cfg := filepath.Join(project, "export_presets.cfg")
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(strings.ReplaceAll(string(b), "\n", "\r\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "cover.png"), []byte("\x89PNG\r\n\x1a\nrest"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(project, ".godot"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(project, "nexus-out", "web")
	if o, err := runScript(t, bin, "ok", "--project", project, "--out", out, "--cover", "cover.png"); err != nil {
		t.Fatalf("script: %v\n%s", err, o)
	}
	for _, f := range []string{"nexus-out/.gdignore", "nexus-out/web/cover.png", "nexus-out/web-index.json", "nexus-out/web/workfort-bundle.json"} {
		if _, err := os.Stat(filepath.Join(project, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	if _, err := os.Stat(filepath.Join(project, ".godot")); err == nil {
		t.Error("stale .godot was not removed")
	}
	var launch struct{ Cover string }
	b, _ = os.ReadFile(filepath.Join(project, "nexus-out", "web", "workfort-bundle.json"))
	if err := json.Unmarshal(b, &launch); err != nil || launch.Cover != "cover.png" {
		t.Errorf("workfort-bundle.json = %s (%v)", b, err)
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
		{"out inside project", "ok", "is inside the project", []string{"--project", project, "--out", filepath.Join(project, "assets", "web")}},
		{"out contains project", "ok", "contains the project", []string{"--project", project, "--out", filepath.Dir(project)}},
		{"crlf presets ok but bad preset", "ok", `export preset "Nope" not found`, []string{"--project", project, "--preset", "Nope"}},
	}
	// A symlinked <project>/nexus-out (pointing at a temp dir) is refused before
	// anything is emptied.
	victim := t.TempDir()
	if err := os.WriteFile(filepath.Join(victim, "keep"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	linked := t.TempDir()
	for _, f := range []string{"project.godot", "export_presets.cfg"} {
		b, _ := os.ReadFile(filepath.Join(project, f))
		if err := os.WriteFile(filepath.Join(linked, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(victim, filepath.Join(linked, "nexus-out")); err != nil {
		t.Fatal(err)
	}
	t.Run("symlinked nexus-out", func(t *testing.T) {
		o, err := runScript(t, bin, "ok", "--project", linked, "--out", filepath.Join(linked, "nexus-out", "web"))
		if err == nil || !strings.Contains(o, "is a symlink") {
			t.Fatalf("err = %v, output %q", err, o)
		}
		if _, err := os.Stat(filepath.Join(victim, "keep")); err != nil {
			t.Fatalf("refused run deleted files: %v", err)
		}
	})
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

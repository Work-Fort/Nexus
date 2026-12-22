// SPDX-License-Identifier: Apache-2.0

package webbundle

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestValidatePath(t *testing.T) {
	good := []string{"index.html", "a/b.js", "été.png", strings.Repeat("a", 1024)}
	bad := []string{"", "/a", "a/", "a//b", "./a", "a/../b", "..", `a\b`, "a\x01b", "a\x7fb", "e\u0301.png", "\xff", strings.Repeat("a", 1025)}
	for _, p := range good {
		if err := ValidatePath(p); err != nil {
			t.Errorf("ValidatePath(%q) = %v, want nil", p, err)
		}
	}
	for _, p := range bad {
		if err := ValidatePath(p); err == nil {
			t.Errorf("ValidatePath(%q) = nil, want error", p)
		}
	}
}

func TestScan(t *testing.T) {
	root := t.TempDir()
	write(t, root, "index.html", "<html></html>")
	write(t, root, "index.wasm", "\x00asm")
	write(t, root, "sub/a.js", "x")
	// Only the bundle root's workfort-bundle.json is reserved; a nested one is a file.
	write(t, root, "sub/"+LaunchFile, "{}")
	files, err := Scan(root, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct{ path, mt string }{{"index.html", "text/html; charset=utf-8"}, {"index.wasm", "application/wasm"}, {"sub/a.js", "text/javascript; charset=utf-8"}, {"sub/" + LaunchFile, "application/json"}}
	if len(files) != len(want) {
		t.Fatalf("got %d files", len(files))
	}
	for i, w := range want {
		if files[i].Path != w.path || files[i].MediaType != w.mt {
			t.Errorf("file %d = %s %s, want %s %s", i, files[i].Path, files[i].MediaType, w.path, w.mt)
		}
	}
	sum := sha256.Sum256([]byte("<html></html>"))
	if files[0].Size != 13 || files[0].Sha256 != hex.EncodeToString(sum[:]) {
		t.Errorf("index.html: size %d sha %q", files[0].Size, files[0].Sha256)
	}
}

func TestScanRefuses(t *testing.T) {
	small := Limits{MaxFiles: 2, MaxFileBytes: 10, MaxTotal: 15}
	cases := map[string]func(root string){
		"empty":      func(string) {},
		"too many":   func(r string) { write(t, r, "a", "1"); write(t, r, "b", "1"); write(t, r, "c", "1") },
		"file large": func(r string) { write(t, r, "a", strings.Repeat("x", 11)) },
		"total":      func(r string) { write(t, r, "a", strings.Repeat("x", 8)); write(t, r, "b", strings.Repeat("x", 8)) },
		"symlink": func(r string) {
			write(t, r, "a", "1")
			if err := os.Symlink("a", filepath.Join(r, "b")); err != nil {
				t.Fatal(err)
			}
		},
		"bad name":    func(r string) { write(t, r, "a\\b", "1") },
		"launch file": func(r string) { write(t, r, "index.html", "x"); write(t, r, LaunchFile, "{}") },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			setup(root)
			if _, err := Scan(root, small); err == nil {
				t.Fatal("Scan succeeded, want error")
			}
		})
	}
}

func TestBuildLaunch(t *testing.T) {
	root, proj := t.TempDir(), t.TempDir()
	write(t, root, "index.html", "x")
	write(t, root, "cover.png", "\x89PNG\r\n\x1a\nrest")
	write(t, root, "fake.png", "not an image")
	files, err := Scan(root, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	// No nexus-launch.json: only the entry point; title, cover and controls are optional.
	l, err := BuildLaunch(LaunchOptions{ProjectDir: proj}, files, root)
	if err != nil {
		t.Fatal(err)
	}
	if l.Title != "" || l.EntryPoint != "index.html" || l.Cover != "" || len(l.Controls) != 0 {
		t.Errorf("launch = %v", l)
	}
	write(t, proj, "nexus-launch.json", `{"title":"Example App","cover":"cover.png","controls":[{"input":"Arrow keys","action":"Move"}]}`)
	l, err = BuildLaunch(LaunchOptions{ProjectDir: proj}, files, root)
	if err != nil {
		t.Fatal(err)
	}
	if l.Title != "Example App" || l.Cover != "cover.png" || len(l.Controls) != 1 || l.Controls[0].Action != "Move" {
		t.Errorf("launch = %v", l)
	}
	if l, err = BuildLaunch(LaunchOptions{ProjectDir: proj, Title: "Flag"}, files, root); err != nil || l.Title != "Flag" {
		t.Errorf("title flag: %v %v", l, err)
	}
	for name, o := range map[string]LaunchOptions{
		"missing entry": {ProjectDir: proj, EntryPoint: "app.html"},
		"missing cover": {ProjectDir: proj, Cover: "nope.png"},
		"fake cover":    {ProjectDir: proj, Cover: "fake.png"},
		"control title": {Title: "a\x01b"},
	} {
		if _, err := BuildLaunch(o, files, root); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	write(t, proj, "nexus-launch.json", `{"titel":"typo"}`)
	if _, err := BuildLaunch(LaunchOptions{ProjectDir: proj}, files, root); err == nil {
		t.Error("unknown field: want error")
	}
	for _, bad := range []string{`{"title":"a"} trailing`, "{\"title\":\"\xff\"}", `{"controls":[{"input":"a\u0001","action":"b"}]}`} {
		write(t, proj, "nexus-launch.json", bad)
		if _, err := BuildLaunch(LaunchOptions{ProjectDir: proj}, files, root); err == nil {
			t.Errorf("nexus-launch.json %q: want error", bad)
		}
	}
	write(t, proj, "nexus-launch.json", `{"controls":[{"input":"Space"}]}`)
	if _, err := BuildLaunch(LaunchOptions{ProjectDir: proj}, files, root); err == nil {
		t.Error("control without action: want error")
	}
}

// TestStaticSite indexes a plain HTML/JS/CSS build that no engine produced, with no
// nexus-launch.json: the helper works for any static web build.
func TestStaticSite(t *testing.T) {
	root := filepath.Join("testdata", "static-site")
	files, err := Scan(root, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, f.Path+" "+f.MediaType)
	}
	want := []string{
		"assets/app.js text/javascript; charset=utf-8",
		"assets/style.css text/css; charset=utf-8",
		"index.html text/html; charset=utf-8",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("files:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	l, err := BuildLaunch(LaunchOptions{}, files, root)
	if err != nil {
		t.Fatal(err)
	}
	if l.EntryPoint != "index.html" || l.Title != "" {
		t.Errorf("launch = %v", l)
	}
	if d := Digest(files, l); len(d) != 64 {
		t.Errorf("digest %q", d)
	}
}

// TestDigestSample checks Digest against Proto's published sample and digest, read
// from the Proto module (samples/combine/v1/begin_web_bundle_upload_request.json).
func TestDigestSample(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/Work-Fort/Proto").Output()
	if err != nil {
		t.Skipf("cannot locate the Proto module: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "samples", "combine", "v1", "begin_web_bundle_upload_request.json"))
	if err != nil {
		t.Fatal(err)
	}
	var req combinev1.BeginWebBundleUploadRequest
	if err := protojson.Unmarshal(b, &req); err != nil {
		t.Fatal(err)
	}
	const want = "0b84c0e90dccc32642f2638cfa41ba5107ccf4ba9a813545dda6809ca6bf1ef7"
	if got := Digest(req.Manifest.Files, req.Manifest.Launch); got != want {
		t.Fatalf("Digest = %s, want %s", got, want)
	}
}

func TestMarshalIndexRoundTrip(t *testing.T) {
	files := []*combinev1.WebBundleFile{{Path: "index.html", Sha256: strings.Repeat("a", 64), Size: 3, MediaType: "text/html; charset=utf-8"}}
	b, err := MarshalIndex(files)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"media_type"`) {
		t.Errorf("not snake_case: %s", b)
	}
	var m combinev1.WebBundleManifest
	if err := protojson.Unmarshal(b, &m); err != nil || len(m.Files) != 1 || m.Files[0].Size != 3 {
		t.Fatalf("round trip: %v %v", &m, err)
	}
}

func TestCopyCover(t *testing.T) {
	root, proj := t.TempDir(), t.TempDir()
	write(t, proj, "art/cover.webp", "RIFF\x00\x00\x00\x00WEBPVP8 ")
	write(t, proj, "bad.png", "nope")
	if err := CopyCover(LaunchOptions{ProjectDir: proj, Cover: "art/cover.webp"}, root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "art", "cover.webp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(proj, "art"), filepath.Join(proj, "link")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"bad.png", "missing.png", "../x.png", "link/cover.webp"} {
		if err := CopyCover(LaunchOptions{ProjectDir: proj, Cover: c}, t.TempDir()); err == nil {
			t.Errorf("CopyCover(%q): want error", c)
		}
	}
	if err := CopyCover(LaunchOptions{ProjectDir: proj}, t.TempDir()); err != nil {
		t.Errorf("no cover: %v", err)
	}
	// A symlinked directory already in the bundle can't carry the copy outside it.
	outside, bundle := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(bundle, "art")); err != nil {
		t.Fatal(err)
	}
	if err := CopyCover(LaunchOptions{ProjectDir: proj, Cover: "art/cover.webp"}, bundle); err == nil {
		t.Error("cover through a symlink in the bundle: want error")
	}
	if _, err := os.Stat(filepath.Join(outside, "cover.webp")); err == nil {
		t.Error("cover was written outside the bundle")
	}
}

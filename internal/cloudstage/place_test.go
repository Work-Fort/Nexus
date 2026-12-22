// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPlaceOutputs(t *testing.T) {
	out := t.TempDir()
	dest := filepath.Join(t.TempDir(), "artifacts")
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(out, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("workspace/hello.txt", "hello")
	write("artifacts/report.txt", "report")
	write("artifacts/sub/deep.bin", "deep")
	ws, err := PlaceOutputs(out, dest)
	if err != nil {
		t.Fatal(err)
	}
	if ws != filepath.Join(out, OutWorkspace) {
		t.Fatalf("workspace = %q", ws)
	}
	if b, err := os.ReadFile(filepath.Join(ws, "hello.txt")); err != nil || string(b) != "hello" {
		t.Fatalf("hello.txt = %q %v", b, err)
	}
	for rel, want := range map[string]string{"report.txt": "report", "sub/deep.bin": "deep"} {
		if b, err := os.ReadFile(filepath.Join(dest, rel)); err != nil || string(b) != want {
			t.Errorf("%s = %q %v", rel, b, err)
		}
	}
}

func TestPlaceOutputsEmptyArchive(t *testing.T) {
	out := t.TempDir()
	ws, err := PlaceOutputs(out, filepath.Join(t.TempDir(), "artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(ws); err != nil || !fi.IsDir() {
		t.Fatalf("workspace %q not made: %v", ws, err)
	}
}

func TestPlaceOutputsRefusesLinkedDestination(t *testing.T) {
	out := t.TempDir()
	if err := os.MkdirAll(filepath.Join(out, "artifacts", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "artifacts", "sub", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(dest, "sub")); err != nil {
		t.Fatal(err)
	}
	if _, err := PlaceOutputs(out, dest); err == nil {
		t.Fatal("placed through a linked directory")
	}
}

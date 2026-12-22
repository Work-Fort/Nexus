// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeFile(t *testing.T, p, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func packNames(files []PackFile) []string {
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, f.Name)
	}
	return names
}

// layout builds a workspace and an artifacts dir:
//
//	work/out/a.bin (3)  work/out/b.bin (5)  work/out/big.bin (20)
//	work/out/link.bin -> a.bin  work/out/sub.bin/ (dir)  work/report.txt (4)
//	art/x.txt (2)  art/nested/y.txt (1)  art/link -> x.txt
func layout(t *testing.T) (work, art string) {
	t.Helper()
	base := t.TempDir()
	work = filepath.Join(base, "work")
	art = filepath.Join(base, "art")
	writeFile(t, filepath.Join(work, "out", "a.bin"), "aaa", 0o644)
	writeFile(t, filepath.Join(work, "out", "b.bin"), "bbbbb", 0o755)
	writeFile(t, filepath.Join(work, "out", "big.bin"), "01234567890123456789", 0o644)
	writeFile(t, filepath.Join(work, "report.txt"), "rrrr", 0o644)
	if err := os.Symlink("a.bin", filepath.Join(work, "out", "link.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(work, "out", "sub.bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(art, "x.txt"), "xx", 0o644)
	writeFile(t, filepath.Join(art, "nested", "y.txt"), "y", 0o644)
	if err := os.Symlink("x.txt", filepath.Join(art, "link")); err != nil {
		t.Fatal(err)
	}
	return work, art
}

func TestSelectOutputs(t *testing.T) {
	work, art := layout(t)
	tests := []struct {
		name        string
		art         string
		globs       []string
		maxFile     int64
		maxTotal    int64
		wantFiles   []string
		wantSkipped []string
	}{
		{
			name:        "globs and artifacts no caps",
			art:         art,
			globs:       []string{"out/*.bin", "report.txt"},
			wantFiles:   []string{"workspace/out/a.bin", "workspace/out/b.bin", "workspace/out/big.bin", "workspace/report.txt", "artifacts/nested/y.txt", "artifacts/x.txt"},
			wantSkipped: []string{"workspace/out/link.bin", "workspace/out/sub.bin", "artifacts/link"},
		},
		{
			name:        "file cap",
			art:         art,
			globs:       []string{"out/*.bin"},
			maxFile:     5,
			wantFiles:   []string{"workspace/out/a.bin", "workspace/out/b.bin", "artifacts/nested/y.txt", "artifacts/x.txt"},
			wantSkipped: []string{"workspace/out/big.bin", "workspace/out/link.bin", "workspace/out/sub.bin", "artifacts/link"},
		},
		{
			name:        "total cap skips but keeps going",
			art:         art,
			globs:       []string{"out/*.bin"},
			maxTotal:    9, // a(3)+b(5)=8; big skipped; y(1) fits; x(2) does not
			wantFiles:   []string{"workspace/out/a.bin", "workspace/out/b.bin", "artifacts/nested/y.txt"},
			wantSkipped: []string{"workspace/out/big.bin", "workspace/out/link.bin", "workspace/out/sub.bin", "artifacts/link", "artifacts/x.txt"},
		},
		{
			name:      "duplicate matches packed once",
			globs:     []string{"report.txt", "*.txt", "./report.txt"},
			wantFiles: []string{"workspace/report.txt"},
		},
		{
			name:      "missing artifacts dir is fine",
			art:       filepath.Join(work, "does-not-exist"),
			globs:     []string{"report.txt"},
			wantFiles: []string{"workspace/report.txt"},
		},
		{
			name:  "no matches",
			globs: []string{"nothing/*"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files, skipped, err := SelectOutputs(work, tt.art, tt.globs, tt.maxFile, tt.maxTotal)
			if err != nil {
				t.Fatalf("SelectOutputs: %v", err)
			}
			if got := packNames(files); !reflect.DeepEqual(got, nonNil(tt.wantFiles)) {
				t.Errorf("files = %q, want %q", got, tt.wantFiles)
			}
			if !reflect.DeepEqual(nonNil(skipped), nonNil(tt.wantSkipped)) {
				t.Errorf("skipped = %q, want %q", skipped, tt.wantSkipped)
			}
		})
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func TestSelectOutputsRefusesBadGlobs(t *testing.T) {
	work, _ := layout(t)
	for _, g := range []string{"../x", "a/../../x", "/etc/*", "", "[", "out/["} {
		if _, _, err := SelectOutputs(work, "", []string{g}, 0, 0); err == nil {
			t.Errorf("glob %q accepted", g)
		}
	}
}

func TestPackUnpackRoundTrip(t *testing.T) {
	work, art := layout(t)
	files, _, err := SelectOutputs(work, art, []string{"out/*.bin", "report.txt"}, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	index, err := PackTarZst(&buf, files)
	if err != nil {
		t.Fatalf("PackTarZst: %v", err)
	}
	if len(index) != len(files) {
		t.Fatalf("index has %d entries, want %d", len(index), len(files))
	}
	dst := t.TempDir()
	n, err := UnpackTarZst(bytes.NewReader(buf.Bytes()), dst, UnpackLimits{MaxTotalBytes: 1024, MaxEntries: 16})
	if err != nil {
		t.Fatalf("UnpackTarZst: %v", err)
	}
	var total int64
	for i, e := range index {
		if e.Name != files[i].Name {
			t.Errorf("index[%d].Name = %q, want %q", i, e.Name, files[i].Name)
		}
		src, err := os.ReadFile(files[i].Path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(e.Name)))
		if err != nil {
			t.Fatalf("unpacked %s: %v", e.Name, err)
		}
		if !bytes.Equal(got, src) {
			t.Errorf("%s content = %q, want %q", e.Name, got, src)
		}
		sum := sha256.Sum256(got)
		if e.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("%s sha256 = %s, want %x", e.Name, e.SHA256, sum)
		}
		if e.Size != int64(len(got)) {
			t.Errorf("%s size = %d, want %d", e.Name, e.Size, len(got))
		}
		total += e.Size
	}
	if n != total {
		t.Errorf("unpacked %d bytes, index says %d", n, total)
	}
	st, err := os.Stat(filepath.Join(dst, "workspace", "out", "b.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o100 == 0 {
		t.Errorf("exec bit lost: %v", st.Mode())
	}
}

func TestPackTarZstEmptyAndMissing(t *testing.T) {
	var buf bytes.Buffer
	index, err := PackTarZst(&buf, nil)
	if err != nil || len(index) != 0 {
		t.Fatalf("empty pack: %v, %v", index, err)
	}
	if n, err := UnpackTarZst(bytes.NewReader(buf.Bytes()), t.TempDir(), UnpackLimits{MaxTotalBytes: 1}); err != nil || n != 0 {
		t.Fatalf("unpack empty: %d, %v", n, err)
	}
	buf.Reset()
	if _, err := PackTarZst(&buf, []PackFile{{Name: "x", Path: filepath.Join(t.TempDir(), "missing")}}); err == nil {
		t.Fatal("missing file packed")
	}
}

func TestSelectOutputsRefusesSymlinkedDirEscape(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "secret"), "s", 0o644)
	work := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(work, "ln")); err != nil {
		t.Fatal(err)
	}
	files, skipped, err := SelectOutputs(work, "", []string{"ln/*"}, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 || !reflect.DeepEqual(skipped, []string{"workspace/ln/secret"}) {
		t.Fatalf("files %v skipped %v", packNames(files), skipped)
	}
}

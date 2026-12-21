// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// tarEntry is one entry for buildTar. Body is written for regular files.
type tarEntry struct {
	Name     string
	Type     byte
	Mode     int64
	Body     string
	Linkname string
}

func buildTar(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		typ := e.Type
		if typ == 0 {
			typ = tar.TypeReg
		}
		mode := e.Mode
		if mode == 0 {
			mode = 0o644
		}
		size := int64(0)
		if typ == tar.TypeReg {
			size = int64(len(e.Body))
		}
		hdr := &tar.Header{Name: e.Name, Typeflag: typ, Mode: mode, Size: size, Linkname: e.Linkname}
		if typ == tar.TypeXGlobalHeader {
			hdr = &tar.Header{Typeflag: typ, PAXRecords: map[string]string{"comment": "global"}}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader(%q): %v", e.Name, err)
		}
		if size > 0 {
			if _, err := tw.Write([]byte(e.Body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zstdBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUnpackTarZstNormal(t *testing.T) {
	dir := t.TempDir()
	archive := zstdBytes(t, buildTar(t, []tarEntry{
		{Name: "./", Type: tar.TypeDir, Mode: 0o755},
		{Name: "src/", Type: tar.TypeDir, Mode: 0o755},
		{Name: "src/main.go", Body: "package main\n"},
		{Name: "bin/run.sh", Mode: 0o755, Body: "#!/bin/sh\n"},
		{Name: "deep/a/b/c.txt", Body: "c"},
		{Name: "empty", Body: ""},
		{Name: "emptydir/", Type: tar.TypeDir, Mode: 0o700},
		{Name: "./dot/x", Body: "xx"},
		{Name: "pax_global_header", Type: tar.TypeXGlobalHeader},
	}))
	n, err := UnpackTarZst(bytes.NewReader(archive), dir, UnpackLimits{MaxTotalBytes: 64, MaxFileBytes: 16, MaxEntries: 20})
	if err != nil {
		t.Fatalf("UnpackTarZst: %v", err)
	}
	if want := int64(len("package main\n") + len("#!/bin/sh\n") + 1 + 2); n != want {
		t.Fatalf("bytes = %d, want %d", n, want)
	}
	files := map[string]struct {
		body string
		exec bool
	}{
		"src/main.go":    {"package main\n", false},
		"bin/run.sh":     {"#!/bin/sh\n", true},
		"deep/a/b/c.txt": {"c", false},
		"empty":          {"", false},
		"dot/x":          {"xx", false},
	}
	for name, want := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if string(got) != want.body {
			t.Errorf("%s = %q, want %q", name, got, want.body)
		}
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if exec := st.Mode().Perm()&0o100 != 0; exec != want.exec {
			t.Errorf("%s exec = %v, want %v (mode %v)", name, exec, want.exec, st.Mode())
		}
	}
	for _, d := range []string{"src", "emptydir", "deep/a/b"} {
		st, err := os.Stat(filepath.Join(dir, d))
		if err != nil || !st.IsDir() {
			t.Errorf("%s is not a directory: %v", d, err)
		}
	}
}

func TestUnpackRefusesUnsafe(t *testing.T) {
	tests := []struct {
		name    string
		entries []tarEntry
		want    error
	}{
		{"absolute path", []tarEntry{{Name: "/etc/passwd", Body: "x"}}, ErrUnsafePath},
		{"absolute dir", []tarEntry{{Name: "/tmp/", Type: tar.TypeDir}}, ErrUnsafePath},
		{"dotdot", []tarEntry{{Name: "../x", Body: "x"}}, ErrUnsafePath},
		{"dotdot alone", []tarEntry{{Name: "..", Type: tar.TypeDir}}, ErrUnsafePath},
		{"inner dotdot escape", []tarEntry{{Name: "a/../../x", Body: "x"}}, ErrUnsafePath},
		{"inner dotdot harmless", []tarEntry{{Name: "a/b/../c", Body: "x"}}, ErrUnsafePath},
		{"trailing dotdot dir", []tarEntry{{Name: "a/../", Type: tar.TypeDir}}, ErrUnsafePath},
		{"backslash", []tarEntry{{Name: `a\..\x`, Body: "x"}}, ErrUnsafePath},
		{"symlink", []tarEntry{{Name: "link", Type: tar.TypeSymlink, Linkname: "/etc"}}, ErrUnsafeType},
		{"relative symlink", []tarEntry{{Name: "link", Type: tar.TypeSymlink, Linkname: "x"}}, ErrUnsafeType},
		{"hard link", []tarEntry{{Name: "f", Body: "x"}, {Name: "hl", Type: tar.TypeLink, Linkname: "f"}}, ErrUnsafeType},
		{"char device", []tarEntry{{Name: "null", Type: tar.TypeChar}}, ErrUnsafeType},
		{"block device", []tarEntry{{Name: "sda", Type: tar.TypeBlock}}, ErrUnsafeType},
		{"fifo", []tarEntry{{Name: "pipe", Type: tar.TypeFifo}}, ErrUnsafeType},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			archive := zstdBytes(t, buildTar(t, tt.entries))
			_, err := UnpackTarZst(bytes.NewReader(archive), dir, UnpackLimits{MaxTotalBytes: 64})
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestUnpackLimits(t *testing.T) {
	tests := []struct {
		name    string
		entries []tarEntry
		lim     UnpackLimits
		want    error
	}{
		{"file over MaxFileBytes", []tarEntry{{Name: "big", Body: "123456789"}}, UnpackLimits{MaxTotalBytes: 64, MaxFileBytes: 8}, ErrTooLarge},
		{"file at MaxFileBytes", []tarEntry{{Name: "ok", Body: "12345678"}}, UnpackLimits{MaxTotalBytes: 64, MaxFileBytes: 8}, nil},
		{"single file over total", []tarEntry{{Name: "big", Body: "123456789"}}, UnpackLimits{MaxTotalBytes: 8}, ErrTooLarge},
		{"total over cap", []tarEntry{{Name: "a", Body: "12345"}, {Name: "b", Body: "12345"}}, UnpackLimits{MaxTotalBytes: 9, MaxFileBytes: 5}, ErrTooLarge},
		{"total at cap", []tarEntry{{Name: "a", Body: "12345"}, {Name: "b", Body: "1234"}}, UnpackLimits{MaxTotalBytes: 9, MaxFileBytes: 5}, nil},
		{"file cap above total is clamped", []tarEntry{{Name: "a", Body: "12345"}}, UnpackLimits{MaxTotalBytes: 4, MaxFileBytes: 100}, ErrTooLarge},
		{"entries over cap", []tarEntry{{Name: "a/", Type: tar.TypeDir}, {Name: "a/b", Body: "1"}, {Name: "c", Body: "2"}}, UnpackLimits{MaxTotalBytes: 64, MaxEntries: 2}, ErrTooLarge},
		{"entries at cap", []tarEntry{{Name: "a/", Type: tar.TypeDir}, {Name: "a/b", Body: "1"}}, UnpackLimits{MaxTotalBytes: 64, MaxEntries: 2}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := UnpackTarZst(bytes.NewReader(zstdBytes(t, buildTar(t, tt.entries))), dir, tt.lim)
			if tt.want == nil {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestUnpackMaxTotalBytesRequired(t *testing.T) {
	archive := zstdBytes(t, buildTar(t, []tarEntry{{Name: "a", Body: "x"}}))
	for _, total := range []int64{0, -1} {
		dir := t.TempDir()
		if _, err := UnpackTarZst(bytes.NewReader(archive), dir, UnpackLimits{MaxTotalBytes: total}); err == nil {
			t.Fatalf("MaxTotalBytes=%d accepted", total)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Fatalf("MaxTotalBytes=%d wrote %d entries", total, len(entries))
		}
	}
}

func TestUnpackLyingHeaderTruncated(t *testing.T) {
	// Header promises 10 bytes; the stream ends after 3.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "liar", Typeflag: tar.TypeReg, Mode: 0o644, Size: 10}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	// Deliberately no Close: the archive is truncated.
	dir := t.TempDir()
	_, err := UnpackTarZst(bytes.NewReader(zstdBytes(t, buf.Bytes())), dir, UnpackLimits{MaxTotalBytes: 64})
	if !errors.Is(err, ErrBadArchive) {
		t.Fatalf("err = %v, want ErrBadArchive", err)
	}
}

func TestUnpackTruncatedZstd(t *testing.T) {
	archive := zstdBytes(t, buildTar(t, []tarEntry{{Name: "a", Body: strings.Repeat("hello ", 100)}}))
	dir := t.TempDir()
	_, err := UnpackTarZst(bytes.NewReader(archive[:len(archive)/2]), dir, UnpackLimits{MaxTotalBytes: 4096})
	if !errors.Is(err, ErrBadArchive) {
		t.Fatalf("err = %v, want ErrBadArchive", err)
	}
}

func TestUnpackGarbage(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"text", []byte("this is not a zstd stream at all, just text")},
		{"uncompressed tar", nil}, // filled below
		{"zstd of garbage", nil},  // filled below
	}
	tests[1].data = buildTar(t, []tarEntry{{Name: "a", Body: "x"}})
	tests[2].data = zstdBytes(t, bytes.Repeat([]byte{0xff}, 1024))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := UnpackTarZst(bytes.NewReader(tt.data), dir, UnpackLimits{MaxTotalBytes: 4096})
			if !errors.Is(err, ErrBadArchive) {
				t.Fatalf("err = %v, want ErrBadArchive", err)
			}
		})
	}
}

func TestUnpackRefusesOverwriteAndMissingDir(t *testing.T) {
	dir := t.TempDir()
	archive := zstdBytes(t, buildTar(t, []tarEntry{{Name: "a", Body: "1"}, {Name: "a", Body: "2"}}))
	if _, err := UnpackTarZst(bytes.NewReader(archive), dir, UnpackLimits{MaxTotalBytes: 64}); err == nil {
		t.Fatal("duplicate entry accepted")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "a")); string(got) != "1" {
		t.Fatalf("a = %q, want first copy", got)
	}
	if _, err := UnpackTar(bytes.NewReader(buildTar(t, nil)), filepath.Join(dir, "missing"), UnpackLimits{MaxTotalBytes: 1}); err == nil {
		t.Fatal("missing target dir accepted")
	}
}

func TestUnpackDoesNotFollowPlantedSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Fatal(err)
	}
	archive := zstdBytes(t, buildTar(t, []tarEntry{{Name: "escape/pwned", Body: "x"}}))
	if _, err := UnpackTarZst(bytes.NewReader(archive), dir, UnpackLimits{MaxTotalBytes: 64}); err == nil {
		t.Fatal("write through a symlink leaving dir was accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwned")); err == nil {
		t.Fatal("file written outside the target dir")
	}
}

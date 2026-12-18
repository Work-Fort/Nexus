// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// sendStream builds a minimal version 1 send stream: SUBVOL subvol, one
// WRITE of n bytes, then extra commands and END.
func sendStream(subvol string, n int, extra ...uint16) []byte {
	var b bytes.Buffer
	b.WriteString("btrfs-stream\x00")
	b.Write(binary.LittleEndian.AppendUint32(nil, 1))
	cmd := func(c uint16, attrs ...[]byte) {
		var p []byte
		for i := 0; i+1 < len(attrs); i += 2 {
			p = binary.LittleEndian.AppendUint16(p, binary.LittleEndian.Uint16(attrs[i]))
			p = binary.LittleEndian.AppendUint16(p, uint16(len(attrs[i+1])))
			p = append(p, attrs[i+1]...)
		}
		b.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(p))))
		b.Write(binary.LittleEndian.AppendUint16(nil, c))
		b.Write(make([]byte, 4))
		b.Write(p)
	}
	a := func(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
	cmd(1, a(15), []byte(subvol), a(1), bytes.Repeat([]byte{1}, 16), a(2), binary.LittleEndian.AppendUint64(nil, 7))
	cmd(15, a(15), []byte("f"), a(19), make([]byte, n))
	for _, c := range extra {
		cmd(c, a(15), []byte(subvol))
	}
	cmd(21)
	return b.Bytes()
}

// fakeReceiveHelper returns a nexus-btrfs stand-in whose receive consumes
// stdin, creates dir/<created> holding a file of fileBytes, and exits with
// code.
func fakeReceiveHelper(t *testing.T, created string, fileBytes, code int) string {
	t.Helper()
	helper := filepath.Join(t.TempDir(), "nexus-btrfs")
	script := fmt.Sprintf(`#!/bin/sh
[ "$1" = receive ] || exit 2
cat >/dev/null
mkdir -p "$2/%[1]s"
head -c %[2]d /dev/zero >"$2/%[1]s/f"
exit %[3]d
`, created, fileBytes, code)
	if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return helper
}

func wantEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("left behind in %s: %v", dir, names)
	}
}

func TestReceiveVolumeRejectsAndCleansUp(t *testing.T) {
	const snap = "data.export-snap"
	tests := map[string]struct {
		stream     []byte
		maxBytes   uint64
		created    string
		fileBytes  int
		code       int
		validation bool
	}{
		"stream over limit": {
			stream: sendStream(snap, 8192), maxBytes: 4096, created: snap, fileBytes: 10,
			validation: true,
		},
		"rejected command": {
			stream: sendStream(snap, 10, 2 /* SNAPSHOT */), created: snap, fileBytes: 10,
			validation: true,
		},
		"wrong subvolume name": {
			stream: sendStream("root.export-snap", 10), created: "root.export-snap", fileBytes: 10,
			validation: true,
		},
		"usage over limit": {
			// The stream claims little; the received files use more.
			stream: sendStream(snap, 10), maxBytes: 64 << 10, created: snap, fileBytes: 1 << 20,
			validation: true,
		},
		"no subvolume received": {
			stream: sendStream(snap, 10), created: "elsewhere", fileBytes: 10,
			validation: true,
		},
		"receive fails": {
			stream: sendStream(snap, 10), created: snap, fileBytes: 10, code: 1,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			s := &BtrfsStorage{basePath: base, btrfsHelper: fakeReceiveHelper(t, tc.created, tc.fileBytes, tc.code)}
			err := s.ReceiveVolume(context.Background(), "data", bytes.NewReader(tc.stream), tc.maxBytes)
			if err == nil {
				t.Fatal("ReceiveVolume succeeded")
			}
			if got := errors.Is(err, domain.ErrValidation); got != tc.validation {
				t.Fatalf("err = %v; validation = %v, want %v", err, got, tc.validation)
			}
			wantEmptyDir(t, base)
		})
	}
}

func TestReceiveVolumeExistingTarget(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &BtrfsStorage{basePath: base, btrfsHelper: fakeReceiveHelper(t, "data.export-snap", 10, 0)}
	err := s.ReceiveVolume(context.Background(), "data", bytes.NewReader(sendStream("data.export-snap", 10)), 0)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("err = %v, want ErrExist", err)
	}
	entries, _ := os.ReadDir(base)
	if len(entries) != 1 {
		t.Fatalf("entries = %v, want only the existing volume", entries)
	}
}

// Off btrfs the received directory cannot have its read-only flag cleared,
// which exercises the rollback while it is still staged. On btrfs the same
// receive succeeds.
func TestReceiveVolumeWithinLimit(t *testing.T) {
	base := t.TempDir()
	s := &BtrfsStorage{basePath: base, btrfsHelper: fakeReceiveHelper(t, "data.export-snap", 4096, 0)}
	err := s.ReceiveVolume(context.Background(), "data", bytes.NewReader(sendStream("data.export-snap", 4096)), 1<<20)
	if ok, _ := btrfs.IsBtrfs(base); ok {
		if err != nil {
			t.Fatalf("ReceiveVolume: %v", err)
		}
		if _, err := os.Stat(filepath.Join(base, "data", "f")); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err == nil {
		t.Fatal("clearing read-only off btrfs succeeded")
	}
	wantEmptyDir(t, base)
}

// Hard links share their blocks; counting each name would reject a drive
// that fits.
func TestCheckUsageCountsHardLinksOnce(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, bytes.Repeat([]byte{1}, 64<<10), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		if err := os.Link(f, filepath.Join(dir, fmt.Sprintf("link%d", i))); err != nil {
			t.Skipf("hard links unsupported: %v", err)
		}
	}
	// One copy plus directory overhead fits; five copies would not.
	if err := checkUsage(dir, 160<<10); err != nil {
		t.Fatalf("checkUsage: %v", err)
	}
	if err := checkUsage(dir, 16<<10); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("checkUsage under the file size = %v, want validation error", err)
	}
}

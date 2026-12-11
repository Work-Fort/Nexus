// SPDX-License-Identifier: Apache-2.0
package bundles

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func TestStorePutFileArchiveExportAndDelete(t *testing.T) {
	st := New(filepath.Join(t.TempDir(), "bundles"), 1<<20)

	// Invalid names and path traversal must fail validation.
	if _, err := st.PutFile("../bad", "a.sh", 0o755, strings.NewReader("hi")); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("expected validation error for bad name, got %v", err)
	}
	if _, err := st.PutFile("tools", "../escape.sh", 0o755, strings.NewReader("hi")); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("expected validation error for traversal path, got %v", err)
	}

	// Single file upload sets executable mode for scripts.
	info, err := st.PutFile("bench", "scripts/run.sh", 0o755, strings.NewReader("#!/bin/sh\necho ok\n"))
	if err != nil {
		t.Fatalf("PutFile: %v", err)
	}
	if info.Name != "bench" || len(info.Files) != 1 || info.Files[0] != "scripts/run.sh" {
		t.Fatalf("unexpected info: %+v", info)
	}
	fi, err := os.Stat(filepath.Join(info.Path, "scripts", "run.sh"))
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("expected 0755 mode, got %v err=%v", fi.Mode().Perm(), err)
	}

	// Export -> PutArchive round-trip into another store.
	var archive bytes.Buffer
	if err := st.ExportArchive("bench", &archive); err != nil {
		t.Fatalf("ExportArchive: %v", err)
	}
	st2 := New(filepath.Join(t.TempDir(), "bundles-peer"), 1<<20)
	info2, err := st2.PutArchive("bench", &archive)
	if err != nil {
		t.Fatalf("PutArchive: %v", err)
	}
	if info2.SHA256 != info.SHA256 {
		t.Fatalf("SHA256 mismatch: %s vs %s", info2.SHA256, info.SHA256)
	}

	list, err := st.List()
	if err != nil || len(list) != 1 || list[0].Name != "bench" {
		t.Fatalf("List = %+v, err=%v", list, err)
	}
	if err := st.Delete("bench"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := st.Get("bench"); !errors.Is(err, rootdomain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestStorePutArchiveRejectsZipSlip(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	payload := []byte("evil")
	_ = tw.WriteHeader(&tar.Header{
		Name: "../outside.txt",
		Mode: 0o644,
		Size: int64(len(payload)),
	})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()

	st := New(filepath.Join(t.TempDir(), "bundles"), 1<<20)
	if _, err := st.PutArchive("evil", &buf); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("expected zip-slip validation error, got %v", err)
	}
}

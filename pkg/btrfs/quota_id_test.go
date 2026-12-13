// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSetQuotaByIDRejects(t *testing.T) {
	dir := t.TempDir()
	for _, id := range []uint64{0, 5, 255, 1 << 48, 1<<48 | 256} {
		if err := SetQuotaByID(dir, id, 4096); !errors.Is(err, ErrInvalidSubvolumeID) {
			t.Errorf("id %d: err = %v, want ErrInvalidSubvolumeID", id, err)
		}
	}
	if ok, err := IsBtrfs(dir); err != nil || ok {
		t.Skip("temp dir is on btrfs")
	}
	if err := SetQuotaByID(dir, 256, 4096); !errors.Is(err, ErrNotBtrfs) {
		t.Errorf("err = %v, want ErrNotBtrfs", err)
	}
}

func TestSetQuotaByID(t *testing.T) {
	requireQuotaCap(t)
	dir := testDir(t)
	path := filepath.Join(dir, "@by-id")
	if err := CreateSubvolume(path); err != nil {
		t.Fatalf("CreateSubvolume: %v", err)
	}
	t.Cleanup(func() { DeleteSubvolume(path) })
	id, err := getSubvolumeID(path)
	if err != nil {
		t.Fatal(err)
	}
	// Set it through the parent, as the helper does through a mountpoint.
	if err := SetQuotaByID(dir, id, 1<<20); err != nil {
		t.Fatalf("SetQuotaByID: %v", err)
	}
	if err := os.WriteFile(filepath.Join(path, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	usage, err := GetQuotaUsage(path)
	if err != nil || usage.MaxReferenced != 1<<20 {
		t.Errorf("limit = %d, %v; want %d", usage.MaxReferenced, err, 1<<20)
	}
}

package ramdisk

import (
	"path/filepath"
	"testing"
)

// A directory that does not exist yet is judged by the nearest one above it; a relative
// path is refused.
func TestIsTmpfs(t *testing.T) {
	dir := t.TempDir()
	want, err := IsTmpfs(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := IsTmpfs(filepath.Join(dir, "not", "yet"))
	if err != nil || got != want {
		t.Errorf("a missing directory: %v %v, want %v", got, err, want)
	}
	if ram, err := IsTmpfs("/proc"); err != nil || ram {
		t.Errorf("/proc is not a tmpfs: %v %v", ram, err)
	}
	if _, err := IsTmpfs("rel"); err == nil {
		t.Error("a relative path was accepted")
	}
}

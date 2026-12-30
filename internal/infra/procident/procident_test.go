// SPDX-License-Identifier: Apache-2.0

package procident

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func proc(t *testing.T, root string, pid int, start, cmdline string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (a) b (c) S 1%s %s 0\n", pid, strings.Repeat(" 0", 17), start)
	for name, data := range map[string]string{"stat": stat, "cmdline": cmdline} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInstance(t *testing.T) {
	root := t.TempDir()
	proc(t, root, 100, "1000", "")
	r, err := Observe(root, 100)
	if err != nil || r != (ProcRef{PID: 100, StartTime: 1000}) {
		t.Fatal(r, err)
	}
	if err := Gone(root, r); err == nil {
		t.Fatal("a live process is gone")
	}
	proc(t, root, 100, "2000", "") // the pid now names another process
	if err := Gone(root, r); err != nil {
		t.Fatal("a reused pid is not gone", err)
	}
	if err := Gone(root, ProcRef{PID: 101, StartTime: 1}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []ProcRef{{}, {PID: 100}, {StartTime: 1}, {PID: -1, StartTime: 1}} {
		if err := Gone(root, bad); err == nil {
			t.Errorf("%+v is gone", bad)
		}
	}
	proc(t, root, 102, "0", "")
	proc(t, root, 103, "x", "")
	proc(t, root, 1, "5", "")
	for _, pid := range []int{1, 101, 102, 103} {
		if r, err := Observe(root, pid); !errors.Is(err, ErrIdentity) || r != (ProcRef{}) {
			t.Errorf("pid %d: %+v, %v", pid, r, err)
		}
	}
	if err := Gone(root, ProcRef{PID: 103, StartTime: 1}); err == nil {
		t.Error("an unreadable process is gone")
	}
}

func TestFindShims(t *testing.T) {
	root := t.TempDir()
	cmd := func(args ...string) string { return strings.Join(args, "\x00") + "\x00" }
	proc(t, root, 10, "1", cmd("shim", "-namespace", "nexus", "-address", "/a", "-id", "nexus-iso-g-1"))
	proc(t, root, 11, "1", cmd("shim", "-namespace", "nexus", "-id", "nexus-iso-g-10"))
	proc(t, root, 12, "1", cmd("shim", "-namespace", "other", "-id", "nexus-iso-g-1"))
	proc(t, root, 13, "1", cmd("tail", "nexus-iso-g-1"))
	proc(t, root, 14, "1", cmd("shim", "--namespace=nexus", "--id=nexus-iso-g-2"))
	proc(t, root, 15, "1", cmd("shim", "-namespace", "nexus", "-id", "x", "-id", "nexus-iso-g-3"))
	proc(t, root, 16, "1", "")
	for id, want := range map[string][]int{"nexus-iso-g-1": {10}, "nexus-iso-g-2": {14}, "nexus-iso-g-3": nil, "nexus-iso-g": nil} {
		if got, err := FindShims(root, "nexus", id); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v, %v", id, got, err)
		}
	}
	if _, err := FindShims(root, "nexus", ""); err == nil {
		t.Error("an empty id was searched")
	}
	if err := ScanMarkers(root, []string{"nexus-iso-g-1"}); err == nil || strings.Contains(err.Error(), "pid 11") {
		t.Error(err)
	}
	if err := ScanMarkers(root, []string{"nexus-iso-g-4"}); err != nil {
		t.Error(err)
	}
}

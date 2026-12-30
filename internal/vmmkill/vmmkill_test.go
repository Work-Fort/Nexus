// SPDX-License-Identifier: Apache-2.0

package vmmkill

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func fakeProc(t *testing.T, pid int, exe string, args ...string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestCheck(t *testing.T) {
	qemu := []string{"/usr/bin/qemu-system-x86_64", "-name", "sandbox-vm-1,debug-threads=on", "-qmp", "unix:fd=3,server=on,wait=off"}
	for _, tc := range []struct {
		name    string
		exe     string
		args    []string
		pid     int
		id      string
		wantErr error // nil: allowed
	}{
		{name: "qemu of the sandbox", exe: "/usr/bin/qemu-system-x86_64", args: qemu, id: "vm-1"},
		{name: "deleted qemu binary", exe: "/usr/bin/qemu-system-x86_64 (deleted)", args: qemu, id: "vm-1"},
		{name: "cloud hypervisor socket path", exe: "/opt/kata/bin/cloud-hypervisor", args: []string{"cloud-hypervisor", "--api-socket", "path=/run/vc/vm/vm-1/clh-api.sock"}, id: "vm-1"},
		{name: "firecracker id", exe: "/opt/kata/bin/firecracker", args: []string{"firecracker", "--id", "vm-1"}, id: "vm-1"},
		{name: "qemu of another sandbox", exe: "/usr/bin/qemu-system-x86_64", args: qemu, id: "vm-12", wantErr: ErrNotVMM},
		{name: "prefix of the id is not the id", exe: "/usr/bin/qemu-system-x86_64", args: qemu, id: "vm", wantErr: ErrNotVMM},
		{name: "not a hypervisor", exe: "/usr/bin/sshd", args: []string{"sshd", "vm-1"}, id: "vm-1", wantErr: ErrNotVMM},
		{name: "shim is not a hypervisor", exe: "/usr/bin/containerd-shim-kata-v2", args: []string{"containerd-shim-kata-v2", "-id", "vm-1"}, id: "vm-1", wantErr: ErrNotVMM},
		{name: "pid 1", exe: "/usr/bin/qemu-system-x86_64", args: qemu, id: "vm-1", pid: 1, wantErr: ErrNotVMM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pid := 4242
			root := fakeProc(t, pid, tc.exe, tc.args...)
			if tc.pid != 0 {
				pid = tc.pid
			}
			err := Check(root, pid, tc.id)
			if tc.wantErr == nil && err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestCheck_Gone(t *testing.T) {
	if err := Check(t.TempDir(), 4242, "vm-1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want not exist", err)
	}
}

func TestCheck_InvalidID(t *testing.T) {
	root := fakeProc(t, 4242, "/usr/bin/qemu-system-x86_64", "qemu", "-name", "sandbox-../x")
	for _, id := range []string{"", "../x", "a/b", "-x", strings.Repeat("a", 129)} {
		if err := Check(root, 4242, id); err == nil {
			t.Fatalf("id %q allowed", id)
		}
	}
}

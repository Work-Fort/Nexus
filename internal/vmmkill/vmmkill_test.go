// SPDX-License-Identifier: Apache-2.0

package vmmkill

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// proc describes one fake /proc/<pid> entry.
type proc struct {
	exe   string // "" for an exe link that can't be read (EACCES without CAP_SYS_PTRACE)
	noExe bool   // no exe link at all (kernel thread, zombie)
	comm  string
	uid   int
	args  []string
}

func writeProc(t *testing.T, root string, pid int, p proc) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	switch {
	case p.noExe:
	case p.exe == "":
		// An unreadable exe link: see readlink in TestCheck.
		if err := os.Symlink("unreadable", filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	default:
		if err := os.Symlink(p.exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	status := "Name:\t" + p.comm + "\nUid:\t" + strconv.Itoa(p.uid) + "\t" + strconv.Itoa(p.uid) + "\t" + strconv.Itoa(p.uid) + "\t" + strconv.Itoa(p.uid) + "\n"
	files := map[string]string{
		"status":  status,
		"comm":    p.comm + "\n",
		"cmdline": strings.Join(p.args, "\x00") + "\x00",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

var (
	qemuArgs = []string{"/usr/bin/qemu-system-x86_64", "-name", "sandbox-vm-1,debug-threads=on", "-qmp", "unix:fd=3,server=on,wait=off"}
	qemu     = proc{exe: "/usr/bin/qemu-system-x86_64", comm: "qemu-system-x86", args: qemuArgs}
	shim     = proc{exe: "/usr/bin/containerd-shim-kata-v2", comm: "containerd-shim", args: []string{"/usr/bin/containerd-shim-kata-v2", "-namespace", "nexus", "-id", "vm-1"}}
)

func with(p proc, f func(*proc)) proc { f(&p); return p }

func TestCheck(t *testing.T) {
	orig := readlink
	t.Cleanup(func() { readlink = orig })
	readlink = func(path string) (string, error) {
		exe, err := os.Readlink(path)
		if exe == "unreadable" {
			return "", &os.PathError{Op: "readlink", Path: path, Err: syscall.EACCES}
		}
		return exe, err
	}
	clh := proc{exe: "/opt/kata/bin/cloud-hypervisor", comm: "cloud-hyperviso", args: []string{"/opt/kata/bin/cloud-hypervisor", "--api-socket", "path=/run/vc/vm/vm-1/clh-api.sock"}}
	fc := proc{exe: "/opt/kata/bin/firecracker", comm: "firecracker", args: []string{"/opt/kata/bin/firecracker", "--id", "vm-1", "--api-sock", "/run/vc/firecracker/vm-1/root/run/firecracker.socket"}}
	for _, tc := range []struct {
		name    string
		p       proc
		pid     int
		id      string
		wantErr error // nil: allowed
	}{
		{name: "qemu of the sandbox", p: qemu, id: "vm-1"},
		{name: "exe unreadable (no CAP_SYS_PTRACE)", p: with(qemu, func(p *proc) { p.exe = "" }), id: "vm-1"},
		{name: "deleted qemu binary", p: with(qemu, func(p *proc) { p.exe += " (deleted)" }), id: "vm-1"},
		{name: "cloud hypervisor socket path", p: clh, id: "vm-1"},
		{name: "firecracker id", p: fc, id: "vm-1"},
		{name: "qemu of another sandbox", p: qemu, id: "vm-12", wantErr: ErrNotVMM},
		{name: "prefix of the id is not the id", p: qemu, id: "vm", wantErr: ErrNotVMM},
		{name: "run dir of a longer id", p: clh, id: "vm", wantErr: ErrNotVMM},
		{name: "bare id is no marker", p: with(qemu, func(p *proc) { p.args = []string{p.args[0], "-name", "vm-1", "-pidfile", "/tmp/vm-1/pid"} }), id: "vm-1", wantErr: ErrNotVMM},
		{name: "not root", p: with(qemu, func(p *proc) { p.uid = 1000 }), id: "vm-1", wantErr: ErrNotVMM},
		{name: "comm not a hypervisor", p: with(qemu, func(p *proc) { p.comm = "bash" }), id: "vm-1", wantErr: ErrNotVMM},
		{name: "argv[0] not a hypervisor", p: with(qemu, func(p *proc) { p.exe = ""; p.args = append([]string{"/bin/sh"}, p.args[1:]...) }), id: "vm-1", wantErr: ErrNotVMM},
		{name: "exe not a hypervisor", p: with(qemu, func(p *proc) { p.exe = "/usr/bin/sshd" }), id: "vm-1", wantErr: ErrNotVMM},
		{name: "no exe (kernel thread)", p: with(qemu, func(p *proc) { p.noExe = true }), id: "vm-1", wantErr: ErrNotVMM},
		{name: "shim is not a hypervisor", p: shim, id: "vm-1", wantErr: ErrNotVMM},
		{name: "pid 1", p: qemu, id: "vm-1", pid: 1, wantErr: ErrNotVMM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			pid := 4242
			writeProc(t, root, pid, tc.p)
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
	root := t.TempDir()
	writeProc(t, root, 4242, with(qemu, func(p *proc) { p.args = []string{p.args[0], "-name", "sandbox-../x"} }))
	for _, id := range []string{"", "../x", "a/b", "-x", strings.Repeat("a", 129)} {
		if err := Check(root, 4242, id); err == nil {
			t.Fatalf("id %q allowed", id)
		}
	}
}

func TestReclaim(t *testing.T) {
	other := with(qemu, func(p *proc) { p.args = []string{p.args[0], "-name", "sandbox-vm-2"} })
	for _, tc := range []struct {
		name  string
		procs map[int]proc
		pid   int
		gone  map[int]bool // pin reports the process gone
		want  []int
	}{
		{name: "task pid is the VMM", procs: map[int]proc{100: qemu, 200: other}, pid: 100, want: []int{100}},
		{name: "task pid is the shim: scan", procs: map[int]proc{50: shim, 100: qemu, 200: other}, pid: 50, want: []int{100}},
		{name: "no task pid: scan", procs: map[int]proc{50: shim, 100: qemu, 200: other}, pid: 0, want: []int{100}},
		{name: "task pid gone: scan", procs: map[int]proc{100: qemu}, pid: 77, want: []int{100}},
		{name: "VMM already gone", procs: map[int]proc{50: shim, 200: other}, pid: 50},
		{name: "exits after pinning is not an error", procs: map[int]proc{100: qemu}, gone: map[int]bool{100: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for pid, p := range tc.procs {
				writeProc(t, root, pid, p)
			}
			var signalled []int
			pin := func(pid int) (func() error, func(), error) {
				if _, ok := tc.procs[pid]; !ok || tc.gone[pid] {
					return nil, nil, os.ErrNotExist
				}
				return func() error { signalled = append(signalled, pid); return nil }, func() {}, nil
			}
			killed, err := Reclaim(root, tc.pid, "vm-1", pin)
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if !slices.Equal(killed, tc.want) || !slices.Equal(signalled, tc.want) {
				t.Fatalf("killed = %v, signalled = %v, want %v", killed, signalled, tc.want)
			}
		})
	}
}

func TestReclaim_InvalidID(t *testing.T) {
	pin := func(int) (func() error, func(), error) { t.Fatal("pinned"); return nil, nil, nil }
	if _, err := Reclaim(t.TempDir(), 100, "../x", pin); err == nil {
		t.Fatal("invalid id allowed")
	}
}

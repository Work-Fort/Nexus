// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVirtiofsSocketIdentity(t *testing.T) {
	const dir = "/run/kata/shared/sandboxes/abc/ro"
	const sub = "/kata/shared/sandboxes/abc/rw" // the host ro bind of rw
	line := func(dev, root, point, opts, fstype string) string {
		return "30 1 " + dev + " " + root + " " + point + " " + opts + " shared:1 - " + fstype + " src rw\n"
	}
	const unixHdr = "Num RefCount Protocol Flags Type St Inode Path\n"
	base := virtiofsFake{
		args:      []string{"virtiofsd", "--shared-dir", dir},
		mountinfo: line("0:5", sub, "/", "ro,nosuid", "tmpfs") + line("0:20", "/", "/proc", "rw", "proc"),
		netns:     "net:[4026532999]",
		hostMountinfo: line("8:1", "/", "/", "rw", "ext4") + line("0:5", "/", "/run", "rw", "tmpfs") +
			line("0:5", sub, dir, "ro", "tmpfs"),
		hostUnix: unixHdr,
		fds:      []string{"socket:[4242]", "/dev/null"},
	}
	childTable := []byte(unixHdr + "0000: 2 0 0 1 1 4242 /run/kata/vhost-fs.sock\n")
	unixDomain := func(int, int) (int, error) { return afUnix, nil }
	run := func(f virtiofsFake, opts VirtiofsOptions, netlink string) (VirtiofsExports, error) {
		root := f.root(t)
		if netlink != "" {
			if err := os.WriteFile(filepath.Join(root, "1", "net", "netlink"), []byte(netlink), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return VerifyVirtiofsExportsWith(root, hostPID, []string{dir + ":ro"}, opts)
	}

	// The inherited vhost-user socket resolves only in C's table.
	got, err := run(base, VirtiofsOptions{ChildUnixTable: childTable, SocketDomain: unixDomain}, "")
	if err != nil || got.RootExport != dir || got.VsockFDs != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := run(base, VirtiofsOptions{SocketDomain: unixDomain}, ""); !errors.Is(err, ErrRefused) {
		t.Errorf("socket unknown without C's table: got %v", err)
	}

	for name, opts := range map[string]VirtiofsOptions{
		"AF_VSOCK domain": {ChildUnixTable: childTable, SocketDomain: func(int, int) (int, error) { return 40, nil }},
		"AF_INET domain":  {ChildUnixTable: childTable, SocketDomain: func(int, int) (int, error) { return 2, nil }},
		"domain error":    {ChildUnixTable: childTable, SocketDomain: func(int, int) (int, error) { return 0, errors.New("EPERM") }},
	} {
		if _, err := run(base, opts, ""); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	ok := VirtiofsOptions{ChildUnixTable: childTable, SocketDomain: unixDomain}
	nl := "sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n0000 0 1 0 0 0 0 2 0 5555\n"
	for name, fds := range map[string][]string{
		"netlink socket": {"socket:[4242]", "socket:[5555]"},
		"unknown socket": {"socket:[4242]", "socket:[6666]"},
		"vhost-vsock":    {"socket:[4242]", VhostVsockDev},
	} {
		f := base
		f.fds = fds
		if _, err := run(f, ok, nl); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	// Wrong export: "/" backed by a sibling sandbox's rw, or by the shared
	// dir rather than this export.
	for name, root := range map[string]string{
		"sibling sandbox": "/kata/shared/sandboxes/other/rw",
		"parent dir":      "/kata/shared/sandboxes/abc",
	} {
		f := base
		f.mountinfo = line("0:5", root, "/", "ro", "tmpfs")
		if _, err := run(f, ok, ""); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// An ro export whose pivot is writable.
	f := base
	f.mountinfo = line("0:5", sub, "/", "rw", "tmpfs")
	if _, err := run(f, ok, ""); !errors.Is(err, ErrRefused) {
		t.Errorf("writable pivot: got %v", err)
	}
}

// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const hostPID = 42

func fakePID(t *testing.T, files map[string]string, fds ...string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, strconv.Itoa(hostPID))
	if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, v := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for i, target := range fds {
		if err := os.Symlink(target, filepath.Join(dir, "fd", strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func nulArgs(a ...string) string { return strings.Join(a, "\x00") + "\x00" }

func TestVerifyActiveKVM(t *testing.T) {
	root := fakePID(t, nil, "/dev/kvm", "anon_inode:kvm-vm", "anon_inode:kvm-vcpu:0", "anon_inode:kvm-vcpu:1")
	st, err := VerifyActiveKVM(root, hostPID)
	if err != nil || !st.VM || st.VCPUs != 2 {
		t.Fatalf("got %+v, %v", st, err)
	}
	for name, fds := range map[string][]string{
		"dev kvm only": {"/dev/kvm"},
		"vm only":      {"/dev/kvm", "anon_inode:kvm-vm"},
		"vcpu only":    {"anon_inode:kvm-vcpu:0"},
	} {
		if _, err := VerifyActiveKVM(fakePID(t, nil, fds...), hostPID); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := VerifyActiveKVM(t.TempDir(), hostPID); !errors.Is(err, ErrRefused) {
		t.Errorf("missing process: got %v", err)
	}
}

func TestGuestKernelIdentity(t *testing.T) {
	bz := make([]byte, 0x400)
	copy(bz[0x202:], "HdrS")
	binary.LittleEndian.PutUint16(bz[0x20E:], 0x100)
	copy(bz[0x300:], "6.18.62-guest (builder@host) #1 SMP\x00")

	for _, c := range []struct {
		file string
		data []byte
		want string
	}{
		{"bzImage", bz, "6.18.62-guest"},
		{"vmlinux-6.12.1", []byte("\x7fELF"), "6.12.1"},
		{"mystery", []byte("x"), "unknown"},
	} {
		path := filepath.Join(t.TempDir(), c.file)
		if err := os.WriteFile(path, c.data, 0o644); err != nil {
			t.Fatal(err)
		}
		id, err := GuestKernelIdentity(fakePID(t, map[string]string{"cmdline": nulArgs("qemu", "-kernel", path)}), hostPID)
		sum := sha256.Sum256(c.data)
		if err != nil || id.Release != c.want || id.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatalf("%s: got %+v, %v", c.file, id, err)
		}
		j, _ := json.Marshal(id)
		if strings.Contains(string(j), filepath.Dir(path)) {
			t.Fatalf("host path leaked: %s", j)
		}
	}

	missing := filepath.Join(t.TempDir(), "secret-dir", "vmlinux")
	for name, cmdline := range map[string]string{
		"no -kernel":   nulArgs("qemu", "-m", "1G"),
		"missing file": nulArgs("qemu", "-kernel", missing),
		"relative":     nulArgs("qemu", "-kernel", "vmlinux"),
		"empty":        "",
	} {
		_, err := GuestKernelIdentity(fakePID(t, map[string]string{"cmdline": cmdline}), hostPID)
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		} else if strings.Contains(err.Error(), "secret-dir") {
			t.Errorf("%s: host path leaked: %v", name, err)
		}
	}
}

func TestVerifyVirtiofsExports(t *testing.T) {
	const dir = "/run/kata/sb/shared"
	mounted := "30 1 0:5 / " + dir + " rw - tmpfs tmpfs rw\n"
	pivoted := "30 1 0:5 /kata/sb/shared / rw - tmpfs tmpfs rw\n"
	plain := "30 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
	run := func(mountinfo string, args ...string) error {
		root := fakePID(t, map[string]string{"cmdline": nulArgs(args...), "mountinfo": mountinfo})
		_, err := VerifyVirtiofsExports(root, hostPID, []string{dir})
		return err
	}
	for _, args := range [][]string{
		{"virtiofsd", "--shared-dir", dir},
		{"virtiofsd", "--shared-dir=" + dir + "/"},
		{"virtiofsd", "-o", "cache=auto,source=" + dir},
	} {
		for _, mi := range []string{mounted, pivoted} {
			if err := run(mi, args...); err != nil {
				t.Errorf("%q: %v", args, err)
			}
		}
	}
	for name, err := range map[string]error{
		"wrong dir":    run(mounted, "virtiofsd", "--shared-dir", "/"),
		"extra export": run(mounted, "virtiofsd", "--shared-dir", dir, "-o", "source=/etc"),
		"no export":    run(mounted, "virtiofsd"),
		"not mounted":  run(plain, "virtiofsd", "--shared-dir", dir),
	} {
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	root := fakePID(t, map[string]string{"cmdline": nulArgs("virtiofsd", "--shared-dir", dir)})
	if _, err := VerifyVirtiofsExports(root, hostPID, []string{dir}); !errors.Is(err, ErrRefused) {
		t.Errorf("missing mountinfo: got %v", err)
	}
}

func TestVerifyGuestNetwork(t *testing.T) {
	lo := "1: lo: <LOOPBACK,UP> mtu 65536 qdisc noqueue\\    link/loopback 00:00:00:00:00:00\n"
	eth := lo + "2: eth0@if7: <BROADCAST> mtu 1500\n"
	if got, err := ParseGuestIPLinks(eth); err != nil || strings.Join(got, ",") != "lo,eth0" {
		t.Fatalf("links: %q, %v", got, err)
	}
	empty := ""
	local := "local 127.0.0.0/8 dev lo proto kernel\nbroadcast 127.255.255.255 dev lo\n"
	for _, r := range []string{empty, local} {
		if err := VerifyGuestNetwork(&lo, &r); err != nil {
			t.Errorf("routes %q: %v", r, err)
		}
	}
	def := "default via 10.0.0.1 dev eth0\n"
	foreign := "local 10.0.0.2 dev eth0\n"
	loRoute := "10.0.0.0/24 dev lo\n"
	junk := "ip: not found\n"
	for name, c := range map[string]struct{ links, routes *string }{
		"links missing":  {nil, &empty},
		"routes missing": {&lo, nil},
		"links empty":    {&empty, &empty},
		"links junk":     {&junk, &empty},
		"eth0":           {&eth, &empty},
		"default route":  {&lo, &def},
		"foreign local":  {&lo, &foreign},
		"route on lo":    {&lo, &loRoute},
	} {
		if err := VerifyGuestNetwork(c.links, c.routes); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

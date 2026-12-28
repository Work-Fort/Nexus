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
	"slices"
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

// virtiofsFake describes a fake sandboxed virtiofsd and its host (pid 1).
type virtiofsFake struct {
	args             []string
	mountinfo, netns string
	hostMountinfo    string
	hostUnix         string
	fds              []string
}

func (f virtiofsFake) root(t *testing.T) string {
	t.Helper()
	files := map[string]string{"cmdline": nulArgs(f.args...)}
	if f.mountinfo != "" {
		files["mountinfo"] = f.mountinfo
	}
	root := fakePID(t, files, f.fds...)
	for pid, ns := range map[string]string{"1": "net:[4026531840]", strconv.Itoa(hostPID): f.netns} {
		dir := filepath.Join(root, pid, "ns")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ns, filepath.Join(dir, "net")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "1", "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"mountinfo": f.hostMountinfo, "net/unix": f.hostUnix} {
		if err := os.WriteFile(filepath.Join(root, "1", name), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestVerifyVirtiofsExports(t *testing.T) {
	const dir = "/run/kata/shared/sandboxes/abc/shared"
	const sub = "/kata/shared/sandboxes/abc/shared" // dir within the /run tmpfs
	line := func(dev, root, point, opts, fstype string) string {
		return "30 1 " + dev + " " + root + " " + point + " " + opts + " shared:1 - " + fstype + " src rw\n"
	}
	rootMount := line("0:5", sub, "/", "rw,nosuid", "tmpfs")
	procMount := line("0:20", "/", "/proc", "rw", "proc")
	base := virtiofsFake{
		args:          []string{"virtiofsd", "--shared-dir", dir},
		mountinfo:     rootMount + procMount,
		netns:         "net:[4026532999]",
		hostMountinfo: line("8:1", "/", "/", "rw", "ext4") + line("0:5", "/", "/run", "rw", "tmpfs"),
		hostUnix:      "Num RefCount Protocol Flags Type St Inode Path\n0000: 2 0 0 1 1 777 /x.sock\n",
		fds:           []string{"socket:[777]", "/dev/null"},
	}
	verify := func(edit func(*virtiofsFake), expected ...string) (VirtiofsExports, error) {
		f := base
		if edit != nil {
			edit(&f)
		}
		if expected == nil {
			expected = []string{dir}
		}
		return VerifyVirtiofsExports(f.root(t), hostPID, expected)
	}
	mi := func(s string) func(*virtiofsFake) { return func(f *virtiofsFake) { f.mountinfo = s } }

	got, err := verify(nil)
	if err != nil || !got.PrivateNetNS || got.NetNS != base.netns || got.VsockFDs != 0 || len(got.Mounts) != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}
	for name, edit := range map[string]func(*virtiofsFake){
		"--shared-dir=":   func(f *virtiofsFake) { f.args = []string{"virtiofsd", "--shared-dir=" + dir + "/"} },
		"-o source":       func(f *virtiofsFake) { f.args = []string{"virtiofsd", "-o", "cache=auto,source=" + dir} },
		"nested beneath":  mi(rootMount + line("0:5", sub+"/c1", "/c1", "rw", "tmpfs")),
		"escaped nesting": mi(rootMount + line("0:5", sub+`/a\040b`, `/a\040b`, "rw", "tmpfs")),
	} {
		if _, err := verify(edit); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	roMount := line("0:5", sub, "/", "ro", "tmpfs")
	if _, err := verify(mi(roMount), dir+":ro"); err != nil {
		t.Errorf("read-only: %v", err)
	}

	for name, edit := range map[string]func(*virtiofsFake){
		"wrong dir":              func(f *virtiofsFake) { f.args = []string{"virtiofsd", "--shared-dir", "/"} },
		"extra export":           func(f *virtiofsFake) { f.args = append(slices.Clone(f.args), "-o", "source=/etc") },
		"no export":              func(f *virtiofsFake) { f.args = []string{"virtiofsd"} },
		"unexpected export path": mi(line("0:5", "/kata/shared/sandboxes/other/shared", "/", "rw", "tmpfs")),
		"suffix spoofing":        mi(line("0:5", "/evil"+dir, "/", "rw", "tmpfs")),
		"prefix spoofing":        mi(rootMount + line("0:5", sub+"-evil", "/c1", "rw", "tmpfs")),
		"wrong device":           mi(line("8:1", sub, "/", "rw", "ext4")),
		"unpivoted root":         mi(line("8:1", "/", "/", "rw", "ext4")),
		"nested writable":        mi(rootMount + line("8:1", "/etc", "/etc", "rw", "ext4")),
		"nested read-only":       mi(rootMount + line("8:1", "/etc", "/etc", "ro", "ext4")),
		"dot-dot nesting":        mi(rootMount + line("0:5", sub+"/../x", "/c1", "rw", "tmpfs")),
		"pseudo fs":              mi(rootMount + line("0:21", "/", "/sys", "rw", "sysfs")),
		"stacked root":           mi(rootMount + rootMount),
		"malformed line":         mi(rootMount + "junk\n"),
		"missing mountinfo":      mi(""),
		"host netns":             func(f *virtiofsFake) { f.netns = "net:[4026531840]" },
		"bad netns link":         func(f *virtiofsFake) { f.netns = "junk" },
		"vsock fd":               func(f *virtiofsFake) { f.fds = []string{"socket:[777]", "socket:[888]"} },
		"vhost-vsock fd":         func(f *virtiofsFake) { f.fds = []string{VhostVsockDev} },
	} {
		if _, err := verify(edit); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		} else if strings.Contains(err.Error(), "sandboxes") {
			t.Errorf("%s: host path leaked: %v", name, err)
		}
	}
	if _, err := verify(nil, dir+":ro"); !errors.Is(err, ErrRefused) {
		t.Errorf("writable read-only export: got %v", err)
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

// SPDX-License-Identifier: Apache-2.0

package isolatedverify

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/isogate"
	"github.com/Work-Fort/Nexus/internal/infra/procident"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

const (
	shimPID  = 100
	qemuPID  = 101
	vfsPID   = 102
	servePID = 103
	hostNS   = "net:[4026531840]"
	childNS  = "net:[4026532100]"
	vfsNS    = "net:[4026532200]"
	exportAt = "/run/kata/shared/sandboxes/abc/shared"
)

type fakeProc struct {
	ppid      int
	comm, ns  string
	fds       []string
	extraFile map[string]string
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func goodProcs() map[int]*fakeProc {
	mount := "30 1 0:5 /kata/shared/sandboxes/abc/shared / rw - tmpfs tmpfs rw\n"
	files := map[string]string{
		"cmdline":   "virtiofsd\x00--shared-dir\x00" + exportAt + "\x00",
		"mountinfo": mount,
	}
	return map[int]*fakeProc{
		1:       {ppid: 0, comm: "init", ns: hostNS, extraFile: map[string]string{"mountinfo": "1 0 8:1 / / rw - ext4 src rw\n2 1 0:5 / /run rw - tmpfs tmpfs rw\n"}},
		shimPID: {ppid: 1, comm: "containerd-shim", ns: childNS, fds: []string{"socket:[500]"}},
		qemuPID: {ppid: shimPID, comm: "qemu-system-x86", ns: childNS,
			fds: []string{"anon_inode:kvm-vm", "anon_inode:kvm-vcpu:0", "socket:[501]"}},
		vfsPID:   {ppid: shimPID, comm: "virtiofsd", ns: vfsNS},
		servePID: {ppid: vfsPID, comm: "virtiofsd", ns: vfsNS, fds: []string{"/dev/null"}, extraFile: files},
	}
}

func startOf(pid int) uint64 { return uint64(pid) * 10 }

func ref(pid int) procident.ProcRef { return procident.ProcRef{PID: pid, StartTime: startOf(pid)} }

func procTree(t *testing.T, procs map[int]*fakeProc) string {
	t.Helper()
	root := t.TempDir()
	for pid, p := range procs {
		dir := filepath.Join(root, strconv.Itoa(pid))
		write(t, filepath.Join(dir, "stat"), fmt.Sprintf("%d (%s) S %d%s %d 0\n", pid, p.comm, p.ppid, strings.Repeat(" 0", 17), startOf(pid)))
		write(t, filepath.Join(dir, "comm"), p.comm+"\n")
		link(t, p.ns, filepath.Join(dir, "ns", "net"))
		if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		for i, target := range p.fds {
			link(t, target, filepath.Join(dir, "fd", strconv.Itoa(i)))
		}
		for name, data := range p.extraFile {
			write(t, filepath.Join(dir, name), data)
		}
	}
	return root
}

// guest builds a report with the real gate from a fake guest root.
type guest struct {
	kernel, route4, route6 string
	ifaces                 []string
}

func goodGuest() guest {
	return guest{
		kernel: "6.12.1-guest",
		ifaces: []string{"lo"},
		route4: "Iface\tDestination\tGateway\n",
		route6: "00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001       lo\n",
	}
}

func (g guest) report(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write(t, root+"/proc/version", "Linux version "+g.kernel+" (b@h) #1 SMP\n")
	write(t, root+"/proc/net/route", g.route4)
	write(t, root+"/proc/net/ipv6_route", g.route6)
	for _, i := range g.ifaces {
		write(t, root+"/sys/class/net/"+i, "")
	}
	return isogate.Report(root)
}

func TestVerify(t *testing.T) {
	type fixture struct {
		procs map[int]*fakeProc
		guest guest
		e     Expect
	}
	run := func(t *testing.T, edit func(*fixture)) (Result, error) {
		f := &fixture{procs: goodProcs(), guest: goodGuest(), e: Expect{
			Shim: ref(shimPID), ChildNetNS: childNS, HostNetNS: hostNS,
			ConfiguredVMM: "qemu", RequiredVMM: "qemu",
			VirtiofsExports: []string{exportAt}, HostKernel: "6.18.62", ChannelMode: "NONE",
			GlobalVsockInodes: map[uint64]bool{}, ChildVsockInodes: map[uint64]bool{},
		}}
		if edit != nil {
			edit(f)
		}
		f.e.ProcRoot = procTree(t, f.procs)
		if f.e.GuestReport == "" {
			f.e.GuestReport = f.guest.report(t)
		}
		return Verify(f.e)
	}

	got, err := run(t, nil)
	want := Result{Shim: ref(shimPID), VMMProc: ref(qemuPID), Virtiofsd: ref(servePID), VMM: "qemu", KVM: vsockproof.KVMState{VM: true, VCPUs: 1}, GuestKernel: "6.12.1-guest"}
	if err != nil || got != want {
		t.Fatalf("got %+v, %v", got, err)
	}

	vmm := func(configured, required string) func(*fixture) {
		return func(f *fixture) { f.e.ConfiguredVMM, f.e.RequiredVMM = configured, required }
	}
	for name, c := range map[string]struct {
		edit func(*fixture)
		want error
	}{
		"firecracker configured":   {vmm("firecracker", "firecracker"), ErrUnsupportedVMM},
		"cloud-hypervisor":         {vmm("cloud-hypervisor", "cloud-hypervisor"), ErrUnsupportedVMM},
		"empty VMM":                {vmm("", ""), ErrUnsupportedVMM},
		"VMM mismatch":             {vmm("firecracker", "qemu"), ErrVMMMismatch},
		"firecracker process":      {func(f *fixture) { f.procs[qemuPID].comm = "firecracker" }, ErrUnsupportedVMM},
		"cloud-hypervisor process": {func(f *fixture) { f.procs[vfsPID].comm = "cloud-hyperviso" }, ErrUnsupportedVMM},
		"no qemu":                  {func(f *fixture) { delete(f.procs, qemuPID) }, ErrUnsupportedVMM},
		"missing vcpu":             {func(f *fixture) { f.procs[qemuPID].fds = []string{"/dev/kvm", "anon_inode:kvm-vm"} }, ErrNoKVM},
		"VMM netns":                {func(f *fixture) { f.procs[qemuPID].ns = hostNS }, ErrNetNS},
		"shim netns":               {func(f *fixture) { f.procs[shimPID].ns = hostNS }, ErrNetNS},
		"child is host netns":      {func(f *fixture) { f.e.ChildNetNS = hostNS }, ErrNetNS},
		"foreign vsock":            {func(f *fixture) { f.e.GlobalVsockInodes[501] = true }, ErrForeignVsock},
		"no vsock dump":            {func(f *fixture) { f.e.GlobalVsockInodes = nil }, ErrForeignVsock},
		"virtiofsd netns":          {func(f *fixture) { f.procs[servePID].ns = childNS }, ErrVirtiofs},
		"virtiofsd export":         {func(f *fixture) { f.e.VirtiofsExports = []string{"/other"} }, ErrVirtiofs},
		"no expected exports":      {func(f *fixture) { f.e.VirtiofsExports = nil }, ErrVirtiofs},
		"no virtiofsd":             {func(f *fixture) { delete(f.procs, vfsPID); delete(f.procs, servePID) }, ErrVirtiofs},
		"eth0":                     {func(f *fixture) { f.guest.ifaces = []string{"eth0", "lo"} }, ErrGuestNetwork},
		"IPv4 default route":       {func(f *fixture) { f.guest.route4 += "eth0\t00000000\t0100000A\n" }, ErrGuestNetwork},
		"IPv6 route": {func(f *fixture) {
			f.guest.route6 += strings.Replace(f.guest.route6, " lo\n", " eth0\n", 1)
		}, ErrGuestNetwork},
		"host kernel":      {func(f *fixture) { f.guest.kernel = "6.18.62" }, ErrGuestNetwork},
		"host kernel line": {func(f *fixture) { f.e.HostKernel = "Linux version 6.12.1-guest (x)" }, ErrGuestNetwork},
		"no host kernel":   {func(f *fixture) { f.e.HostKernel = "" }, ErrGuestNetwork},
		"guest error":      {func(f *fixture) { f.e.GuestReport = isogate.Report(t.TempDir()) }, ErrGuestNetwork},
		"truncated report": {func(f *fixture) { f.e.GuestReport = "== /proc/version\nLinux version 1\n" }, ErrGuestNetwork},
		"channel mode":     {func(f *fixture) { f.e.ChannelMode = "VSOCK" }, ErrChannel},
		"no shim identity": {func(f *fixture) { f.e.Shim.StartTime = 0 }, ErrIdentity},
		"shim pid reused":  {func(f *fixture) { f.e.Shim.StartTime++ }, ErrIdentity},
		"listening socket": {func(f *fixture) {
			f.e.HostListeners = []vsockproof.VsockSocket{{State: vsockproof.VsockStateListen}}
		}, ErrChannel},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := run(t, c.edit); !errors.Is(err, c.want) || got != (Result{}) {
				t.Fatalf("got %+v, %v; want %v", got, err, c.want)
			}
		})
	}

	listener := func(port uint32) vsockproof.VsockSocket {
		return vsockproof.VsockSocket{State: vsockproof.VsockStateListen, SrcPort: port}
	}
	inference := func(edit func(*fixture)) func(*fixture) {
		return func(f *fixture) {
			f.e.InferenceProfile, f.e.ChannelMode, f.e.InferencePort = true, "SINGLE_ENDPOINT", 1025
			f.e.HostSysctls = &VsockSysctls{ChildNSMode: "global", NSMode: "global", G2HFallback: 1}
			f.e.HostListeners = []vsockproof.VsockSocket{listener(1025)}
			f.procs[qemuPID].extraFile = map[string]string{"cmdline": "qemu\x00-device\x00vhost-vsock-pci,vhostfd=3,guest-cid=42\x00"}
			if edit != nil {
				edit(f)
			}
		}
	}
	want.GuestCID = 42
	if got, err := run(t, inference(nil)); err != nil || got != want {
		t.Fatalf("inference: got %+v, %v", got, err)
	}
	for name, edit := range map[string]func(*fixture){
		"offline with listener": func(f *fixture) { f.e.HostListeners = []vsockproof.VsockSocket{listener(1025)} },
		"offline single endpoint": func(f *fixture) {
			inference(nil)(f)
			f.e.InferenceProfile = false
		},
		"offline with port":        func(f *fixture) { f.e.InferencePort = 1025 },
		"inference mode none":      inference(func(f *fixture) { f.e.ChannelMode = "NONE" }),
		"inference no listener":    inference(func(f *fixture) { f.e.HostListeners = nil }),
		"inference other listener": inference(func(f *fixture) { f.e.ListenerInode = 7 }),
		"offline listener inode":   func(f *fixture) { f.e.ListenerInode = 7 },
		"inference port 1024":      inference(func(f *fixture) { f.e.InferencePort = 1024; f.e.HostListeners[0].SrcPort = 1024 }),
		"inference extra":          inference(func(f *fixture) { f.e.HostListeners = append(f.e.HostListeners, listener(1026)) }),
		"inference wrong port":     inference(func(f *fixture) { f.e.HostListeners[0].SrcPort = 1026 }),
		"inference no sysctls":     inference(func(f *fixture) { f.e.HostSysctls = nil }),
		"inference sysctl drift":   inference(func(f *fixture) { f.e.HostSysctls.G2HFallback = 0 }),
		"inference no guest cid":   inference(func(f *fixture) { f.procs[qemuPID].extraFile = map[string]string{"cmdline": "qemu\x00"} }),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := run(t, edit); !errors.Is(err, ErrChannel) || got != (Result{}) {
				t.Fatalf("got %+v, %v; want %v", got, err, ErrChannel)
			}
		})
	}
}

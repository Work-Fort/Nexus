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

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/procident"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

const (
	liveID     = "nexus-iso-g-1"
	hostMounts = "1 0 8:1 / / rw - ext4 src rw\n2 1 0:5 / /run rw - tmpfs tmpfs rw\n"
)

// live is a running sandbox of generation g-1 as the verifier helper sees it, and the request
// that describes it.
type live struct {
	procs map[int]*fakeProc
	req   isolatedproto.LiveRequest
	host  []vsockproof.VsockSocket
	gate  string   // the pinned gate
	out   string   // the generation's output directory
	fd    *os.File // the descriptor passed for it; nil: out, opened
	noFD  bool
	// edit changes the finished proc tree.
	edit func(root string)
}

// The three mounts Kata makes in a sandbox's share, as virtiofsd sees them.
const (
	rootfsAt = "/passthrough/" + liveID + "/rootfs"
	gateAt   = "/passthrough/sandbox-0a1b2c3d-nexus-isolated-gate"
	outAt    = "/passthrough/sandbox-4e5f6a7b-out"
	vfsRoot  = "30 1 0:5 /kata-containers/shared/sandboxes/" + liveID + "/rw / ro - tmpfs tmpfs rw\n"
)

func overlayMount(point, upper, work, lowers string) string {
	return "31 30 0:61 / " + point + " rw - overlay overlay rw,lowerdir=" + lowers + ",upperdir=" + upper + ",workdir=" + work + "\n"
}

func layer(id, leaf string) string { return isolatedproto.SnapshotDir + "/" + id + "/" + leaf }

func goodRootfs() string {
	return overlayMount(rootfsAt, layer("3", "fs"), layer("3", "work"), layer("2", "fs")+":"+layer("1", "fs"))
}

func bindMount(root, point, opts string) string {
	return "32 30 8:1 " + root + " " + point + " " + opts + " - ext4 src rw\n"
}

// mounts replaces the mounts beneath virtiofsd's root.
func (l *live) mounts(ms ...string) {
	l.procs[servePID].extraFile["mountinfo"] = vfsRoot + strings.Join(ms, "")
}

func (l *live) gateMount() string { return bindMount(l.gate, gateAt, "ro,nosuid,nodev") }
func (l *live) outMount() string  { return bindMount(l.out, outAt, "rw") }

func newLive(t *testing.T) *live {
	t.Helper()
	dir := t.TempDir()
	gate, out := filepath.Join(dir, "bin", vsockproof.GateName), filepath.Join(dir, "scratch", "g-1", "out")
	write(t, gate, "gate")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	base := isolatedproto.KataSharedDir + "/" + liveID
	procs := goodProcs()
	procs[1].extraFile["mountinfo"] = hostMounts
	procs[shimPID].extraFile = map[string]string{
		"cmdline":   "shim\x00-namespace\x00nexus\x00-id\x00" + liveID + "\x00",
		"mountinfo": hostMounts + "3 2 0:5 /kata-containers/shared/sandboxes/" + liveID + "/rw " + base + "/ro ro - tmpfs tmpfs rw\n",
	}
	procs[qemuPID].extraFile = map[string]string{"cmdline": "qemu\x00-name\x00sandbox-" + liveID + "\x00-device\x00vhost-vsock-pci,vhostfd=3,guest-cid=42\x00"}
	procs[vfsPID].extraFile = map[string]string{"cmdline": "virtiofsd\x00"}
	procs[servePID].extraFile = map[string]string{
		"cmdline": "virtiofsd\x00--shared-dir\x00" + base + "/ro\x00",
	}
	procs[1].extraFile["cmdline"] = "init\x00"
	l := &live{procs: procs, gate: gate, out: out, req: isolatedproto.LiveRequest{
		Generation: "g-1", Namespace: "nexus", ExpectedProfile: isolatedproto.ProfileOffline, ExpectedNSInode: 4026532100,
		ExpectedShimExe: isolatedproto.KataShimExe, ExpectedExports: isolatedproto.VirtiofsExports(liveID),
		ConfiguredVMM: "qemu", GuestReport: goodGuest().report(t), HostKernel: "6.18.62",
		Rootfs: isolatedproto.RootfsLayers{Upper: "3", Lowers: []string{"2", "1"}},
	}}
	l.mounts(goodRootfs(), l.gateMount(), l.outMount())
	return l
}

// inference turns l into a KATA_INFERENCE sandbox with a listener on port 1025.
func (l *live) inference() {
	l.req.ExpectedProfile, l.req.ExpectedInferencePort, l.req.ExpectedListenerInode = isolatedproto.ProfileInference, 1025, 70
	l.req.ChildVsock = []vsockproof.VsockSocket{{State: vsockproof.VsockStateListen, SrcPort: 1025, Inode: 70}}
}

func (l *live) verify(t *testing.T) (Result, error) {
	t.Helper()
	root := procTree(t, l.procs)
	link(t, isolatedproto.KataShimExe, filepath.Join(root, strconv.Itoa(shimPID), "exe"))
	link(t, hostNS, filepath.Join(root, "self", "ns", "net"))
	for n, v := range map[string]string{"ns_mode": "global", "child_ns_mode": "global", "g2h_fallback": "1"} {
		write(t, filepath.Join(root, "sys", "net", "vsock", n), v+"\n")
	}
	if l.edit != nil {
		l.edit(root)
	}
	if l.fd == nil && !l.noFD {
		f, err := os.Open(l.out)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		l.fd = f
	}
	return Host{ProcRoot: root, Gate: l.gate, GateOwner: uint32(os.Getuid()), Output: l.fd, HostVsock: func() ([]vsockproof.VsockSocket, error) { return l.host, nil },
		SocketDomain: func(int, int) (int, error) { return unix.AF_UNIX, nil }}.VerifyLive(l.req)
}

func TestVerifyLive(t *testing.T) {
	want := Result{Shim: ref(shimPID), VMMProc: ref(qemuPID), Virtiofsd: ref(servePID), VMM: "qemu",
		KVM: vsockproof.KVMState{VM: true, VCPUs: 1}, GuestKernel: "6.12.1-guest"}
	if got, err := newLive(t).verify(t); err != nil || got != want {
		t.Fatalf("offline: %+v, %v", got, err)
	}
	l := newLive(t)
	l.inference()
	want.GuestCID = 42
	if got, err := l.verify(t); err != nil || got != want {
		t.Fatalf("inference: %+v, %v", got, err)
	}
}

func TestVerifyLiveRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		want      error
		inference bool
		edit      func(l *live)
	}{
		"traversal generation": {want: isolatedproto.ErrRefused, edit: func(l *live) { l.req.Generation = "../g-1" }},
		"empty generation":     {want: isolatedproto.ErrRefused, edit: func(l *live) { l.req.Generation = "" }},
		"bad namespace":        {want: isolatedproto.ErrRefused, edit: func(l *live) { l.req.Namespace = "a/b" }},
		"another executable":   {want: isolatedproto.ErrRefused, edit: func(l *live) { l.req.ExpectedShimExe = "/bin/sh" }},
		"another sandbox's exports": {want: isolatedproto.ErrRefused, edit: func(l *live) {
			l.req.ExpectedExports = isolatedproto.VirtiofsExports("nexus-iso-g-2")
		}},
		"arbitrary export":   {want: isolatedproto.ErrRefused, edit: func(l *live) { l.req.ExpectedExports = []string{"/home"} }},
		"no netns inode":     {want: isolatedproto.ErrRefused, edit: func(l *live) { l.req.ExpectedNSInode = 0 }},
		"unknown profile":    {want: isolatedproto.ErrRefused, edit: func(l *live) { l.req.ExpectedProfile = "KATA" }},
		"offline with port":  {want: isolatedproto.ErrRefused, edit: func(l *live) { l.req.ExpectedInferencePort = 1025 }},
		"offline with inode": {want: isolatedproto.ErrRefused, edit: func(l *live) { l.req.ExpectedListenerInode = 70 }},
		"offline with listener": {want: ErrChannel, edit: func(l *live) {
			l.req.ChildVsock = []vsockproof.VsockSocket{{State: vsockproof.VsockStateListen, SrcPort: 1025, Inode: 70}}
		}},
		"port 0":            {isolatedproto.ErrRefused, true, func(l *live) { l.req.ExpectedInferencePort = 0 }},
		"port 1024":         {isolatedproto.ErrRefused, true, func(l *live) { l.req.ExpectedInferencePort = 1024 }},
		"port any":          {isolatedproto.ErrRefused, true, func(l *live) { l.req.ExpectedInferencePort = 4294967295 }},
		"no listener inode": {isolatedproto.ErrRefused, true, func(l *live) { l.req.ExpectedListenerInode = 0 }},
		"another listener":  {ErrChannel, true, func(l *live) { l.req.ExpectedListenerInode = 71 }},
		"stale generation": {want: ErrIdentity, edit: func(l *live) {
			l.req.Generation, l.req.ExpectedExports = "g-2", isolatedproto.VirtiofsExports("nexus-iso-g-2")
		}},
		"other containerd ns": {want: ErrIdentity, edit: func(l *live) { l.req.Namespace = "other" }},
		"no shim":             {want: ErrIdentity, edit: func(l *live) { delete(l.procs, shimPID); l.edit = nil }},
		"a second shim": {want: ErrIdentity, edit: func(l *live) {
			l.procs[200] = &fakeProc{ppid: 1, comm: "x", ns: childNS, extraFile: l.procs[shimPID].extraFile}
		}},
		"no VMM":             {want: ErrUnsupportedVMM, edit: func(l *live) { delete(l.procs, qemuPID) }},
		"shim in host netns": {want: ErrNetNS, edit: func(l *live) { l.procs[shimPID].ns = hostNS }},
		"other child netns":  {want: ErrNetNS, edit: func(l *live) { l.req.ExpectedNSInode++ }},
		"foreign vsock":      {want: ErrForeignVsock, edit: func(l *live) { l.host = []vsockproof.VsockSocket{{Inode: 501}} }},
		"writable export": {want: ErrVirtiofs, edit: func(l *live) {
			mi := l.procs[servePID].extraFile
			mi["mountinfo"] = strings.Replace(mi["mountinfo"], " / ro ", " / rw ", 1)
		}},
		"guest-ro but daemon-rw gate": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), bindMount(l.gate, gateAt, "rw,nosuid,nodev"), l.outMount())
		}},
		"writable private copy of the gate": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), bindMount(filepath.Dir(l.out)+"/gate/nexus-isolated-gate", gateAt, "rw"), l.outMount())
		}},
		"read-only private copy of the gate": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), bindMount(filepath.Dir(l.out)+"/gate/nexus-isolated-gate", gateAt, "ro"), l.outMount())
		}},
		"replaced gate": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), bindMount(l.gate+"//deleted", gateAt, "ro"), l.outMount())
		}},
		"gate on another device": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), strings.Replace(l.gateMount(), " 8:1 ", " 8:2 ", 1), l.outMount())
		}},
		"writable alias of the gate": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), l.gateMount(), l.outMount(), bindMount(l.gate, "/passthrough/sandbox-00000000-x", "rw"))
		}},
		"gate mounted twice": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), l.gateMount(), l.gateMount(), l.outMount())
		}},
		"no gate mount":                {want: ErrVirtiofs, edit: func(l *live) { l.mounts(goodRootfs(), l.outMount()) }},
		"pinned gate of another owner": {want: ErrVirtiofs, edit: func(l *live) { l.gate = "/nonexistent/nexus-isolated-gate" }},
		"group-writable pinned gate":   {want: ErrVirtiofs, edit: func(l *live) { _ = os.Chmod(l.gate, 0o775) }},
		"output of another generation": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), l.gateMount(), bindMount(strings.Replace(l.out, "/g-1/", "/g-2/", 1), outAt, "rw"))
		}},
		"arbitrary directory named out": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), l.gateMount(), bindMount("/home/user/out", outAt, "rw"))
		}},
		"read-only output": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), l.gateMount(), bindMount(l.out, outAt, "ro"))
		}},
		"stacked output": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), l.gateMount(), l.outMount(), l.outMount())
		}},
		"no output mount":      {want: ErrVirtiofs, edit: func(l *live) { l.mounts(goodRootfs(), l.gateMount()) }},
		"no output descriptor": {want: isolatedproto.ErrRefused, edit: func(l *live) { l.noFD = true }},
		"descriptor of another generation's output": {want: isolatedproto.ErrRefused, edit: func(l *live) {
			l.out = strings.Replace(l.out, "/g-1/", "/g-2/", 1)
			_ = os.MkdirAll(l.out, 0o755)
			l.mounts(goodRootfs(), l.gateMount(), l.outMount())
		}},
		"descriptor of the scratch dir": {want: isolatedproto.ErrRefused, edit: func(l *live) { l.out = filepath.Dir(l.out) }},
		"descriptor of a file":          {want: ErrVirtiofs, edit: func(l *live) { l.out = l.gate }},
		"descriptor of a removed output": {want: ErrVirtiofs, edit: func(l *live) {
			l.fd, _ = os.Open(l.out)
			_ = os.Remove(l.out)
			_ = os.Mkdir(l.out, 0o755)
		}},
		"rootfs upper of a sibling": {want: ErrVirtiofs, edit: func(l *live) { l.req.Rootfs.Upper = "9" }},
		"rootfs work of a sibling": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(overlayMount(rootfsAt, layer("3", "fs"), layer("9", "work"), layer("2", "fs")+":"+layer("1", "fs")), l.gateMount(), l.outMount())
		}},
		"rootfs lowers reordered": {want: ErrVirtiofs, edit: func(l *live) { l.req.Rootfs.Lowers = []string{"1", "2"} }},
		"rootfs lower missing":    {want: ErrVirtiofs, edit: func(l *live) { l.req.Rootfs.Lowers = []string{"2"} }},
		"rootfs id is a path":     {want: ErrVirtiofs, edit: func(l *live) { l.req.Rootfs.Upper = "../3" }},
		"no rootfs metadata":      {want: ErrVirtiofs, edit: func(l *live) { l.req.Rootfs = isolatedproto.RootfsLayers{} }},
		"rootfs of another generation": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(strings.Replace(goodRootfs(), liveID, "nexus-iso-g-2", 1), l.gateMount(), l.outMount())
		}},
		"extra read-only child of the share": {want: ErrVirtiofs, edit: func(l *live) {
			l.mounts(goodRootfs(), l.gateMount(), l.outMount(),
				"33 30 0:5 /kata-containers/shared/sandboxes/"+liveID+"/rw/x /x ro - tmpfs tmpfs rw\n")
		}},
		"impostor executable": {want: vsockproof.ErrRefused, edit: func(l *live) {
			l.edit = func(root string) {
				exe := filepath.Join(root, strconv.Itoa(shimPID), "exe")
				_ = os.Remove(exe)
				_ = os.Symlink("/tmp/shim", exe)
			}
		}},
		"verifier outside the host netns": {want: ErrNetNS, edit: func(l *live) {
			l.edit = func(root string) {
				own := filepath.Join(root, "self", "ns", "net")
				_ = os.Remove(own)
				_ = os.Symlink(childNS, own)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLive(t)
			if c.inference {
				l.inference()
			}
			c.edit(l)
			if name == "no shim" {
				l.procs[shimPID] = &fakeProc{ppid: 1, comm: "sleep", ns: childNS, extraFile: map[string]string{"cmdline": "sleep\x00"}}
			}
			if got, err := l.verify(t); !errors.Is(err, c.want) || got != (Result{}) {
				t.Fatalf("got %+v, %v; want %v", got, err, c.want)
			}
		})
	}
}

func TestVerifyTeardown(t *testing.T) {
	const scratch = "/var/lib/nexus/scratch/g-1"
	req := func() isolatedproto.TeardownRequest {
		return isolatedproto.TeardownRequest{Generation: "g-1", Namespace: "nexus", ExpectedScratchDir: scratch,
			ExpectedProcs: []procident.ProcRef{ref(shimPID), ref(qemuPID), ref(servePID)}}
	}
	run := func(t *testing.T, r isolatedproto.TeardownRequest, selfMounts, hostExtra string, procs map[int]*fakeProc) error {
		if procs == nil {
			procs = map[int]*fakeProc{}
		}
		procs[1] = &fakeProc{comm: "init", ns: hostNS, extraFile: map[string]string{"cmdline": "init\x00", "mountinfo": hostMounts + hostExtra}}
		root := procTree(t, procs)
		write(t, filepath.Join(root, "self", "mountinfo"), selfMounts)
		return Host{ProcRoot: root}.VerifyTeardown(r)
	}
	if err := run(t, req(), hostMounts, "", nil); err != nil {
		t.Fatal(err)
	}
	// A pid that names another process now is gone; nothing else of it is inspected.
	reused := func(start string) map[int]*fakeProc {
		return map[int]*fakeProc{qemuPID: {ppid: 1, comm: "sleep", ns: hostNS, extraFile: map[string]string{"cmdline": "sleep\x00",
			"stat": fmt.Sprintf("%d (sleep) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 %s 0\n", qemuPID, start)}}}
	}
	if err := run(t, req(), hostMounts, "", reused("99999")); err != nil {
		t.Fatalf("reused pid: %v", err)
	}
	if err := run(t, req(), hostMounts, "", reused(strconv.FormatUint(startOf(qemuPID), 10))); err == nil {
		t.Fatal("the verified VMM still runs")
	}
	named := map[int]*fakeProc{900: {ppid: 1, comm: "x", ns: hostNS, extraFile: map[string]string{"cmdline": "qemu\x00-name\x00sandbox-" + liveID + "\x00"}}}
	if err := run(t, req(), hostMounts, "", named); err == nil {
		t.Fatal("a process still names the sandbox")
	}
	for name, m := range map[string]string{
		"netns mount":  "9 1 0:4 net:[1] /run/nexus/netns/isolated/g-1 rw - nsfs nsfs rw\n",
		"share":        "9 1 0:5 / " + isolatedproto.KataSharedDir + "/" + liveID + "/rw rw - tmpfs tmpfs rw\n",
		"scratch":      "9 1 0:5 / " + scratch + " rw - tmpfs tmpfs rw\n",
		"in scratch":   "9 1 0:5 / " + scratch + "/out rw - tmpfs tmpfs rw\n",
		"gate mount":   "9 1 8:1 /usr/bin/nexus-isolated-gate /run/nexus/netns/isolated/g-1.gate/nexus-isolated-gate ro - ext4 src rw\n",
		"deleted path": "9 1 0:4 net:[1] /run/nexus/netns/isolated/g-1//deleted rw - nsfs nsfs rw\n",
	} {
		if err := run(t, req(), hostMounts, m, nil); err == nil {
			t.Errorf("%s in the host mount namespace passed", name)
		}
		if err := run(t, req(), hostMounts+m, "", nil); err == nil {
			t.Errorf("%s in the verifier's mount namespace passed", name)
		}
	}
	if err := run(t, req(), "", "", nil); err == nil {
		t.Error("an empty mount table passed")
	}
	if err := run(t, req(), hostMounts, "9 1 0:4 net:[1] /run/nexus/netns/isolated/g-10 rw - nsfs nsfs rw\n", nil); err != nil {
		t.Errorf("another generation's mount: %v", err)
	}
	for name, edit := range map[string]func(r *isolatedproto.TeardownRequest){
		"generation":       func(r *isolatedproto.TeardownRequest) { r.Generation = "../g-1" },
		"namespace":        func(r *isolatedproto.TeardownRequest) { r.Namespace = "" },
		"other scratch":    func(r *isolatedproto.TeardownRequest) { r.ExpectedScratchDir = "/var/lib/nexus/scratch/g-2" },
		"relative scratch": func(r *isolatedproto.TeardownRequest) { r.ExpectedScratchDir = "g-1" },
		"unclean scratch":  func(r *isolatedproto.TeardownRequest) { r.ExpectedScratchDir = "/x/../y/g-1" },
		"no start time":    func(r *isolatedproto.TeardownRequest) { r.ExpectedProcs[1].StartTime = 0 },
		"pid 1":            func(r *isolatedproto.TeardownRequest) { r.ExpectedProcs[0].PID = 1 },
	} {
		r := req()
		edit(&r)
		if err := run(t, r, hostMounts, "", nil); !errors.Is(err, isolatedproto.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (Host{ProcRoot: t.TempDir()}).VerifyTeardown(req()); err == nil {
		t.Error("verified against an empty proc root")
	}
}

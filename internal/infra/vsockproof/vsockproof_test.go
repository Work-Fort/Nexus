// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeProc(t *testing.T, vals map[string]string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "sys", "net", "vsock")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range vals {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func isolated() map[string]string {
	return map[string]string{SysctlNSMode: "local", SysctlChildNSMode: "local", SysctlG2HFallback: "0"}
}

// Negative case 4: fail closed on unsupported kernels and bad settings.
func TestRefusal(t *testing.T) {
	if err := VerifyChildIsolated(fakeProc(t, isolated())); err != nil {
		t.Fatalf("isolated child refused: %v", err)
	}
	cases := []struct {
		name string
		mut  func(map[string]string)
		want error
	}{
		{"ns_mode global", func(m map[string]string) { m[SysctlNSMode] = "global" }, ErrRefused},
		{"g2h_fallback 1", func(m map[string]string) { m[SysctlG2HFallback] = "1" }, ErrRefused},
		{"child_ns_mode missing", func(m map[string]string) { delete(m, SysctlChildNSMode) }, ErrUnsupported},
		{"ns_mode missing", func(m map[string]string) { delete(m, SysctlNSMode) }, ErrUnsupported},
		{"g2h missing", func(m map[string]string) { delete(m, SysctlG2HFallback) }, ErrUnsupported},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := isolated()
			c.mut(m)
			if err := VerifyChildIsolated(fakeProc(t, m)); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	// Preflight refuses a kernel without vsock netns support.
	if err := Preflight(t.TempDir()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("preflight on bare proc: %v", err)
	}
	m := isolated()
	delete(m, SysctlChildNSMode)
	if err := Preflight(fakeProc(t, m)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("preflight without child_ns_mode: %v", err)
	}
}

func TestHostSnapshotUnchanged(t *testing.T) {
	root := fakeProc(t, map[string]string{SysctlNSMode: "global", SysctlChildNSMode: "global", SysctlG2HFallback: "1"})
	a, err := SnapshotHost(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHostUnchanged(a, a); err != nil {
		t.Fatal(err)
	}
	_ = WriteSysctl(root, SysctlChildNSMode, "local")
	b, _ := SnapshotHost(root)
	if VerifyHostUnchanged(a, b) == nil {
		t.Fatal("host change not detected")
	}
}

func writeNet(t *testing.T, root, dev, route, route6 string) {
	t.Helper()
	d := filepath.Join(root, "net")
	_ = os.MkdirAll(d, 0o755)
	_ = os.WriteFile(filepath.Join(d, "dev"), []byte(dev), 0o644)
	_ = os.WriteFile(filepath.Join(d, "route"), []byte(route), 0o644)
	if route6 != "" {
		_ = os.WriteFile(filepath.Join(d, "ipv6_route"), []byte(route6), 0o644)
	}
}

const devHdr = "Inter-|   Receive\n face |bytes\n"
const routeHdr = "Iface\tDestination\tGateway\n"

func TestNoUplinks(t *testing.T) {
	root := t.TempDir()
	writeNet(t, root, devHdr+"    lo: 0 0\n", routeHdr, "")
	if err := VerifyNoUplinks(root); err != nil {
		t.Fatal(err)
	}
	writeNet(t, root, devHdr+"    lo: 0 0\n  eth0: 1 2\n", routeHdr, "")
	if !errors.Is(VerifyNoUplinks(root), ErrRefused) {
		t.Fatal("eth0 not refused")
	}
	writeNet(t, root, devHdr+"    lo: 0 0\n", routeHdr+"eth0\t00000000\t0101A8C0\n", "")
	if !errors.Is(VerifyNoUplinks(root), ErrRefused) {
		t.Fatal("ipv4 route not refused")
	}
	writeNet(t, root, devHdr+"    lo: 0 0\n", routeHdr,
		"00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 00200001       lo\n"+
			"fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     tap0\n")
	if !errors.Is(VerifyNoUplinks(root), ErrRefused) {
		t.Fatal("ipv6 route not refused")
	}
}

func diagMsg(state uint8, port, ino uint32) []byte {
	b := make([]byte, nlmsgHdrLen+vsockDiagMsgLen)
	le := binary.LittleEndian
	le.PutUint32(b, uint32(len(b)))
	le.PutUint16(b[4:], sockDiagByFamily)
	m := b[nlmsgHdrLen:]
	m[0], m[1], m[2] = AFVsock, 1, state
	le.PutUint32(m[4:], VMAddrCIDHost)
	le.PutUint32(m[8:], port)
	le.PutUint32(m[20:], ino)
	return b
}

func doneMsg() []byte {
	b := make([]byte, nlmsgHdrLen+4)
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	binary.LittleEndian.PutUint16(b[4:], nlmsgDone)
	return b
}

func TestDiagCodec(t *testing.T) {
	req := EncodeDiagRequest(7)
	if len(req) != 40 || req[16] != AFVsock || binary.LittleEndian.Uint16(req[4:]) != sockDiagByFamily {
		t.Fatalf("bad request %x", req)
	}
	buf := append(append(diagMsg(VsockStateListen, 4000, 11), diagMsg(VsockStateEstab, 4001, 12)...), doneMsg()...)
	socks, done, err := DecodeDiagResponse(buf)
	if err != nil || !done || len(socks) != 2 {
		t.Fatalf("socks=%v done=%v err=%v", socks, done, err)
	}
	if !socks[0].Listening() || socks[0].SrcPort != 4000 || socks[0].Inode != 11 || socks[1].Listening() {
		t.Fatalf("decoded %+v", socks)
	}
	if _, _, err := DecodeDiagResponse(diagMsg(1, 1, 1)[:20]); err == nil {
		t.Fatal("short message accepted")
	}
}

// Listener policy: offline 0, inference exactly the Nexus listener. A late
// host-root listener (negative case 1) lives in the global dump only; a
// sibling child's listener (case 2) or a stale listener of a cancelled
// child (case 3) lives in another netns's dump. Any of them showing up in
// C's dump fails the proof.
func TestListenerPolicy(t *testing.T) {
	nexus := VsockSocket{State: VsockStateListen, SrcCID: VMAddrCIDHost, SrcPort: 5000, Inode: 42}
	foreign := VsockSocket{State: VsockStateListen, SrcCID: VMAddrCIDHost, SrcPort: 5001, Inode: 43}
	conn := VsockSocket{State: VsockStateEstab, Inode: 44}
	if err := VerifyListeners(ModeOffline, []VsockSocket{conn}, 0); err != nil {
		t.Fatal(err)
	}
	if VerifyListeners(ModeOffline, []VsockSocket{foreign}, 0) == nil {
		t.Fatal("offline listener accepted")
	}
	if err := VerifyListeners(ModeInference, []VsockSocket{nexus, conn}, 42); err != nil {
		t.Fatal(err)
	}
	if VerifyListeners(ModeInference, []VsockSocket{nexus, foreign}, 42) == nil {
		t.Fatal("second listener accepted")
	}
	if VerifyListeners(ModeInference, []VsockSocket{foreign}, 42) == nil {
		t.Fatal("non-Nexus listener accepted")
	}
	low := nexus
	low.SrcPort = 80
	if VerifyListeners(ModeInference, []VsockSocket{low}, 42) == nil {
		t.Fatal("privileged port accepted")
	}
}

func TestForeignVsockFDs(t *testing.T) {
	global := map[uint64]bool{100: true}
	child := map[uint64]bool{200: true}
	ok := []FDInfo{{FD: 3, Target: "socket:[200]", SocketInode: 200}, {FD: 4, Target: VhostVsockDev}}
	if err := VerifyNoForeignVsockFDs(ok, global, child); err != nil {
		t.Fatal(err)
	}
	if !HasVhostVsock(ok) {
		t.Fatal("vhost fd not found")
	}
	bad := append(ok, FDInfo{FD: 9, Target: "socket:[100]", SocketInode: 100})
	if !errors.Is(VerifyNoForeignVsockFDs(bad, global, child), ErrRefused) {
		t.Fatal("inherited global vsock fd accepted")
	}
}

func TestScanFDsSelf(t *testing.T) {
	fds, err := ScanFDs("/proc", os.Getpid())
	if err != nil {
		t.Skipf("no /proc: %v", err)
	}
	if len(fds) == 0 {
		t.Fatal("no fds")
	}
}

func TestTraceAnalysis(t *testing.T) {
	good := `1200 socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0) = 5
1200 clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD}, 88) = 1201
1201 openat(AT_FDCWD, "/dev/vhost-vsock", O_RDWR|O_CLOEXEC) = 17
[pid  1201] socket(AF_VSOCK, SOCK_STREAM|SOCK_CLOEXEC, 0) = 18
1201 openat(AT_FDCWD, "/dev/kvm", O_RDWR) = -1 EACCES (Permission denied)
`
	in := func(log string) TraceInput {
		ev, err := ParseTrace(strings.NewReader(log))
		if err != nil {
			t.Fatal(err)
		}
		return TraceInput{Events: ev, RootNetNS: "net:[7]", ChildNetNS: "net:[7]"}
	}
	v := AnalyzeTrace(in(good))
	if err := v.Err(); err != nil || !v.OpenedInChild || v.RootPID != 1200 || len(v.VhostOpeners) != 1 || v.VhostOpeners[0] != 1201 || len(v.VsockSockets) != 1 {
		t.Fatalf("verdict %+v err %v", v, err)
	}
	for name, extra := range map[string]string{
		"setns":   "1201 setns(7, CLONE_NEWNET) = 0\n",
		"setns0":  "1201 setns(7, 0) = 0\n",
		"unshare": "1200 unshare(CLONE_NEWNET) = 0\n1200 socket(AF_VSOCK, SOCK_STREAM, 0) = 19\n",
		"resumed": "1201 unshare(CLONE_NEWNET <unfinished ...>\n1201 <... unshare resumed>) = 0\n1201 openat(AT_FDCWD, \"/dev/vhost-vsock\", O_RDWR) = 20\n",
		"clone":   "1200 clone(child_stack=NULL, flags=CLONE_NEWNET|SIGCHLD) = 1300\n1300 socket(AF_VSOCK, SOCK_STREAM, 0) = 3\n",
	} {
		if AnalyzeTrace(in(good+extra)).Err() == nil {
			t.Fatalf("%s: netns change not refused", name)
		}
	}
	// Root started outside C.
	bad := in(good)
	bad.RootNetNS = "net:[1]"
	if AnalyzeTrace(bad).Err() == nil {
		t.Fatal("root outside C accepted")
	}
	// Root netns not recorded.
	bad = in(good)
	bad.RootNetNS = ""
	if AnalyzeTrace(bad).Err() == nil {
		t.Fatal("unrecorded root netns accepted")
	}
	// vhost open without an AF_VSOCK socket.
	noSock := strings.Replace(good, "socket(AF_VSOCK", "socket(AF_UNIX", 1)
	if AnalyzeTrace(in(noSock)).Err() == nil {
		t.Fatal("trace without AF_VSOCK socket accepted")
	}
	// Opener outside the traced root's tree does not count.
	orphan := "1200 socket(AF_UNIX, SOCK_STREAM, 0) = 5\n" +
		"999 openat(AT_FDCWD, \"/dev/vhost-vsock\", O_RDWR) = 17\n999 socket(AF_VSOCK, SOCK_STREAM, 0) = 18\n"
	if v := AnalyzeTrace(in(orphan)); v.Err() == nil || len(v.OutsideTree) != 1 {
		t.Fatalf("opener outside tree accepted: %+v", v)
	}
	if AnalyzeTrace(in("1 openat(AT_FDCWD, \"/dev/null\", O_RDONLY) = 3\n")).Err() == nil {
		t.Fatal("trace without vhost open accepted")
	}
}

func TestRootsConfinement(t *testing.T) {
	r, _ := confinedRoots(t)
	if err := os.MkdirAll(r.NetNS, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "../x", "a/b", "A", ".hidden", strings.Repeat("a", 64)} {
		if _, err := r.NSPath(bad); err == nil {
			t.Fatalf("generation %q accepted", bad)
		}
	}
	if _, err := (Roots{NetNS: "rel"}).NSPath("g1"); err == nil {
		t.Fatal("relative root accepted")
	}
	p, err := r.NSPath("gen-1")
	if err != nil || filepath.Dir(p) != r.NetNS {
		t.Fatalf("path %q err %v", p, err)
	}
	for _, g := range []string{"gen-1", "gen-2", "gen-3"} {
		_ = os.WriteFile(filepath.Join(r.NetNS, g), nil, 0o600)
	}
	orph, err := r.Orphans(map[string]bool{"gen-2": true})
	if err != nil || len(orph) != 2 || orph[0] != "gen-1" || orph[1] != "gen-3" {
		t.Fatalf("orphans %v err %v", orph, err)
	}
}

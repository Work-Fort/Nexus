// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"os"
	"testing"
	"time"
)

// TestSCMRightsRoundTrip passes an fd over SCM_RIGHTS without privilege.
func TestSCMRightsRoundTrip(t *testing.T) {
	a, b, err := socketpair()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := SendFDs(a, []byte("listener"), w); err != nil {
		t.Fatal(err)
	}
	w.Close()
	msg, files, err := RecvFDs(b, 1)
	if err != nil || string(msg) != "listener" || len(files) != 1 {
		t.Fatalf("msg=%q files=%d err=%v", msg, len(files), err)
	}
	defer files[0].Close()
	if _, err := files[0].Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := r.Read(buf); err != nil || buf[0] != 'x' {
		t.Fatalf("read %q err %v", buf, err)
	}
}

// liveEnv gates the live proof: it needs root (CAP_SYS_ADMIN), vsock_loopback
// (a host without a G2H transport routes VMADDR_CID_HOST to loopback), a kernel
// with vsock netns support. CI skips it.
func liveEnv(t *testing.T) Roots {
	t.Helper()
	if os.Getenv("NEXUS_VSOCK_PROOF_LIVE") != "1" {
		t.Skip("set NEXUS_VSOCK_PROOF_LIVE=1 on a vsock-netns host to run the live proof")
	}
	if err := Preflight("/proc"); err != nil {
		t.Fatalf("live preflight: %v", err)
	}
	r, _ := confinedRoots(t)
	return r
}

const probeTimeout = 500 * time.Millisecond

// Live negative cases 1-3 at the namespace level (no guest): the listener
// in C accepts only from C; a host-root listener created later is not
// reachable from C; same-port listeners in sibling children are isolated;
// a cancelled child's listener is unreachable from its replacement.
func TestLiveIsolation(t *testing.T) {
	roots := liveEnv(t)
	host, _ := SnapshotHost("/proc")

	c1, err := CreateLocalChild(roots, "c1", CreateOptions{Listen: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := CreateLocalChild(roots, "c2", CreateOptions{Listen: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	// The listener accepts from inside C1 only.
	if ok, _ := ProbeConnect(c1.NS, VMAddrCIDHost, c1.Port, probeTimeout); !ok {
		t.Fatal("C1 cannot reach its own listener")
	}
	if ok, _ := ProbeConnect(nil, VMAddrCIDHost, c1.Port, probeTimeout); ok {
		t.Fatal("host root reached C1 listener")
	}
	if ok, _ := ProbeConnect(c2.NS, VMAddrCIDHost, c1.Port, probeTimeout); ok {
		t.Fatal("C2 reached C1 listener")
	}

	// Case 1: a late host-root listener is invisible from C1.
	late, err := hostListener()
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	if ok, _ := ProbeConnect(c1.NS, VMAddrCIDHost, late.port, probeTimeout); ok {
		t.Fatal("C1 reached late host listener")
	}

	// Listener policy from sock_diag inside C1: exactly the Nexus listener.
	socks, err := DumpVsock(c1.NS)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyListeners(ModeInference, socks, uint32(c1.Inode)); err != nil {
		t.Fatal(err)
	}

	// Case 3: cancel C1 (listener closed first), new child C3 cannot reach it.
	oldPort := c1.Port
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}
	c3, err := CreateLocalChild(roots, "c3", CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	if ok, _ := ProbeConnect(c3.NS, VMAddrCIDHost, oldPort, probeTimeout); ok {
		t.Fatal("C3 reached stale C1 listener")
	}
	socks, err = DumpVsock(c3.NS)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyListeners(ModeOffline, socks, 0); err != nil {
		t.Fatal(err)
	}

	// Crash reconciliation: c2's mount is an orphan once dropped from live.
	orph, err := roots.Orphans(map[string]bool{"c3": true})
	if err != nil || len(orph) != 1 || orph[0] != "c2" {
		t.Fatalf("orphans %v err %v", orph, err)
	}
	if err := roots.Teardown("c2"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c2.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("c2 mount survived teardown: %v", err)
	}

	after, _ := SnapshotHost("/proc")
	if err := VerifyHostUnchanged(host, after); err != nil {
		t.Fatal(err)
	}
}

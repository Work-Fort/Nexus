// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

func fakeOps() childOps {
	return childOps{
		dump: func() ([]vsockproof.VsockSocket, error) {
			return []vsockproof.VsockSocket{{State: vsockproof.VsockStateListen, Inode: 42}}, nil
		},
		dial: func(cid, port uint32) (bool, error) {
			return cid == vsockproof.VMAddrCIDHost && port == 2000, nil
		},
		verify: func() error { return errors.New("g2h_fallback is 1") },
	}
}

func TestProbeRoundTripOverSeqpacket(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent, child := os.NewFile(uintptr(fds[0]), "p"), os.NewFile(uintptr(fds[1]), "c")
	done := make(chan error, 1)
	go func() { done <- serveProbes(child, fakeOps()) }()

	c := probeClient{sock: parent}
	rep, err := c.call(probeRequest{Op: opDumpChild})
	if err != nil || len(rep.Sockets) != 1 || rep.Sockets[0].Inode != 42 {
		t.Fatalf("dump %+v %v", rep, err)
	}
	rep, err = c.call(probeRequest{Op: opDialChild, CID: vsockproof.VMAddrCIDHost, Port: 2000})
	if err != nil || !rep.Accepted {
		t.Fatalf("dial %+v %v", rep, err)
	}
	rep, err = c.call(probeRequest{Op: opDialChild, CID: vsockproof.VMAddrCIDHost, Port: 9})
	if err != nil || rep.Accepted {
		t.Fatalf("dial other port %+v %v", rep, err)
	}
	// The child's verification failure reaches the parent (fail closed).
	if _, err := c.call(probeRequest{Op: opVerify}); err == nil {
		t.Fatal("verify failure not propagated")
	}
	if _, err := c.call(probeRequest{Op: "exec"}); err == nil {
		t.Fatal("unknown op accepted")
	}
	parent.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	child.Close()
}

func TestHandleProbeBadJSON(t *testing.T) {
	if rep := handleProbe(fakeOps(), []byte("{")); rep.Err == "" {
		t.Fatal("bad json accepted")
	}
}

func TestReadRootNetNS(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "log.netns")
	_ = os.WriteFile(p, []byte("0 net:[4026532000]\n"), 0o600)
	ns, pid, nsPath, err := readRootNetNS(p)
	if err != nil || ns != "net:[4026532000]" || pid != 0 || nsPath != "" {
		t.Fatalf("%q %d %q %v", ns, pid, nsPath, err)
	}
	_ = os.WriteFile(p, []byte("0 net:[4026532000] /run/nexus/netns/vsockproof/c\n"), 0o600)
	if ns, _, nsPath, err := readRootNetNS(p); err != nil || ns != "net:[4026532000]" || nsPath != "/run/nexus/netns/vsockproof/c" {
		t.Fatalf("%q %q %v", ns, nsPath, err)
	}
	for _, bad := range []string{"", "x net:[1]", "-1 net:[1]", "0 mnt:[1]", "0 net:[1] rel/path", "0 net:[1] /a/../b", "0 net:[1] /a /b"} {
		_ = os.WriteFile(p, []byte(bad), 0o600)
		if _, _, _, err := readRootNetNS(p); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if _, _, _, err := readRootNetNS(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing record accepted")
	}
}

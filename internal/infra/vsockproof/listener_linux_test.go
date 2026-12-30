// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"net"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestValidateListenerPort(t *testing.T) {
	for _, p := range []uint32{0, 1, 1023, 1024, 4294967295} {
		if err := ValidateListenerPort(p); !errors.Is(err, ErrRefused) {
			t.Errorf("port %d: %v", p, err)
		}
		if _, err := ListenHost(nil, p); !errors.Is(err, ErrRefused) {
			t.Errorf("listen on port %d: %v", p, err)
		}
	}
	for _, p := range []uint32{1025, 50000, 4294967294} {
		if err := ValidateListenerPort(p); err != nil {
			t.Error(err)
		}
	}
}

func TestVerifyTransferredListener(t *testing.T) {
	type in struct {
		id          SocketIdentity
		port        uint32
		want        uint64
		child, host []VsockSocket
	}
	ln := func(port, inode uint32) VsockSocket {
		return VsockSocket{Type: unix.SOCK_STREAM, State: VsockStateListen, SrcCID: VMAddrCIDHost, SrcPort: port, Inode: inode}
	}
	good := func() in {
		return in{id: SocketIdentity{Domain: unix.AF_VSOCK, Type: unix.SOCK_STREAM, Listening: true, CID: VMAddrCIDHost, Port: 1025, Inode: 70},
			port: 1025, want: 70, child: []VsockSocket{ln(1025, 70)}, host: []VsockSocket{ln(5000, 9)}}
	}
	verify := func(i in) error { return VerifyTransferredListener(i.id, i.port, i.want, i.child, i.host) }
	if err := verify(good()); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*in){
		"another family":         func(i *in) { i.id.Domain = unix.AF_INET },
		"datagram":               func(i *in) { i.id.Type = unix.SOCK_DGRAM },
		"not listening":          func(i *in) { i.id.Listening = false },
		"another port":           func(i *in) { i.id.Port = 1026 },
		"any cid":                func(i *in) { i.id.CID = unix.VMADDR_CID_ANY },
		"another inode":          func(i *in) { i.id.Inode = 71 },
		"no expected inode":      func(i *in) { i.want, i.id.Inode = 0, 0 },
		"a host socket":          func(i *in) { i.host = append(i.host, ln(1025, 70)) },
		"unseen in the child":    func(i *in) { i.child = nil },
		"another child listener": func(i *in) { i.child = append(i.child, ln(1026, 72)) },
		"child inode differs":    func(i *in) { i.child[0].Inode = 72 },
		"child port differs":     func(i *in) { i.child[0].SrcPort = 1026 },
		"control port":           func(i *in) { i.port, i.id.Port, i.child[0].SrcPort = 1024, 1024, 1024 },
	} {
		i := good()
		edit(&i)
		if err := verify(i); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestIdentifySocket(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ino, err := SocketInode(f)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := IdentifySocket(f); err != nil || id != (SocketIdentity{Domain: unix.AF_INET, Type: unix.SOCK_STREAM, Listening: true, Inode: ino}) {
		t.Fatalf("%+v, %v", id, err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	if _, err := IdentifySocket(null); err == nil {
		t.Fatal("a file identified as a socket")
	}
}

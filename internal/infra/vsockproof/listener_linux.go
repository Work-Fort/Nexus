// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// MinListenerPort is the lowest port of an inference listener: 1024 is the Kata agent's
// control port and lower ones are privileged.
const MinListenerPort = MinEphemeralPort + 1

// ValidateListenerPort refuses 0 to 1024 and VMADDR_PORT_ANY (4294967295).
func ValidateListenerPort(port uint32) error {
	if port < MinListenerPort || port == unix.VMADDR_PORT_ANY {
		return fmt.Errorf("%w: vsock port %d (must be %d to %d)", ErrRefused, port, MinListenerPort, uint32(unix.VMADDR_PORT_ANY-1))
	}
	return nil
}

// ListenHost binds one non-blocking AF_VSOCK listener on (VMADDR_CID_HOST, port) inside nsFD.
func ListenHost(nsFD *os.File, port uint32) (*os.File, error) {
	if err := ValidateListenerPort(port); err != nil {
		return nil, err
	}
	fd := -1
	err := InNetNS(nsFD, func() error {
		s, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			return err
		}
		err = unix.Bind(s, &unix.SockaddrVM{CID: VMAddrCIDHost, Port: port})
		if err == nil {
			err = unix.Listen(s, 16)
		}
		if err != nil {
			_ = unix.Close(s)
			return err
		}
		fd = s
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("vsockproof: listen on vsock port %d in C: %w", port, err)
	}
	return os.NewFile(uintptr(fd), "vsock-listener"), nil
}

// SocketIdentity is what a socket fd says about itself.
type SocketIdentity struct {
	Domain, Type int
	Listening    bool
	CID, Port    uint32
	Inode        uint64
}

// IdentifySocket reads the identity of a socket fd.
func IdentifySocket(f *os.File) (SocketIdentity, error) {
	var id SocketIdentity
	fd := int(f.Fd())
	var err error
	if id.Domain, err = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN); err != nil {
		return id, fmt.Errorf("SO_DOMAIN: %w", err)
	}
	if id.Type, err = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); err != nil {
		return id, fmt.Errorf("SO_TYPE: %w", err)
	}
	accept, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	if err != nil {
		return id, fmt.Errorf("SO_ACCEPTCONN: %w", err)
	}
	id.Listening = accept == 1
	if id.Inode, err = SocketInode(f); err != nil {
		return id, err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return id, fmt.Errorf("getsockname: %w", err)
	}
	if vm, ok := sa.(*unix.SockaddrVM); ok {
		id.CID, id.Port = vm.CID, vm.Port
	}
	return id, nil
}

// VerifyTransferredListener proves that a received socket is the one listener of C: an AF_VSOCK
// stream listener on (VMADDR_CID_HOST, port) with inode wantInode, which the dump of C shows as
// its only listener and the dump of the host root does not show at all.
func VerifyTransferredListener(id SocketIdentity, port uint32, wantInode uint64, child, host []VsockSocket) error {
	if err := ValidateListenerPort(port); err != nil {
		return err
	}
	switch {
	case id.Domain != unix.AF_VSOCK || id.Type != unix.SOCK_STREAM:
		return fmt.Errorf("%w: received socket has family %d, type %d, want an AF_VSOCK stream", ErrRefused, id.Domain, id.Type)
	case !id.Listening:
		return fmt.Errorf("%w: received socket is not listening", ErrRefused)
	case id.CID != VMAddrCIDHost || id.Port != port:
		return fmt.Errorf("%w: received socket is bound to %d:%d, want %d:%d", ErrRefused, id.CID, id.Port, VMAddrCIDHost, port)
	case wantInode == 0 || id.Inode != wantInode:
		return fmt.Errorf("%w: received socket inode %d, want %d", ErrRefused, id.Inode, wantInode)
	case InodeSet(host)[id.Inode]:
		return fmt.Errorf("%w: received socket belongs to the host root netns", ErrRefused)
	}
	n := 0
	for _, s := range child {
		if !s.Listening() {
			continue
		}
		n++
		if uint64(s.Inode) != id.Inode || s.SrcPort != port {
			return fmt.Errorf("%w: child netns listens on port %d (inode %d), want only %d (inode %d)", ErrRefused, s.SrcPort, s.Inode, port, id.Inode)
		}
	}
	if n != 1 {
		return fmt.Errorf("%w: child netns has %d listeners, want 1", ErrRefused, n)
	}
	return nil
}

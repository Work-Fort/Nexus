// SPDX-License-Identifier: Apache-2.0

package vsockinference

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// ListenInNetNS binds the inference AF_VSOCK listener synchronously inside child netns C (the
// caller verified it is in local mode with g2h_fallback=0) before the sandbox launches. A bind
// failure must abort the launch. The Kata control port is refused.
func ListenInNetNS(nsFD *os.File, port uint32) (net.Listener, error) {
	if err := domain.ValidateInferencePort(port); err != nil {
		return nil, err
	}
	var fd int
	err := vsockproof.InNetNS(nsFD, func() error {
		var err error
		fd, err = unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			return err
		}
		if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}); err != nil {
			_ = unix.Close(fd)
			return err
		}
		if err := unix.Listen(fd, 16); err != nil {
			_ = unix.Close(fd)
			return err
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("vsock inference: listen on port %d in C: %w", port, err)
	}
	return &vsockListener{fd: fd, port: port, done: make(chan struct{})}, nil
}

// ListenerFromFile serves a listener that was bound on port inside C by someone else (the
// nexus-isolated-netns helper) and verified by the caller. It takes over f.
func ListenerFromFile(f *os.File, port uint32) (net.Listener, error) {
	defer func() { _ = f.Close() }()
	if err := domain.ValidateInferencePort(port); err != nil {
		return nil, err
	}
	fd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("vsock inference: listener: %w", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil { // f.Fd made it blocking
		_ = unix.Close(fd)
		return nil, fmt.Errorf("vsock inference: listener: %w", err)
	}
	return &vsockListener{fd: fd, port: port, done: make(chan struct{})}, nil
}

// VsockAddr is an AF_VSOCK address.
type VsockAddr struct{ CID, Port uint32 }

func (a VsockAddr) Network() string { return "vsock" }
func (a VsockAddr) String() string  { return fmt.Sprintf("vsock://%d:%d", a.CID, a.Port) }

type vsockListener struct {
	fd   int
	port uint32
	mu   sync.RWMutex // Accept holds it shared across one bounded poll; Close takes it exclusively
	once sync.Once
	done chan struct{}
}

func (l *vsockListener) Accept() (net.Conn, error) {
	for {
		c, again, err := l.acceptOnce()
		if again {
			continue
		}
		return c, err
	}
}

func (l *vsockListener) acceptOnce() (net.Conn, bool, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	{
		select {
		case <-l.done:
			return nil, false, net.ErrClosed
		default:
		}
		pfd := []unix.PollFd{{Fd: int32(l.fd), Events: unix.POLLIN}}
		if _, err := unix.Poll(pfd, 100); err != nil && !errors.Is(err, unix.EINTR) {
			return nil, false, err
		}
		nfd, sa, err := unix.Accept4(l.fd, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		vm, ok := sa.(*unix.SockaddrVM)
		if !ok {
			_ = unix.Close(nfd)
			return nil, true, nil
		}
		return &vsockConn{File: os.NewFile(uintptr(nfd), "vsock"), peer: VsockAddr{vm.CID, vm.Port},
			local: VsockAddr{domain.VsockHostCID, l.port}}, false, nil
	}
}

func (l *vsockListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		l.mu.Lock()
		err = unix.Close(l.fd)
		l.mu.Unlock()
	})
	return err
}

func (l *vsockListener) Addr() net.Addr { return VsockAddr{domain.VsockHostCID, l.port} }

type vsockConn struct {
	*os.File
	peer, local VsockAddr
}

func (c *vsockConn) PeerCID() uint32      { return c.peer.CID }
func (c *vsockConn) LocalAddr() net.Addr  { return c.local }
func (c *vsockConn) RemoteAddr() net.Addr { return c.peer }

var _ PeerConn = (*vsockConn)(nil)

// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// Child is a live local-mode child netns C with its Nexus listener.
type Child struct {
	Generation string
	Path       string   // bind mount under Roots.NetNS
	NS         *os.File // fd of C's /proc/thread-self/ns/net
	Listener   *os.File // AF_VSOCK listener bound inside C (may be nil)
	Port       uint32
	Inode      uint64
	Host       HostSnapshot // host root sysctls before creation
}

// CreateOptions control CreateLocalChild.
type CreateOptions struct {
	Listen bool // create the Nexus listener (inference mode)
}

// CreateLocalChild runs the P -> C sequence on a locked OS thread that is
// discarded afterwards:
//
//	unshare(CLONE_NEWNET)            // disposable intermediate P
//	echo local > child_ns_mode       // inside P only
//	unshare(CLONE_NEWNET)            // fresh child C, ns_mode=local
//	echo 0 > g2h_fallback            // inside C only
//
// It verifies C (ns_mode local, g2h_fallback 0, loopback only, no routes),
// optionally binds the AF_VSOCK listener inside C, bind-mounts C under the
// confined root and checks the host root sysctls are unchanged. The calling
// process must be in the host root netns.
func CreateLocalChild(roots Roots, generation string, opts CreateOptions) (*Child, error) {
	path, err := roots.NSPath(generation)
	if err != nil {
		return nil, err
	}
	if err := Preflight("/proc"); err != nil {
		return nil, err
	}
	before, err := SnapshotHost("/proc")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(roots.netnsRoot(), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("vsockproof: create mount point: %w", err)
	}
	_ = f.Close()

	type result struct {
		c   *Child
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		// Never unlock: the thread is in C and exits with the goroutine.
		c, err := buildChild(path, opts)
		ch <- result{c, err}
	}()
	res := <-ch
	if res.err != nil {
		_ = unmountAndRemove(path)
		return nil, res.err
	}
	c := res.c
	c.Generation, c.Path, c.Host = generation, path, before

	after, err := SnapshotHost("/proc")
	if err == nil {
		err = VerifyHostUnchanged(before, after)
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (r Roots) netnsRoot() string {
	if r.NetNS == "" {
		return DefaultNetNSRoot
	}
	return r.NetNS
}

func buildChild(path string, opts CreateOptions) (*Child, error) {
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return nil, fmt.Errorf("vsockproof: unshare P: %w", err)
	}
	// /proc/sys/net resolves against the calling thread's netns.
	if err := WriteSysctl("/proc", SysctlChildNSMode, ModeLocal); err != nil {
		return nil, fmt.Errorf("vsockproof: set child_ns_mode in P: %w", err)
	}
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return nil, fmt.Errorf("vsockproof: unshare C: %w", err)
	}
	if err := WriteSysctl("/proc", SysctlG2HFallback, "0"); err != nil {
		return nil, fmt.Errorf("vsockproof: set g2h_fallback in C: %w", err)
	}
	if err := VerifyChildIsolated("/proc"); err != nil {
		return nil, err
	}
	if err := VerifyNoUplinks("/proc/thread-self"); err != nil {
		return nil, err
	}
	ns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return nil, err
	}
	if err := unix.Mount("/proc/thread-self/ns/net", path, "none", unix.MS_BIND, ""); err != nil {
		_ = ns.Close()
		return nil, fmt.Errorf("vsockproof: bind mount C: %w", err)
	}
	c := &Child{NS: ns}
	if opts.Listen {
		if err := c.listen(); err != nil {
			_ = ns.Close()
			return nil, err
		}
	}
	return c, nil
}

// listen must run on a thread inside C.
func (c *Child) listen() error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("vsockproof: vsock socket in C: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: VMAddrCIDHost, Port: unix.VMADDR_PORT_ANY}); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("vsockproof: bind vsock in C: %w", err)
	}
	if err := unix.Listen(fd, 16); err != nil {
		_ = unix.Close(fd)
		return err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		_ = unix.Close(fd)
		return err
	}
	vm, ok := sa.(*unix.SockaddrVM)
	if !ok || vm.Port < MinEphemeralPort {
		_ = unix.Close(fd)
		return fmt.Errorf("%w: listener port not ephemeral", ErrRefused)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return err
	}
	c.Listener = os.NewFile(uintptr(fd), "vsock-listener")
	c.Port, c.Inode = vm.Port, st.Ino
	return nil
}

// Close closes the listener first (before any QEMU/CID release by the
// caller), then the netns fd, then removes the bind mount.
func (c *Child) Close() error {
	var errs []error
	if c.Listener != nil {
		errs = append(errs, c.Listener.Close())
		c.Listener = nil
	}
	if c.NS != nil {
		errs = append(errs, c.NS.Close())
		c.NS = nil
	}
	if c.Path != "" {
		errs = append(errs, unmountAndRemove(c.Path))
	}
	return errors.Join(errs...)
}

// Teardown removes a generation's bind mount (crash reconciliation).
func (r Roots) Teardown(generation string) error {
	p, err := r.NSPath(generation)
	if err != nil {
		return err
	}
	return unmountAndRemove(p)
}

func unmountAndRemove(path string) error {
	if err := unix.Unmount(path, unix.MNT_DETACH); err != nil &&
		!errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("vsockproof: unmount %s: %w", path, err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// InNetNS runs fn on a fresh locked thread joined to the namespace nsFD
// (nil = the caller's own namespace). The thread is discarded afterwards.
func InNetNS(nsFD *os.File, fn func() error) error {
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if nsFD != nil {
			if err := unix.Setns(int(nsFD.Fd()), unix.CLONE_NEWNET); err != nil {
				ch <- fmt.Errorf("vsockproof: setns: %w", err)
				return
			}
		} else {
			defer runtime.UnlockOSThread()
		}
		ch <- fn()
	}()
	return <-ch
}

// ProbeConnect tries an AF_VSOCK connect to cid:port from inside nsFD
// (nil = caller's netns) and reports whether it was accepted.
func ProbeConnect(nsFD *os.File, cid, port uint32, timeout time.Duration) (bool, error) {
	var ok bool
	err := InNetNS(nsFD, func() error {
		fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		tv := unix.NsecToTimeval(timeout.Nanoseconds())
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
		cerr := unix.Connect(fd, &unix.SockaddrVM{CID: cid, Port: port})
		ok = cerr == nil
		return nil
	})
	return ok, err
}

// DumpVsock runs a sock_diag AF_VSOCK dump inside nsFD (nil = caller's
// netns).
func DumpVsock(nsFD *os.File) ([]VsockSocket, error) {
	var out []VsockSocket
	err := InNetNS(nsFD, func() error {
		fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.Sendto(fd, EncodeDiagRequest(1), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return err
		}
		buf := make([]byte, sockDiagRecvBuffer)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				return err
			}
			socks, done, err := DecodeDiagResponse(buf[:n])
			out = append(out, socks...)
			if err != nil || done {
				return err
			}
		}
	})
	return out, err
}

// SendFDs passes fds over a unix socket with SCM_RIGHTS.
func SendFDs(sock *os.File, msg []byte, fds ...*os.File) error {
	raw := make([]int, len(fds))
	for i, f := range fds {
		raw[i] = int(f.Fd())
	}
	if len(msg) == 0 {
		msg = []byte{0}
	}
	return unix.Sendmsg(int(sock.Fd()), msg, unix.UnixRights(raw...), nil, 0)
}

// RecvFDs receives up to max fds sent with SendFDs.
func RecvFDs(sock *os.File, max int) ([]byte, []*os.File, error) {
	buf := make([]byte, 4096)
	oob := make([]byte, unix.CmsgSpace(4*max))
	n, oobn, _, _, err := unix.Recvmsg(int(sock.Fd()), buf, oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return nil, nil, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, nil, err
	}
	var files []*os.File
	for _, m := range msgs {
		fds, err := unix.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), "scm-rights"))
		}
	}
	return buf[:n], files, nil
}

// SocketInode returns the inode of an fd (the sock_diag vdiag_ino).
func SocketInode(f *os.File) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}

// VerifyChildNS joins nsFD on a throwaway thread and checks the isolated
// state (ns_mode local, g2h_fallback 0, no uplinks). Fails closed.
func VerifyChildNS(nsFD *os.File) error {
	return InNetNS(nsFD, func() error {
		if err := VerifyChildIsolated("/proc"); err != nil {
			return err
		}
		return VerifyNoUplinks("/proc/thread-self")
	})
}

// ExecInNetNS replaces the process with argv running inside nsFD. The
// calling thread joins C first; execve keeps only that thread, so the new
// program starts inside C. os.Open marks nsFD close-on-exec, so the
// namespace fd does not leak into the program.
func ExecInNetNS(nsFD *os.File, argv []string) error {
	runtime.LockOSThread()
	if err := unix.Setns(int(nsFD.Fd()), unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("vsockproof: setns: %w", err)
	}
	path, err := lookPath(argv[0])
	if err != nil {
		return err
	}
	return unix.Exec(path, argv, os.Environ())
}

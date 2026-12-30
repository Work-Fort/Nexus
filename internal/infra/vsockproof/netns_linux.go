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

	"github.com/Work-Fort/Nexus/internal/helperroots"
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
	roots      Roots
}

// CreateOptions control CreateLocalChild.
type CreateOptions struct {
	Listen bool // create the Nexus listener (inference mode)
}

// childKernel is what the P -> C sequence does to and asks of the kernel. Every function but
// preflight and snapshot acts on the calling thread. Replaced in tests.
type childKernel struct {
	userNS    uint64 // inode of the user namespace that must own the host netns, P and C
	preflight func() error
	snapshot  func() (HostSnapshot, error)
	identify  func() (netNSIdent, error)
	unshare   func() error
	write     func(name, value string) error
	verify    func() error
	bind      func(target string) error
}

func hostKernel() childKernel {
	return childKernel{
		userNS:    initUserNSIno,
		preflight: func() error { return Preflight("/proc") },
		snapshot:  func() (HostSnapshot, error) { return SnapshotHost("/proc") },
		identify:  identifyThreadNetNS,
		unshare:   func() error { return unix.Unshare(unix.CLONE_NEWNET) },
		// /proc/sys/net resolves against the calling thread's netns.
		write: func(name, value string) error { return WriteSysctl("/proc", name, value) },
		verify: func() error {
			if err := VerifyChildIsolated("/proc"); err != nil {
				return err
			}
			return VerifyNoUplinks("/proc/thread-self")
		},
		bind: func(target string) error {
			return unix.Mount("/proc/thread-self/ns/net", target, "none", unix.MS_BIND, "")
		},
	}
}

// CreateLocalChild runs the P -> C sequence on a locked OS thread that is
// discarded afterwards:
//
//	unshare(CLONE_NEWNET)            // disposable intermediate P
//	echo local > child_ns_mode       // inside P only
//	unshare(CLONE_NEWNET)            // fresh child C, ns_mode=local
//	echo 0 > g2h_fallback            // inside C only
//
// It needs CAP_SYS_ADMIN, and CAP_NET_ADMIN to write the sysctls if it is not root. All
// three namespaces must belong to the initial user namespace, so that no unprivileged process
// of the caller's user can enter C. Owner and identity of P and C are verified before the
// write in each, so a write can never reach the host.
//
// It verifies C (ns_mode local, g2h_fallback 0, loopback only, no routes),
// optionally binds the AF_VSOCK listener inside C and bind-mounts C under the
// confined root. Whether that succeeds or fails, it checks that the host root sysctls are
// unchanged. The calling process must be in the host root netns.
func CreateLocalChild(roots Roots, generation string, opts CreateOptions) (*Child, error) {
	return createLocalChild(roots, generation, opts, hostKernel())
}

func createLocalChild(roots Roots, generation string, opts CreateOptions, k childKernel) (*Child, error) {
	path, err := roots.NSPath(generation)
	if err != nil {
		return nil, err
	}
	if err := k.preflight(); err != nil {
		return nil, err
	}
	host, err := k.identify()
	if err != nil {
		return nil, fmt.Errorf("vsockproof: host netns: %w", err)
	}
	if err := verifyOwner("the host netns", host, k.userNS); err != nil {
		return nil, err
	}
	before, err := k.snapshot()
	if err != nil {
		return nil, err
	}
	dirFd, name, err := roots.createMountPoint(path)
	if err != nil {
		return nil, err
	}
	defer closeFd(dirFd)
	mp, err := unix.Openat(dirFd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("vsockproof: open mount point: %w", err), unmountAndRemoveAt(dirFd, name))
	}
	defer closeFd(mp)

	type result struct {
		c   *Child
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		// Never unlock: the thread is in P or C and exits with the goroutine.
		c, err := buildChild(helperroots.FdPath(mp), opts, k, host)
		ch <- result{c, err}
	}()
	res := <-ch

	// Checked after a failed build too: it may have failed at any step.
	after, herr := k.snapshot()
	if herr == nil {
		herr = VerifyHostUnchanged(before, after)
	}
	if res.err != nil {
		return nil, errors.Join(res.err, herr, unmountAndRemoveAt(dirFd, name))
	}
	c := res.c
	c.Generation, c.Path, c.Host, c.roots = generation, path, before, roots
	if herr != nil {
		return nil, errors.Join(herr, c.Close())
	}
	return c, nil
}

// enterNew moves the calling thread into a new network namespace and proves that it is owned
// by the expected user namespace and is none of others.
func (k childKernel) enterNew(what string, others ...netNSIdent) (netNSIdent, error) {
	if err := k.unshare(); err != nil {
		return netNSIdent{}, fmt.Errorf("vsockproof: unshare %s: %w", what, err)
	}
	id, err := k.identify()
	if err != nil {
		return netNSIdent{}, fmt.Errorf("vsockproof: identify %s: %w", what, err)
	}
	if err := verifyOwner(what, id, k.userNS); err != nil {
		return netNSIdent{}, err
	}
	for _, o := range others {
		if id.net == o.net {
			return netNSIdent{}, fmt.Errorf("%w: %s is not a new network namespace (net:[%d])", ErrRefused, what, id.net.ino)
		}
	}
	return id, nil
}

// buildChild binds C onto target, a /proc/self/fd path of the confined
// mount point opened through helperroots. The calling thread is left in P or C.
func buildChild(target string, opts CreateOptions, k childKernel, host netNSIdent) (*Child, error) {
	parent, err := k.enterNew("P", host)
	if err != nil {
		return nil, err
	}
	if err := k.write(SysctlChildNSMode, ModeLocal); err != nil {
		return nil, fmt.Errorf("vsockproof: set child_ns_mode in P: %w", err)
	}
	if _, err := k.enterNew("C", host, parent); err != nil {
		return nil, err
	}
	if err := k.write(SysctlG2HFallback, "0"); err != nil {
		return nil, fmt.Errorf("vsockproof: set g2h_fallback in C: %w", err)
	}
	if err := k.verify(); err != nil {
		return nil, err
	}
	if err := k.bind(target); err != nil {
		return nil, fmt.Errorf("vsockproof: bind mount C: %w", err)
	}
	ns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return nil, err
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
		errs = append(errs, c.roots.removeGeneration(c.Path))
		c.Path = ""
	}
	return errors.Join(errs...)
}

// Teardown removes a generation's bind mount (crash reconciliation).
func (r Roots) Teardown(generation string) error {
	p, err := r.NSPath(generation)
	if err != nil {
		return err
	}
	return r.removeGeneration(p)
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

// SocketInode returns the inode of an fd (the sock_diag vdiag_ino).
func SocketInode(f *os.File) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}

// VerifyChildNS checks that the initial user namespace owns nsFD, then joins it on a
// throwaway thread and checks the isolated state (ns_mode local, g2h_fallback 0, no
// uplinks). Fails closed.
func VerifyChildNS(nsFD *os.File) error {
	id, err := identifyNetNS(nsFD)
	if err != nil {
		return err
	}
	if err := verifyOwner("the child netns", id, initUserNSIno); err != nil {
		return err
	}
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

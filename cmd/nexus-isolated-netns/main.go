// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Command nexus-isolated-netns creates, inspects and removes the child network namespaces of
// isolated Kata sandboxes for a daemon that is not root. It carries CAP_SYS_ADMIN (namespaces
// and their mounts) and CAP_NET_ADMIN (the net.vsock sysctls of the namespaces it makes) and
// nothing else, and is installed root:nexus, mode 0750.
//
//	nexus-isolated-netns [-root DIR] create <generation>
//	nexus-isolated-netns [-root DIR] gate <generation>
//	nexus-isolated-netns [-root DIR] teardown <generation>
//	nexus-isolated-netns [-root DIR] list
//	nexus-isolated-netns [-root DIR] inspect <generation>
//	nexus-isolated-netns [-root DIR] listen <generation> <port>
//
// Every operation is confined to <root>/<generation> and <root>/<generation>.gate. gate mounts
// the pinned nexus-isolated-gate installed next to this program there, read-only; teardown
// removes both. DIR only selects one of the directories
// that may hold isolated namespaces (vsockproof.ParseIsolatedRoot), which must belong to the
// calling user and be closed to everyone else. listen sends exactly one AF_VSOCK listener over
// SCM_RIGHTS on the SOCK_SEQPACKET socket inherited as fd 3, and exits.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

func main() {
	h, args, err := parse(os.Args[1:])
	if err != nil {
		exit(err)
	}
	exit(h.run(args, os.Stdout))
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, isolatedproto.NetNSHelper+":", err)
		os.Exit(1)
	}
	os.Exit(0)
}

type helper struct {
	roots vsockproof.Roots
	// Replaced in tests, which cannot create or enter namespaces.
	newChild func(gen string) (*vsockproof.Child, error)
	open     func(gen string) (*os.File, error)
	verifyNS func(ns *os.File) error
	bindGate func(gen string) (string, error)
	listen   func(ns *os.File, port uint32) (*os.File, error)
	control  func() (*os.File, error)
}

// parse handles the flags and settles the root.
func parse(argv []string) (helper, []string, error) {
	fs := flag.NewFlagSet(isolatedproto.NetNSHelper, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", vsockproof.IsolatedNetNSRoot, "isolated netns root")
	if err := fs.Parse(argv); err != nil {
		return helper{}, nil, err
	}
	listed, err := helperroots.Allowlisted(helperroots.NetNS)
	if err != nil {
		return helper{}, nil, err
	}
	if err := checkRoot(*root, listed, uint32(os.Getuid())); err != nil {
		return helper{}, nil, err
	}
	return newHelper(vsockproof.Roots{NetNS: *root, OwnerOnly: true}), fs.Args(), nil
}

func newHelper(roots vsockproof.Roots) helper {
	return helper{
		roots: roots,
		newChild: func(gen string) (*vsockproof.Child, error) {
			return vsockproof.CreateLocalChild(roots, gen, vsockproof.CreateOptions{})
		},
		open: roots.OpenGeneration,
		bindGate: func(gen string) (string, error) {
			// Never named by the caller: only root can install a file it accepts.
			exe, err := os.Executable()
			if err != nil {
				return "", err
			}
			return roots.BindGate(gen, filepath.Join(filepath.Dir(exe), vsockproof.GateName))
		},
		verifyNS: vsockproof.VerifyChildNS,
		listen:   vsockproof.ListenHost,
		control:  controlSocket,
	}
}

func checkRoot(dir string, listed []string, uid uint32) error {
	r, err := vsockproof.ParseIsolatedRoot(dir, listed)
	if err != nil {
		return err
	}
	if r.PerUser && r.UID != uid {
		return fmt.Errorf("%w: %s belongs to another user", vsockproof.ErrRefused, dir)
	}
	return nil
}

func (h helper) run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: no operation", isolatedproto.ErrRefused)
	}
	op, args := args[0], args[1:]
	want := map[string]int{"create": 1, "gate": 1, "teardown": 1, "list": 0, "inspect": 1, "listen": 2}
	n, ok := want[op]
	if !ok {
		return fmt.Errorf("%w: unknown operation %q", isolatedproto.ErrRefused, op)
	}
	if len(args) != n {
		return fmt.Errorf("%w: %s takes %d arguments, got %d", isolatedproto.ErrRefused, op, n, len(args))
	}
	if op == "list" {
		gens, err := h.roots.Orphans(nil)
		if err != nil {
			return err
		}
		return isolatedproto.Encode(out, isolatedproto.List{Generations: gens})
	}
	gen := args[0]
	if !isolatedproto.ValidSandboxGeneration(gen) {
		return fmt.Errorf("%w: invalid sandbox generation %q", isolatedproto.ErrRefused, gen)
	}
	switch op {
	case "create":
		return h.create(gen, out)
	case "gate":
		path, err := h.bindGate(gen)
		if err != nil {
			return err
		}
		return isolatedproto.Encode(out, isolatedproto.GateMount{Generation: gen, Path: path})
	case "teardown":
		return h.roots.Teardown(gen)
	case "inspect":
		return h.inspect(gen, out)
	default:
		port, err := strconv.ParseUint(args[1], 10, 32)
		if err != nil {
			return fmt.Errorf("%w: port %q", isolatedproto.ErrRefused, args[1])
		}
		return h.listenAndSend(gen, uint32(port))
	}
}

func (h helper) create(gen string, out io.Writer) error {
	c, err := h.newChild(gen)
	if err != nil {
		return err
	}
	ino, err := vsockproof.SocketInode(c.NS)
	if err == nil {
		err = isolatedproto.Encode(out, isolatedproto.NetNSInfo{Generation: gen, Path: c.Path, Inode: ino})
	}
	if err != nil {
		return errors.Join(err, c.Close()) // unmounts and removes C
	}
	return c.NS.Close() // the bind mount keeps C alive
}

// openChild opens gen's namespace and returns its inode; the caller's own namespace is refused.
func (h helper) openChild(gen string) (*os.File, uint64, error) {
	ns, err := h.open(gen)
	if err != nil {
		return nil, 0, err
	}
	ino, err := vsockproof.SocketInode(ns)
	if err == nil {
		var own unix.Stat_t
		if err = unix.Stat("/proc/self/ns/net", &own); err == nil && own.Ino == ino {
			err = fmt.Errorf("%w: %s is the host namespace", vsockproof.ErrRefused, gen)
		}
	}
	if err != nil {
		_ = ns.Close()
		return nil, 0, err
	}
	return ns, ino, nil
}

// inspect does not require C to be pristine: teardown must be able to observe any C.
func (h helper) inspect(gen string, out io.Writer) error {
	ns, ino, err := h.openChild(gen)
	if err != nil {
		return err
	}
	defer func() { _ = ns.Close() }()
	r := isolatedproto.Inspection{Generation: gen, NSInode: ino}
	if r.ChildVsock, err = vsockproof.DumpVsock(ns); err != nil {
		return fmt.Errorf("vsock dump of the child netns: %w", err)
	}
	if r.ChildUnix, err = vsockproof.ReadNetNSUnixTable(ns); err != nil {
		return fmt.Errorf("unix sockets of the child netns: %w", err)
	}
	if r.HostVsock, err = vsockproof.DumpVsock(nil); err != nil {
		return fmt.Errorf("vsock dump of the host netns: %w", err)
	}
	if r.HostSysctls, err = vsockproof.SnapshotHost("/proc"); err != nil {
		return err
	}
	return isolatedproto.Encode(out, r)
}

func (h helper) listenAndSend(gen string, port uint32) error {
	if err := vsockproof.ValidateListenerPort(port); err != nil {
		return err
	}
	sock, err := h.control()
	if err != nil {
		return err
	}
	defer func() { _ = sock.Close() }()
	ns, nsIno, err := h.openChild(gen)
	if err != nil {
		return err
	}
	defer func() { _ = ns.Close() }()
	if err := h.verifyNS(ns); err != nil {
		return err
	}
	ln, err := h.listen(ns, port)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	ino, err := vsockproof.SocketInode(ln)
	if err != nil {
		return err
	}
	msg, err := json.Marshal(isolatedproto.Listener{Generation: gen, Port: port, Inode: ino, NSInode: nsIno})
	if err != nil {
		return err
	}
	return vsockproof.SendFDs(sock, msg, ln)
}

// controlSocket is the daemon's end of a unix SOCK_SEQPACKET pair, inherited as fd 3.
func controlSocket() (*os.File, error) {
	const fd = 3
	d, derr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
	t, terr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err := errors.Join(derr, terr); err != nil {
		return nil, fmt.Errorf("%w: fd 3: %w", isolatedproto.ErrRefused, err)
	}
	if d != unix.AF_UNIX || t != unix.SOCK_SEQPACKET {
		return nil, fmt.Errorf("%w: fd 3 is not a unix SOCK_SEQPACKET socket", isolatedproto.ErrRefused)
	}
	unix.CloseOnExec(fd)
	return os.NewFile(fd, "control"), nil
}

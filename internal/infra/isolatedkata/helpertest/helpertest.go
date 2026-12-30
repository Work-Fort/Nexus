// SPDX-License-Identifier: Apache-2.0

// Package helpertest stands in for the setcap helpers of isolated sandboxes in tests, where no
// namespace can be created and no VM runs. The stand-ins are real processes (the test binary
// itself, run through a link named after the helper), so tests exercise the real argument,
// JSON and SCM_RIGHTS exchange. A loopback TCP listener stands in for the AF_VSOCK one; its
// real socket inode shows whether it is still open.
package helpertest

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
	"github.com/Work-Fort/Nexus/internal/infra/procident"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// Faults a test can inject with Fake.SetFault.
const (
	FaultCreate        = "create"
	FaultGate          = "gate"
	FaultListen        = "listen"         // exits without sending anything
	FaultTwoFDs        = "listen-two-fds" // sends a second fd
	FaultForeignInode  = "listen-inode"   // names another socket than the one sent
	FaultInspect       = "inspect"
	FaultVerify        = "verify"
	FaultNoVMMIdentity = "verify-no-vmm"
	FaultTeardown      = "teardown"        // nexus-isolated-netns
	FaultHostTeardown  = "verify-teardown" // nexus-isolated-verify
)

// GuestCID and Port are those of the fake inference sandbox.
const (
	GuestCID = 7
	Port     = 1025
)

// Refs of the fake shim, VMM and virtiofsd: pid n started at 10n.
var (
	Shim      = procident.ProcRef{PID: 100, StartTime: 1000}
	VMM       = procident.ProcRef{PID: 101, StartTime: 1010}
	Virtiofsd = procident.ProcRef{PID: 102, StartTime: 1020}
)

// Fake is one installed pair of helpers.
type Fake struct{ dir string }

// Install links the two helpers to the running test binary, which must call Main from an init
// function.
func Install(t testing.TB) Fake {
	t.Helper()
	f := Fake{dir: t.TempDir()}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{isolatedproto.NetNSHelper, isolatedproto.VerifyHelper} {
		if err := os.Symlink(self, filepath.Join(f.dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// NetNSBin and VerifyBin are the helper paths.
func (f Fake) NetNSBin() string  { return filepath.Join(f.dir, isolatedproto.NetNSHelper) }
func (f Fake) VerifyBin() string { return filepath.Join(f.dir, isolatedproto.VerifyHelper) }

// SetFault makes later runs fail in the given way ("" for none).
func (f Fake) SetFault(t testing.TB, fault string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "fault"), []byte(fault), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Calls lists the operations run so far, as "<op> <generation>".
func (f Fake) Calls() []string {
	b, _ := os.ReadFile(filepath.Join(f.dir, "calls"))
	return strings.Fields(strings.ReplaceAll(string(b), " ", ":"))
}

// TeardownRequest returns the last request verify-teardown got for gen.
func (f Fake) TeardownRequest(gen string) (r isolatedproto.TeardownRequest, err error) {
	b, err := os.ReadFile(filepath.Join(f.dir, "teardown-"+gen))
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r)
}

// Identify reports a transferred loopback listener as the AF_VSOCK one it stands in for.
func Identify(f *os.File) (vsockproof.SocketIdentity, error) {
	id, err := vsockproof.IdentifySocket(f)
	if err != nil {
		return id, err
	}
	if id.Domain != unix.AF_INET {
		return id, fmt.Errorf("fake listener has family %d", id.Domain)
	}
	id.Domain, id.CID, id.Port = unix.AF_VSOCK, vsockproof.VMAddrCIDHost, Port
	return id, nil
}

// Main runs the helper and exits if this process was started as one.
func Main() {
	name := filepath.Base(os.Args[0])
	if name != isolatedproto.NetNSHelper && name != isolatedproto.VerifyHelper {
		return
	}
	p := proc{dir: filepath.Dir(os.Args[0])}
	b, _ := os.ReadFile(filepath.Join(p.dir, "fault"))
	p.fault = string(b)
	run := p.netns
	if name == isolatedproto.VerifyHelper {
		run = p.verify
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, name+":", err)
		os.Exit(1)
	}
	os.Exit(0)
}

type proc struct{ dir, fault string }

var errInjected = errors.New("injected fault")

func (p proc) fails(fault string) error {
	if p.fault == fault {
		return errInjected
	}
	return nil
}

func (p proc) called(op, gen string) error {
	f, err := os.OpenFile(filepath.Join(p.dir, "calls"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := fmt.Fprintf(f, "%s %s\n", op, gen)
	return errors.Join(werr, f.Close())
}

func (p proc) record(gen string) string { return filepath.Join(p.dir, "listener-"+gen) }

// listener returns the listener bound for gen, if any was.
func (p proc) listener(gen string) (l isolatedproto.Listener, found bool, err error) {
	b, err := os.ReadFile(p.record(gen))
	if errors.Is(err, os.ErrNotExist) {
		return l, false, nil
	}
	if err != nil {
		return l, false, err
	}
	return l, true, json.Unmarshal(b, &l)
}

func inodeAt(path string) (uint64, error) {
	var st unix.Stat_t
	err := unix.Lstat(path, &st)
	return st.Ino, err
}

func (p proc) netns(args []string) error {
	if len(args) < 3 || args[0] != "-root" {
		return fmt.Errorf("arguments %q", args)
	}
	root, op, args := args[1], args[2], args[3:]
	if op == "list" && len(args) == 0 {
		ents, err := os.ReadDir(root)
		if err != nil {
			return err
		}
		var l isolatedproto.List
		for _, e := range ents {
			if gen := strings.TrimSuffix(e.Name(), ".gate"); !slices.Contains(l.Generations, gen) {
				l.Generations = append(l.Generations, gen)
			}
		}
		return isolatedproto.Encode(os.Stdout, l)
	}
	if len(args) == 0 || !isolatedproto.ValidSandboxGeneration(args[0]) {
		return fmt.Errorf("%s arguments %q", op, args)
	}
	gen := args[0]
	path := filepath.Join(root, gen)
	if err := p.called(op, gen); err != nil {
		return err
	}
	switch op {
	case "create":
		if err := p.fails(FaultCreate); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDONLY, 0o600)
		if err != nil {
			return err
		}
		_ = f.Close()
		ino, err := inodeAt(path)
		if err != nil {
			return err
		}
		return isolatedproto.Encode(os.Stdout, isolatedproto.NetNSInfo{Generation: gen, Path: path, Inode: ino})
	case "gate":
		if err := p.fails(FaultGate); err != nil {
			return err
		}
		m := isolatedproto.GateMount{Generation: gen, Path: filepath.Join(vsockproof.GateDir(path), vsockproof.GateName)}
		if err := errors.Join(os.Mkdir(filepath.Dir(m.Path), 0o700), os.WriteFile(m.Path, nil, 0o600)); err != nil {
			return err
		}
		return isolatedproto.Encode(os.Stdout, m)
	case "teardown":
		if err := p.fails(FaultTeardown); err != nil {
			return err
		}
		if err := os.RemoveAll(vsockproof.GateDir(path)); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	case "inspect":
		return p.inspect(gen, path)
	case "listen":
		if len(args) != 2 || args[1] != strconv.Itoa(Port) {
			return fmt.Errorf("listen arguments %q", args)
		}
		return p.listen(gen, path)
	}
	return fmt.Errorf("unknown operation %q", op)
}

func (p proc) inspect(gen, path string) error {
	if err := p.fails(FaultInspect); err != nil {
		return err
	}
	ino, err := inodeAt(path)
	if err != nil {
		return err
	}
	r := isolatedproto.Inspection{Generation: gen, NSInode: ino,
		HostSysctls: vsockproof.HostSnapshot{NSMode: "global", ChildNSMode: "global", G2HFallback: "1"}}
	l, found, err := p.listener(gen)
	if err != nil {
		return err
	}
	if found {
		open, err := tcpListening(l.Inode)
		if err != nil {
			return err
		}
		if open {
			r.ChildVsock = []vsockproof.VsockSocket{{Type: unix.SOCK_STREAM, State: vsockproof.VsockStateListen,
				SrcCID: vsockproof.VMAddrCIDHost, SrcPort: l.Port, Inode: uint32(l.Inode)}}
		}
	}
	return isolatedproto.Encode(os.Stdout, r)
}

// tcpListening reports whether a loopback TCP listener with this socket inode is still open.
func tcpListening(inode uint64) (bool, error) {
	f, err := os.Open("/proc/net/tcp")
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	want := strconv.FormatUint(inode, 10)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if c := strings.Fields(sc.Text()); len(c) > 9 && c[3] == "0A" && c[9] == want {
			return true, nil
		}
	}
	return false, sc.Err()
}

func (p proc) listen(gen, path string) error {
	if err := p.fails(FaultListen); err != nil {
		return err
	}
	nsIno, err := inodeAt(path)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		return err
	}
	ino, err := vsockproof.SocketInode(f)
	if err != nil {
		return err
	}
	msg := isolatedproto.Listener{Generation: gen, Port: Port, Inode: ino, NSInode: nsIno}
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p.record(gen), b, 0o600); err != nil {
		return err
	}
	fds := []*os.File{f}
	switch p.fault {
	case FaultTwoFDs:
		fds = append(fds, f)
	case FaultForeignInode:
		msg.Inode++
		if b, err = json.Marshal(msg); err != nil {
			return err
		}
	}
	return vsockproof.SendFDs(os.NewFile(3, "control"), b, fds...)
}

func (p proc) verify(args []string) error {
	if !slices.Equal(args, []string{"verify-live"}) && !slices.Equal(args, []string{"verify-teardown"}) {
		return fmt.Errorf("arguments %q", args)
	}
	if args[0] == "verify-teardown" {
		var r isolatedproto.TeardownRequest
		if err := isolatedproto.Decode(os.Stdin, &r); err != nil {
			return err
		}
		if err := errors.Join(p.called(args[0], r.Generation), p.fails(FaultHostTeardown)); err != nil {
			return err
		}
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(p.dir, "teardown-"+r.Generation), b, 0o600); err != nil {
			return err
		}
		return isolatedproto.Encode(os.Stdout, isolatedproto.TeardownResult{Generation: r.Generation, Verified: true})
	}
	var r isolatedproto.LiveRequest
	if err := isolatedproto.Decode(os.Stdin, &r); err != nil {
		return err
	}
	if err := errors.Join(p.called(args[0], r.Generation), p.fails(FaultVerify)); err != nil {
		return err
	}
	out, err := vsockproof.OwnedDirPath(os.NewFile(isolatedproto.OutputFD, "output"))
	if err != nil {
		return err
	}
	if filepath.Base(filepath.Dir(out)) != r.Generation || r.Rootfs.Upper == "" || len(r.Rootfs.Lowers) == 0 {
		return fmt.Errorf("output %s, rootfs %+v", out, r.Rootfs)
	}
	l, found, err := p.listener(r.Generation)
	if err != nil {
		return err
	}
	inference := r.ExpectedProfile == isolatedproto.ProfileInference
	if found != inference || r.ExpectedInferencePort != l.Port || r.ExpectedListenerInode != l.Inode || r.ExpectedNSInode == 0 ||
		r.ExpectedShimExe != isolatedproto.KataShimExe ||
		!slices.Equal(r.ExpectedExports, isolatedproto.VirtiofsExports(isolatedproto.ContainerID(r.Generation))) {
		return fmt.Errorf("unexpected request %+v (listener %+v)", r, l)
	}
	res := isolatedverify.Result{Shim: Shim, VMMProc: VMM, Virtiofsd: Virtiofsd, VMM: "qemu", GuestKernel: "6.12.1-kata",
		KVM: vsockproof.KVMState{VM: true, VCPUs: 1}}
	if inference {
		res.GuestCID = GuestCID
	}
	if p.fault == FaultNoVMMIdentity {
		res.VMMProc = procident.ProcRef{PID: VMM.PID}
	}
	return isolatedproto.Encode(os.Stdout, res)
}

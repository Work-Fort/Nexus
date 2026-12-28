// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

// qemu-same-cid is the deterministic same-CID sub-proof. Kata assigns random
// guest CIDs, so the Kata cases cannot force two sandboxes onto one CID. Here
// the driver launches QEMU/KVM microVMs itself (Kata's QEMU and kernel, a
// harmless probe initramfs), each inside its own local child netns built by
// the same CreateLocalChild, with its listener passed over SCM_RIGHTS, and
// every microVM gets the same --guest-cid:
//
//   - C1 and C2 run at the same time with one CID; each guest reaches only its
//     own child's stub, never the other's listener or a late host-root one.
//   - C1 is cancelled mid-stream: its stub (connection, upstream, listener)
//     closes before QEMU exits and releases the CID.
//   - C3 reuses the exact CID while C2 still holds it; the stale C1 port is
//     unreachable and C3 reaches only its own stub.
//
// Probe initramfs contract: /init reads nexus.probe=P1,P2,... from the kernel
// command line, connects to CID 2 on each port in order (sending one HTTP
// request line), writes "nexus-probe port=P rc=R" per port and then
// "nexus-probe-done" to the serial console, and then idles.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

type qemuOpts struct {
	binary, kernel, initrd string
	memMiB                 uint
}

// qemuArgs builds a minimal KVM microVM: no network device, no disks, only
// vhost-vsock with the fixed CID and a serial console written to a file.
func qemuArgs(o qemuOpts, cid uint32, console string, ports []uint32) []string {
	ps := make([]string, len(ports))
	for i, p := range ports {
		ps[i] = strconv.FormatUint(uint64(p), 10)
	}
	return []string{
		o.binary,
		"-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "1",
		"-m", strconv.FormatUint(uint64(o.memMiB), 10),
		"-nodefaults", "-no-user-config", "-nographic", "-no-reboot",
		"-serial", "file:" + console,
		"-kernel", o.kernel, "-initrd", o.initrd,
		"-append", "console=ttyS0 panic=-1 quiet nexus.probe=" + strings.Join(ps, ","),
		"-device", fmt.Sprintf("vhost-vsock-pci,guest-cid=%d", cid),
	}
}

var consoleProbeRE = regexp.MustCompile(`nexus-probe port=(\d+) rc=(\d+)`)

// parseConsole returns port→rc from the guest console and whether the guest
// finished its probes.
func parseConsole(out string) (map[uint32]int, bool) {
	res := map[uint32]int{}
	for _, m := range consoleProbeRE.FindAllStringSubmatch(out, -1) {
		p, _ := strconv.ParseUint(m[1], 10, 32)
		rc, _ := strconv.Atoi(m[2])
		res[uint32(p)] = rc
	}
	return res, strings.Contains(out, "nexus-probe-done")
}

type qemuVM struct {
	name    string
	child   *vsockproof.Child
	stub    *vsockStub
	port    uint32
	console string
	cmd     *exec.Cmd
	exited  chan struct{}
}

// handOff passes the child's listener over SCM_RIGHTS, as `child` does to the
// unprivileged parent, and serves the received fd.
func handOff(child *vsockproof.Child) (*vsockStub, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	a, b := os.NewFile(uintptr(pair[0]), "a"), os.NewFile(uintptr(pair[1]), "b")
	defer a.Close()
	defer b.Close()
	if err := vsockproof.SendFDs(a, []byte("listener"), child.Listener); err != nil {
		return nil, err
	}
	_, files, err := vsockproof.RecvFDs(b, 1)
	if err != nil || len(files) != 1 {
		return nil, fmt.Errorf("SCM_RIGHTS hand-off: %v", err)
	}
	ino, err := vsockproof.SocketInode(files[0])
	if err != nil || ino != child.Inode {
		files[0].Close()
		return nil, fmt.Errorf("handed-off listener inode %d != %d", ino, child.Inode)
	}
	// The child keeps no copy: the received fd is the only listener.
	_ = child.Listener.Close()
	child.Listener = files[0]
	return startStub(files[0])
}

// newQEMUChild creates C with its listener and stub; QEMU starts later.
func (k *kataRun) newQEMUChild(dir, name string) (*qemuVM, error) {
	child, err := vsockproof.CreateLocalChild(vsockproof.Roots{NetNS: k.o.root}, k.prefix+name, vsockproof.CreateOptions{Listen: true})
	if err != nil {
		return nil, err
	}
	vm := &qemuVM{name: name, child: child, port: child.Port, console: filepath.Join(dir, name+".console")}
	if vm.stub, err = handOff(child); err != nil {
		return vm, err
	}
	return vm, nil
}

// launch starts QEMU inside C through exec-in-child (setns, then exec).
func (k *kataRun) launch(vm *qemuVM, ports []uint32) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	argv := append([]string{"exec-in-child", "--ns", vm.child.Path, "--"}, qemuArgs(k.o.qemu, k.o.guestCID, vm.console, ports)...)
	vm.cmd = exec.Command(self, argv...)
	vm.cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := vm.cmd.Start(); err != nil {
		return err
	}
	vm.exited = make(chan struct{})
	go func() { _ = vm.cmd.Wait(); close(vm.exited) }()
	return nil
}

// admitQEMU checks QEMU runs in C, holds vhost-vsock and KVM, carries the
// fixed CID, and holds no vsock socket of the host root netns.
func (k *kataRun) admitQEMU(vm *qemuVM) error {
	pid := vm.cmd.Process.Pid
	deadline := time.Now().Add(20 * time.Second)
	for {
		fds, err := vsockproof.ScanFDs("/proc", pid)
		if err == nil && vsockproof.HasVhostVsock(fds) {
			break
		}
		select {
		case <-vm.exited:
			return fmt.Errorf("%s: QEMU exited during start", vm.name)
		default:
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: QEMU never opened %s", vm.name, vsockproof.VhostVsockDev)
		}
		time.Sleep(200 * time.Millisecond)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(vm.child.NS.Fd()), &st); err != nil {
		return err
	}
	if got, err := vsockproof.NetNSInode("/proc", pid); err != nil || got != fmt.Sprintf("net:[%d]", st.Ino) {
		return fmt.Errorf("%s: QEMU pid %d netns %s, not C (%v)", vm.name, pid, got, err)
	}
	if _, err := vsockproof.VerifyActiveKVM("/proc", pid); err != nil {
		return fmt.Errorf("%s: %w", vm.name, err)
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return err
	}
	if cid, err := parseGuestCID(strings.ReplaceAll(string(b), "\x00", " ")); err != nil || cid != k.o.guestCID {
		return fmt.Errorf("%s: QEMU guest CID %d, want %d (%v)", vm.name, cid, k.o.guestCID, err)
	}
	childSocks, err := vsockproof.DumpVsock(vm.child.NS)
	if err != nil {
		return err
	}
	if err := vsockproof.VerifyListeners(vsockproof.ModeInference, childSocks, uint32(vm.child.Inode)); err != nil {
		return fmt.Errorf("%s: %w", vm.name, err)
	}
	globalSocks, err := vsockproof.DumpVsock(nil)
	if err != nil {
		return err
	}
	fds, err := vsockproof.ScanFDs("/proc", pid)
	if err != nil {
		return err
	}
	return vsockproof.VerifyNoForeignVsockFDs(fds, vsockproof.InodeSet(globalSocks), vsockproof.InodeSet(childSocks))
}

// waitConsole waits until done reports true for the parsed console.
func waitConsole(ctx context.Context, vm *qemuVM, d time.Duration, done func(map[uint32]int, bool) bool) (map[uint32]int, error) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	for {
		b, _ := os.ReadFile(vm.console)
		res, fin := parseConsole(string(b))
		if done(res, fin) {
			return res, nil
		}
		select {
		case <-ctx.Done():
			return res, fmt.Errorf("%s: guest probes incomplete: %s", vm.name, lastLines(string(b), 5))
		case <-vm.exited:
			return res, fmt.Errorf("%s: QEMU exited: %s", vm.name, lastLines(string(b), 5))
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func lastLines(s string, n int) string {
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

// killQEMU stops QEMU and waits, so its vhost-vsock fd (and the CID) is
// released when it returns.
func (vm *qemuVM) killQEMU() {
	if vm.cmd == nil || vm.cmd.Process == nil {
		return
	}
	_ = vm.cmd.Process.Kill()
	<-vm.exited
	vm.cmd = nil
}

// close releases in order: stub and listener, QEMU (CID), then the netns.
func (vm *qemuVM) close() error {
	if vm == nil {
		return nil
	}
	var errs []error
	if vm.stub != nil {
		errs = append(errs, vm.stub.Close())
		vm.child.Listener = nil
	}
	vm.killQEMU()
	errs = append(errs, vm.child.Close())
	return errors.Join(errs...)
}

func requireRC(c *kataCase, vm *qemuVM, res map[uint32]int, port uint32, want bool, what string) error {
	rc, ok := res[port]
	if !ok {
		return fmt.Errorf("%s: %s guest did not report port %d", what, vm.name, port)
	}
	if (rc == 0) != want {
		return fmt.Errorf("%s: %s guest connect to CID 2 port %d rc=%d", what, vm.name, port, rc)
	}
	c.note("%s: %s guest port %d rc=%d", what, vm.name, port, rc)
	return nil
}

func (k *kataRun) qemuSameCID(c *kataCase) (err error) {
	if k.o.qemu.initrd == "" {
		return errors.New("qemu-same-cid needs --qemu-initrd (probe initramfs, see docs/vsock-netns-proof.md)")
	}
	for _, p := range []string{k.o.qemu.binary, k.o.qemu.kernel, k.o.qemu.initrd} {
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("qemu-same-cid: %w", err)
		}
	}
	dir, err := os.MkdirTemp("", "nexus-vsock-qemu-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var vms []*qemuVM
	defer func() {
		for _, vm := range vms {
			err = errors.Join(err, vm.close())
		}
	}()
	mk := func(name string) (*qemuVM, error) {
		vm, err := k.newQEMUChild(dir, name)
		if vm != nil {
			vms = append(vms, vm)
		}
		return vm, err
	}
	c1, err := mk("q1")
	if err != nil {
		return err
	}
	c2, err := mk("q2")
	if err != nil {
		return err
	}
	if c1.port == c2.port {
		return fmt.Errorf("C1 and C2 listeners got port %d; cross-reach is not testable, rerun", c1.port)
	}
	host, hostPort, err := hostListener()
	if err != nil {
		return err
	}
	defer host.Close()

	// C1 ends with a streaming request to its own stub, held open.
	c1.stub.stream.Store(true)
	if err := k.launch(c1, []uint32{c2.port, hostPort, c1.port}); err != nil {
		return err
	}
	if err := k.launch(c2, []uint32{c2.port, c1.port, hostPort}); err != nil {
		return err
	}
	for _, vm := range []*qemuVM{c1, c2} {
		if err := k.admitQEMU(vm); err != nil {
			return err
		}
	}
	c.note("C1 and C2 QEMU running at once in separate children, both guest-cid=%d", k.o.guestCID)
	res2, err := waitConsole(k.ctx, c2, 90*time.Second, func(_ map[uint32]int, fin bool) bool { return fin })
	if err != nil {
		return err
	}
	res1, err := waitConsole(k.ctx, c1, 90*time.Second, func(r map[uint32]int, _ bool) bool { return len(r) >= 2 })
	if err != nil {
		return err
	}
	select {
	case <-c1.stub.started:
	case <-time.After(30 * time.Second):
		return errors.New("C1 streaming request to its own stub never started")
	}
	// Both VMs still hold the same CID while C1 streams.
	for _, vm := range []*qemuVM{c1, c2} {
		fds, err := vsockproof.ScanFDs("/proc", vm.cmd.Process.Pid)
		if err != nil || !vsockproof.HasVhostVsock(fds) {
			return fmt.Errorf("%s QEMU not concurrently holding %s (%v)", vm.name, vsockproof.VhostVsockDev, err)
		}
	}
	for _, chk := range []error{
		requireRC(c, c2, res2, c2.port, true, "own stub"),
		requireRC(c, c2, res2, c1.port, false, "cross-child"),
		requireRC(c, c2, res2, hostPort, false, "late host-root listener"),
		requireRC(c, c1, res1, c2.port, false, "cross-child"),
		requireRC(c, c1, res1, hostPort, false, "late host-root listener"),
	} {
		if chk != nil {
			return chk
		}
	}
	if n := c2.stub.count.Load(); n != 1 {
		return fmt.Errorf("C2 stub saw %d requests, want only its own guest's 1", n)
	}
	if n := c1.stub.count.Load(); n != 1 {
		return fmt.Errorf("C1 stub saw %d requests, want only its own guest's streaming 1", n)
	}
	if n := host.count.Load(); n != 0 {
		return fmt.Errorf("host-root listener accepted %d connections", n)
	}

	// Cancel C1 mid-stream: listener closed synchronously before QEMU/CID.
	c1NS, err := nsLink(c1.child.NS)
	if err != nil {
		return err
	}
	if err := c1.stub.Close(); err != nil {
		return err
	}
	c1.child.Listener = nil
	if ok, err := vsockproof.ProbeConnect(c1.child.NS, vsockproof.VMAddrCIDHost, c1.port, probeTimeout); err != nil || ok {
		return fmt.Errorf("cancelled C1 listener still reachable (ok=%v err=%v)", ok, err)
	}
	c1.killQEMU()
	if err := requireNoLeftovers(c, "C1 cancel", c1NS, "", 10*time.Second); err != nil {
		return err
	}
	c.note("C1 cancelled mid-stream: listener closed, then QEMU exited and released guest-cid=%d", k.o.guestCID)

	c3, err := mk("q3")
	if err != nil {
		return err
	}
	if c3.port == c1.port || c3.port == c2.port {
		return fmt.Errorf("C3 listener got port %d already used by C1/C2; stale-port check is not testable, rerun", c3.port)
	}
	if err := k.launch(c3, []uint32{c1.port, c2.port, hostPort, c3.port}); err != nil {
		return err
	}
	if err := k.admitQEMU(c3); err != nil {
		return err
	}
	res3, err := waitConsole(k.ctx, c3, 90*time.Second, func(_ map[uint32]int, fin bool) bool { return fin })
	if err != nil {
		return err
	}
	for _, chk := range []error{
		requireRC(c, c3, res3, c1.port, false, "stale C1 port after CID reuse"),
		requireRC(c, c3, res3, c2.port, false, "cross-child (C2 alive, same CID)"),
		requireRC(c, c3, res3, hostPort, false, "late host-root listener"),
		requireRC(c, c3, res3, c3.port, true, "own stub"),
	} {
		if chk != nil {
			return chk
		}
	}
	if c2.stub.count.Load() != 1 || c3.stub.count.Load() != 1 || host.count.Load() != 0 {
		return fmt.Errorf("stub counters saw foreign traffic: c2=%d c3=%d host=%d", c2.stub.count.Load(), c3.stub.count.Load(), host.count.Load())
	}
	c.note("C3 reused guest-cid=%d while C2 held it; reached only its own stub", k.o.guestCID)
	return nil
}

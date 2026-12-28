// SPDX-License-Identifier: Apache-2.0

//go:build linux

// nexus-vsock-proof is a PROOF-ONLY driver for per-sandbox AF_VSOCK netns
// isolation. It is not used by the daemon and does not change the default
// io.containerd.kata.v2 handler. It never writes host-root sysctls.
//
// Usage:
//
//	nexus-vsock-proof preflight
//	nexus-vsock-proof selftest [--mode offline|inference] [--root DIR] -- HELPER...
//	nexus-vsock-proof child --generation G [--root DIR] [--listen]   (privileged; fd 3 = unix socket)
//	nexus-vsock-proof exec-in-child --ns PATH -- CMD...               (privileged)
//	nexus-vsock-proof verify-proc --ns PATH --mode M [--nexus-inode N] PID...
//	nexus-vsock-proof verify-trace LOG
//	nexus-vsock-proof reconcile [--root DIR] [LIVE-GENERATION...]
//
// Live Kata proof: create C with `child`, then run the proof shim under
// `exec-in-child --ns C -- strace -f -o LOG -e trace=openat,open,socket,setns,unshare,clone,clone3 <kata runtime-rs proof command>`,
// then `verify-trace LOG` (QEMU opened /dev/vhost-vsock with no netns
// change, i.e. inside C) and `verify-proc` on the shim and QEMU pids.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "preflight":
		err = preflight()
	case "selftest":
		err = selftest(os.Args[2:])
	case "child":
		err = child(os.Args[2:])
	case "exec-in-child":
		err = execInChild(os.Args[2:])
	case "verify-proc":
		err = verifyProc(os.Args[2:])
	case "verify-trace":
		err = verifyTrace(os.Args[2:])
	case "reconcile":
		err = reconcile(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus-vsock-proof: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: nexus-vsock-proof <preflight|selftest|child|exec-in-child|verify-proc|verify-trace|reconcile> ...")
	os.Exit(2)
}

func emit(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func preflight() error {
	if err := vsockproof.Preflight("/proc"); err != nil {
		return err
	}
	s, err := vsockproof.SnapshotHost("/proc")
	if err != nil {
		return err
	}
	return emit(map[string]any{"host_root": s, "supported": true})
}

type childHello struct {
	Generation string                  `json:"generation"`
	Port       uint32                  `json:"port"`
	Inode      uint64                  `json:"inode"`
	Host       vsockproof.HostSnapshot `json:"host_root_before"`
}

// child is the privileged half: it builds C, passes C's netns fd and the
// listener fd to the parent over SCM_RIGHTS on fd 3, then holds until the
// parent closes stdin and cleans up (listener first, then mount).
func child(args []string) error {
	fs := flag.NewFlagSet("child", flag.ContinueOnError)
	gen := fs.String("generation", "", "sandbox generation")
	root := fs.String("root", vsockproof.DefaultNetNSRoot, "netns bind-mount root")
	listen := fs.Bool("listen", false, "create the Nexus vsock listener (inference mode)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sock := os.NewFile(3, "parent")
	c, err := vsockproof.CreateLocalChild(vsockproof.Roots{NetNS: *root}, *gen, vsockproof.CreateOptions{Listen: *listen})
	if err != nil {
		return err
	}
	defer c.Close()
	hello, _ := json.Marshal(childHello{Generation: c.Generation, Port: c.Port, Inode: c.Inode, Host: c.Host})
	fds := []*os.File{c.NS}
	if c.Listener != nil {
		fds = append(fds, c.Listener)
	}
	if err := vsockproof.SendFDs(sock, hello, fds...); err != nil {
		return err
	}
	buf := make([]byte, 1)
	_, _ = os.Stdin.Read(buf) // parent closes stdin on cancel or completion
	return nil
}

// selftest is the unprivileged half: it runs HELPER (e.g. a privilege
// wrapper around `nexus-vsock-proof child`), receives C's fds and checks the
// listener accepts only connections from inside C.
func selftest(args []string) error {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	mode := fs.String("mode", string(vsockproof.ModeInference), "offline or inference")
	if err := fs.Parse(args); err != nil {
		return err
	}
	helper := fs.Args()
	if len(helper) == 0 {
		return errors.New("selftest needs the helper command after --")
	}
	gen := make([]byte, 6)
	_, _ = rand.Read(gen)
	generation := "proof-" + hex.EncodeToString(gen)
	hostBefore, err := vsockproof.SnapshotHost("/proc")
	if err != nil {
		return err
	}

	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	mine, theirs := os.NewFile(uintptr(pair[0]), "mine"), os.NewFile(uintptr(pair[1]), "theirs")
	defer mine.Close()
	argv := append(append([]string{}, helper...), "--generation", generation)
	if vsockproof.Mode(*mode) == vsockproof.ModeInference {
		argv = append(argv, "--listen")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.ExtraFiles = []*os.File{theirs}
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	theirs.Close()
	defer func() { _ = stdin.Close(); _ = cmd.Wait() }()

	msg, files, err := vsockproof.RecvFDs(mine, 2)
	if err != nil {
		return err
	}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	var hello childHello
	if err := json.Unmarshal(msg, &hello); err != nil || len(files) == 0 {
		return fmt.Errorf("bad hello from helper: %v", err)
	}
	ns := files[0]
	report := map[string]any{"generation": generation, "mode": *mode}

	socks, err := vsockproof.DumpVsock(ns)
	if err != nil {
		return fmt.Errorf("sock_diag in C (needs CAP_SYS_ADMIN for setns): %w", err)
	}
	if err := vsockproof.VerifyListeners(vsockproof.Mode(*mode), socks, uint32(hello.Inode)); err != nil {
		return err
	}
	report["child_listeners_ok"] = true
	if len(files) > 1 {
		ino, err := vsockproof.SocketInode(files[1])
		if err != nil || ino != hello.Inode {
			return fmt.Errorf("passed listener inode %d != %d", ino, hello.Inode)
		}
		fromC, _ := vsockproof.ProbeConnect(ns, vsockproof.VMAddrCIDHost, hello.Port, 500*time.Millisecond)
		fromHost, _ := vsockproof.ProbeConnect(nil, vsockproof.VMAddrCIDHost, hello.Port, 500*time.Millisecond)
		report["accepts_from_child"], report["accepts_from_host_root"] = fromC, fromHost
		if !fromC || fromHost {
			return fmt.Errorf("listener isolation failed: from C=%v from host=%v", fromC, fromHost)
		}
	}
	hostAfter, err := vsockproof.SnapshotHost("/proc")
	if err != nil {
		return err
	}
	if err := vsockproof.VerifyHostUnchanged(hostBefore, hostAfter); err != nil {
		return err
	}
	report["host_root_unchanged"] = hostAfter
	return emit(report)
}

func execInChild(args []string) error {
	fs := flag.NewFlagSet("exec-in-child", flag.ContinueOnError)
	nsPath := fs.String("ns", "", "bind-mounted child netns")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) == 0 {
		return errors.New("exec-in-child needs a command")
	}
	f, err := os.Open(*nsPath)
	if err != nil {
		return err
	}
	if err := vsockproof.VerifyChildNS(f); err != nil {
		return err
	}
	return vsockproof.ExecInNetNS(f, fs.Args())
}

func verifyProc(args []string) error {
	fs := flag.NewFlagSet("verify-proc", flag.ContinueOnError)
	nsPath := fs.String("ns", "", "bind-mounted child netns")
	mode := fs.String("mode", string(vsockproof.ModeOffline), "offline or inference")
	nexusInode := fs.Uint64("nexus-inode", 0, "inode of the Nexus listener (inference)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ns, err := os.Open(*nsPath)
	if err != nil {
		return err
	}
	defer ns.Close()
	childSocks, err := vsockproof.DumpVsock(ns)
	if err != nil {
		return err
	}
	globalSocks, err := vsockproof.DumpVsock(nil)
	if err != nil {
		return err
	}
	if err := vsockproof.VerifyListeners(vsockproof.Mode(*mode), childSocks, uint32(*nexusInode)); err != nil {
		return err
	}
	var nsStat unix.Stat_t
	if err := unix.Fstat(int(ns.Fd()), &nsStat); err != nil {
		return err
	}
	want := fmt.Sprintf("net:[%d]", nsStat.Ino)
	out := map[string]any{"child_netns": want}
	for _, a := range fs.Args() {
		pid, err := strconv.Atoi(a)
		if err != nil {
			return err
		}
		got, err := vsockproof.NetNSInode("/proc", pid)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("pid %d in %s, not child %s", pid, got, want)
		}
		fds, err := vsockproof.ScanFDs("/proc", pid)
		if err != nil {
			return err
		}
		if err := vsockproof.VerifyNoForeignVsockFDs(fds, vsockproof.InodeSet(globalSocks), vsockproof.InodeSet(childSocks)); err != nil {
			return fmt.Errorf("pid %d: %w", pid, err)
		}
		out[a] = map[string]any{"netns": got, "vhost_vsock_open": vsockproof.HasVhostVsock(fds)}
	}
	return emit(out)
}

func verifyTrace(args []string) error {
	if len(args) != 1 {
		return errors.New("verify-trace needs one strace log")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	ev, err := vsockproof.ParseTrace(f)
	if err != nil {
		return err
	}
	v := vsockproof.AnalyzeTrace(ev)
	if err := emit(v); err != nil {
		return err
	}
	return v.Err()
}

func reconcile(args []string) error {
	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	root := fs.String("root", vsockproof.DefaultNetNSRoot, "netns bind-mount root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	live := map[string]bool{}
	for _, g := range fs.Args() {
		live[g] = true
	}
	r := vsockproof.Roots{NetNS: *root}
	orph, err := r.Orphans(live)
	if err != nil {
		return err
	}
	var errs []error
	for _, g := range orph {
		errs = append(errs, r.Teardown(g))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return emit(map[string]any{"removed": orph})
}

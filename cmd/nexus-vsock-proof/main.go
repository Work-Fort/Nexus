// SPDX-License-Identifier: Apache-2.0

//go:build linux

// nexus-vsock-proof is a PROOF-ONLY driver for per-sandbox AF_VSOCK netns
// isolation. It is not used by the daemon and does not change the default
// io.containerd.kata.v2 handler. It never writes host-root sysctls.
//
// Usage:
//
//	nexus-vsock-proof preflight
//	nexus-vsock-proof selftest [--mode offline|inference] [--control-fd] -- HELPER...
//	nexus-vsock-proof child --generation G [--root DIR] [--listen] [--control SOCK]   (privileged)
//	nexus-vsock-proof exec-in-child --ns PATH -- CMD...               (privileged)
//	nexus-vsock-proof verify-proc --ns PATH --mode M [--nexus-inode N] [--shim-pid-file F [--shim-exe E] [--export-ns-pid N] [--qemu-pid N]] [--virtiofsd-pid N --export DIR[=BACKING][:ro]... --nested-mount SPEC...] PID...
//	nexus-vsock-proof verify-trace --ns PATH --log LOG [--shim-pid-file F|--shim-pid N [--shim-exe E] --qemu-pid N --virtiofsd-pid N] [PID...]
//	nexus-vsock-proof verify-host --qemu-pid N [--ns PATH] [--shim-pid-file F [--shim-exe E] [--export-ns-pid N]] [--virtiofsd-pid N --export DIR[=BACKING][:ro]... --nested-mount SPEC...] [--guest-links F --guest-routes F]
//	nexus-vsock-proof shim-wrap [--ns PATH] [--strace-log LOG] -- SHIM-ARGS...   (proof-only handler)
//	nexus-vsock-proof kata-proof [flags]                              (privileged, live host)
//	nexus-vsock-proof reconcile [--root DIR] [LIVE-GENERATION...]
//
// Live Kata proof: create C with `child`, then run the proof shim under
// `shim-wrap --strace-log LOG` (strace -D -f -y --decode-pids=pidns, see
// shimTraceSet), then `verify-trace --ns C --log LOG` (every
// /dev/vhost-vsock open and AF_VSOCK socket made inside C, the only setns
// C -> C by inode or by C's verified, untouched bind-mount path) and
// `verify-proc` on the shim and QEMU pids.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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
	case "verify-host":
		err = verifyHost(os.Args[2:])
	case "shim-wrap":
		err = shimWrap(os.Args[2:])
	case "kata-proof":
		err = kataProof(os.Args[2:])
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
	fmt.Fprintln(os.Stderr, "usage: nexus-vsock-proof <preflight|selftest|child|exec-in-child|verify-proc|verify-trace|verify-host|shim-wrap|kata-proof|reconcile> ...")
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
	Token      string                  `json:"token"` // per-run secret selftest sent on stdin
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
	control := fs.String("control", "", "parent's confined control socket path (instead of fd 3, which sudo's closefrom strips)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// The first stdin line is selftest's per-run token. It comes on stdin,
	// not argv, so it stays out of /proc/<pid>/cmdline and passes default
	// sudo; echoing it in the hello binds the control socket to this run.
	stdin := bufio.NewReader(os.Stdin)
	token, err := readRunToken(stdin)
	if err != nil {
		return err
	}
	sock, err := openControl(*control)
	if err != nil {
		return err
	}
	defer sock.Close()
	c, err := vsockproof.CreateLocalChild(vsockproof.Roots{NetNS: *root}, *gen, vsockproof.CreateOptions{Listen: *listen})
	if err != nil {
		return err
	}
	defer c.Close()
	hello, _ := json.Marshal(childHello{Generation: c.Generation, Token: token, Port: c.Port, Inode: c.Inode, Host: c.Host})
	fds := []*os.File{c.NS}
	if c.Listener != nil {
		fds = append(fds, c.Listener)
	}
	if err := vsockproof.SendFDs(sock, hello, fds...); err != nil {
		return err
	}
	// Answer the parent's setns(C) probes until it closes the control
	// socket or stdin (cancel or completion); then clean up (listener
	// first, then the mount) through the deferred Close.
	done := make(chan error, 2)
	go func() { done <- serveProbes(sock, liveChildOps(c.NS)) }()
	go func() {
		buf := make([]byte, 1)
		_, _ = stdin.Read(buf)
		done <- nil
	}()
	return <-done
}

// selftest is the unprivileged half: it runs HELPER (e.g. a privilege
// wrapper around `nexus-vsock-proof child`), receives C's fds and checks the
// listener accepts only connections from inside C. It needs no capability:
// the sock_diag dump and the in-C dial run in the helper (probe.go); the
// parent only dials from its own host root netns and checks the passed fd.
func selftest(args []string) error {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	mode := fs.String("mode", string(vsockproof.ModeInference), "offline or inference")
	useFD := fs.Bool("control-fd", false, "pass the control channel as inherited fd 3 (needs sudo -C 4); default is a confined temporary Unix socket")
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
	token, err := newRunToken()
	if err != nil {
		return err
	}
	hostBefore, err := vsockproof.SnapshotHost("/proc")
	if err != nil {
		return err
	}

	argv := append([]string{}, helper...)
	var (
		mine *os.File
		cmd  *exec.Cmd
	)
	if *useFD {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		var theirs *os.File
		mine, theirs = os.NewFile(uintptr(pair[0]), "mine"), os.NewFile(uintptr(pair[1]), "theirs")
		cmd = helperCmd(argv, generation, *mode, "")
		cmd.ExtraFiles = []*os.File{theirs}
		defer theirs.Close()
	} else {
		ctl, err := listenControl()
		if err != nil {
			return err
		}
		defer ctl.Close()
		cmd = helperCmd(argv, generation, *mode, ctl.Path)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		defer func() { _ = stdin.Close(); _ = cmd.Wait() }()
		if _, err := io.WriteString(stdin, token+"\n"); err != nil {
			return err
		}
		if mine, err = ctl.Accept(30 * time.Second); err != nil {
			return err
		}
		defer mine.Close()
		return selftestRun(mine, generation, token, *mode, hostBefore)
	}
	defer mine.Close()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	cmd.ExtraFiles[0].Close()
	defer func() { _ = stdin.Close(); _ = cmd.Wait() }()
	if _, err := io.WriteString(stdin, token+"\n"); err != nil {
		return err
	}
	return selftestRun(mine, generation, token, *mode, hostBefore)
}

func helperCmd(argv []string, generation, mode, control string) *exec.Cmd {
	argv = append(argv, "--generation", generation)
	if vsockproof.Mode(mode) == vsockproof.ModeInference {
		argv = append(argv, "--listen")
	}
	if control != "" {
		argv = append(argv, "--control", control)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stderr = os.Stderr
	return cmd
}

// selftestRun receives C's fds over the control channel and runs the checks.
func selftestRun(mine *os.File, generation, token, modeS string, hostBefore vsockproof.HostSnapshot) error {
	mode := &modeS
	want := 1 // C's netns fd, and in inference mode its listener
	if vsockproof.Mode(modeS) == vsockproof.ModeInference {
		want = 2
	}
	msg, files, err := vsockproof.RecvFDs(mine, want)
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
	if err := checkHello(hello, generation, token); err != nil {
		return err
	}
	probe := probeClient{sock: mine}
	report := map[string]any{"generation": generation, "mode": *mode}

	if _, err := probe.call(probeRequest{Op: opVerify}); err != nil {
		return fmt.Errorf("child netns verification: %w", err)
	}
	dump, err := probe.call(probeRequest{Op: opDumpChild})
	if err != nil {
		return fmt.Errorf("sock_diag in C: %w", err)
	}
	if err := vsockproof.VerifyListeners(vsockproof.Mode(*mode), dump.Sockets, uint32(hello.Inode)); err != nil {
		return err
	}
	report["child_listeners_ok"] = true
	if len(files) > 1 {
		ino, err := vsockproof.SocketInode(files[1])
		if err != nil || ino != hello.Inode {
			return fmt.Errorf("passed listener inode %d != %d", ino, hello.Inode)
		}
		dial, err := probe.call(probeRequest{Op: opDialChild, CID: vsockproof.VMAddrCIDHost, Port: hello.Port})
		if err != nil {
			return fmt.Errorf("dial from C: %w", err)
		}
		// The parent dials from its own (host root) netns: no setns.
		fromHost, _ := vsockproof.ProbeConnect(nil, vsockproof.VMAddrCIDHost, hello.Port, 500*time.Millisecond)
		report["accepts_from_child"], report["accepts_from_host_root"] = dial.Accepted, fromHost
		if !dial.Accepted || fromHost {
			return fmt.Errorf("listener isolation failed: from C=%v from host=%v", dial.Accepted, fromHost)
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
	virtiofsd := fs.Int("virtiofsd-pid", 0, "virtiofsd pid: checked in its own private netns (sandbox intact), not C")
	qemu := fs.Int("qemu-pid", 0, "QEMU pid: must descend from the verified shim and is checked in C")
	var exports stringList
	fs.Var(&exports, "export", exportUsage)
	var nested nestedMountList
	fs.Var(&nested, "nested-mount", nestedMountUsage)
	var shim shimFlags
	shim.register(fs, true)
	if err := fs.Parse(args); err != nil {
		return err
	}
	shimPID, err := shim.resolve(*qemu, *virtiofsd)
	if err != nil {
		return err
	}
	pids, err := dedupPIDs(fs.Args(), shimPID, *qemu)
	if err != nil {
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
	if shimPID > 0 {
		out["shim_pid"] = shimPID
	}
	for _, pid := range pids {
		a := strconv.Itoa(pid)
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
	if *virtiofsd != 0 {
		v, err := verifyVirtiofsd(ns, *virtiofsd, exports, nested, shimPID)
		if err != nil {
			return fmt.Errorf("virtiofsd pid %d: %w", *virtiofsd, err)
		}
		out["virtiofsd"] = v
	}
	return emit(out)
}

// verifyTrace analyzes a shim-wrap strace log. The traced root's starting
// netns comes from LOG.netns (written by shim-wrap after setns(C), before
// exec) and must equal C. With PIDs, the live shim and QEMU are also checked
// for inherited global-netns vsock fds (VerifyNoForeignVsockFDs), so the
// trace (where fds were made) and the fd scan (what they hold) agree.
func verifyTrace(args []string) error {
	fs := flag.NewFlagSet("verify-trace", flag.ContinueOnError)
	nsPath := fs.String("ns", "", "bind-mounted child netns C")
	log := fs.String("log", "", "strace -f log written by shim-wrap")
	rootFile := fs.String("root-netns-file", "", "file holding the traced root's netns (default LOG.netns)")
	shimPIDFlag := fs.Int("shim-pid", 0, "live shim pid (cross-checked with --shim-pid-file if both are set)")
	qemu := fs.Int("qemu-pid", 0, "live QEMU pid: must descend from the shim (live and traced, non-private)")
	vfs := fs.Int("virtiofsd-pid", 0, "live virtiofsd pid: must descend from the shim (live and traced)")
	var shim shimFlags
	shim.register(fs, false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *log == "" || *nsPath == "" {
		return errors.New("verify-trace needs --ns and --log")
	}
	shim.pid = *shimPIDFlag
	if shim.pidFile == "" && shim.pid == 0 && (*qemu != 0 || *vfs != 0) {
		return errors.New("verify-trace: --qemu-pid and --virtiofsd-pid need --shim-pid-file or --shim-pid")
	}
	shimPID, err := shim.resolve(*qemu, *vfs)
	if err != nil {
		return err
	}
	pids, err := dedupPIDs(fs.Args())
	if err != nil {
		return err
	}
	if *rootFile == "" {
		*rootFile = *log + ".netns"
	}
	ns, err := os.Open(*nsPath)
	if err != nil {
		return err
	}
	defer ns.Close()
	var nsStat unix.Stat_t
	if err := unix.Fstat(int(ns.Fd()), &nsStat); err != nil {
		return err
	}
	rootNetNS, rootPID, recPath, err := readRootNetNS(*rootFile)
	if err != nil {
		return err
	}
	// strace -y names a setns fd opened from C's bind mount by its path.
	// Accept that path only if --ns is that same path, verified as an nsfs
	// file with C's inode in a root-only directory.
	childPath := ""
	if recPath != "" {
		canon, err := vsockproof.VerifyNetNSPath(*nsPath, nsStat.Ino)
		if err != nil {
			return err
		}
		if canon != recPath {
			return fmt.Errorf("verify-trace: --ns %s is not the netns path %s recorded by shim-wrap", canon, recPath)
		}
		childPath = canon
	}
	f, err := os.Open(*log)
	if err != nil {
		return err
	}
	defer f.Close()
	ev, err := vsockproof.ParseTrace(f)
	if err != nil {
		return err
	}
	v := vsockproof.AnalyzeTrace(vsockproof.TraceInput{
		Events:         ev,
		RootPID:        rootPID,
		RootNetNS:      rootNetNS,
		ChildNetNS:     fmt.Sprintf("net:[%d]", nsStat.Ino),
		ChildNetNSPath: childPath,
	})
	out := map[string]any{"trace": v}
	verr := v.Err()
	if verr == nil {
		verr = verifyTraceLineage(v, pids, shimPID, *qemu, *vfs)
	}
	if verr == nil && shimPID > 0 {
		out["shim_pid"] = shimPID
		pids, _ = dedupPIDs(nil, append(pids, shimPID, *qemu)...)
	}
	if verr == nil && len(pids) > 0 {
		verr = verifyNoForeign(ns, pids, out)
	}
	if err := emit(out); err != nil {
		return err
	}
	return verr
}

// readRootNetNS parses "PID net:[N] [NSPATH]" written by shim-wrap. PID 0
// means the first traced process (strace's child, which inherits strace's
// netns); NSPATH is C's verified bind-mount path ("" in older records).
func readRootNetNS(path string) (netns string, pid int, nsPath string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", 0, "", fmt.Errorf("traced root netns record: %w", err)
	}
	f := strings.Fields(string(b))
	bad := fmt.Errorf("bad traced root netns record %q", strings.TrimSpace(string(b)))
	if len(f) < 2 || len(f) > 3 || !strings.HasPrefix(f[1], "net:[") {
		return "", 0, "", bad
	}
	if pid, err = strconv.Atoi(f[0]); err != nil || pid < 0 {
		return "", 0, "", bad
	}
	if len(f) == 3 {
		nsPath = f[2]
		if !filepath.IsAbs(nsPath) || filepath.Clean(nsPath) != nsPath {
			return "", 0, "", bad
		}
	}
	return f[1], pid, nsPath, nil
}

// verifyTraceLineage requires every positional pid to be a non-private task
// of the traced tree and, with a verified shim, the shim to be a non-private
// traced task with QEMU (non-private) and virtiofsd (private or not) traced
// descendants of it. A pid absent from the trace (such as strace itself or
// an unrelated live process) is refused.
func verifyTraceLineage(v vsockproof.TraceVerdict, pids []int, shimPID, qemu, vfs int) error {
	for _, pid := range pids {
		if !v.InTracedTree(pid) || v.IsPrivate(pid) {
			return fmt.Errorf("%w: pid %d is not a non-private task of the traced tree", vsockproof.ErrRefused, pid)
		}
	}
	if shimPID <= 0 {
		return nil
	}
	if !v.InTracedTree(shimPID) || v.IsPrivate(shimPID) {
		return fmt.Errorf("%w: shim pid %d is not a non-private task of the traced tree", vsockproof.ErrRefused, shimPID)
	}
	if qemu > 0 && (v.IsPrivate(qemu) || !v.DescendsFrom(qemu, shimPID)) {
		return fmt.Errorf("%w: QEMU pid %d is not a non-private traced descendant of shim pid %d", vsockproof.ErrRefused, qemu, shimPID)
	}
	if vfs > 0 && !v.DescendsFrom(vfs, shimPID) {
		return fmt.Errorf("%w: virtiofsd pid %d is not a traced descendant of shim pid %d", vsockproof.ErrRefused, vfs, shimPID)
	}
	return nil
}

// dedupPIDs parses args and appends extra (skipping zeros), keeping first
// occurrences in order.
func dedupPIDs(args []string, extra ...int) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	add := func(p int) {
		if p != 0 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, a := range args {
		p, err := strconv.Atoi(a)
		if err != nil || p <= 0 {
			return nil, fmt.Errorf("bad pid %q", a)
		}
		add(p)
	}
	for _, p := range extra {
		add(p)
	}
	return out, nil
}

const defaultShimExe = "/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"

// shimFlags are the shim identity flags shared by verify-trace,
// verify-proc and verify-host.
type shimFlags struct {
	pidFile, exe string
	pid          int // --export-ns-pid (verify-proc/host) or --shim-pid (verify-trace)
}

func (s *shimFlags) register(fs *flag.FlagSet, exportNS bool) {
	fs.StringVar(&s.pidFile, "shim-pid-file", "", "containerd shim.pid of the task (never pgrep)")
	fs.StringVar(&s.exe, "shim-exe", defaultShimExe, "exact executable of the shim process")
	if exportNS {
		fs.IntVar(&s.pid, "export-ns-pid", 0, "shim pid whose mount namespace holds the export dirs (cross-checked with --shim-pid-file)")
	}
}

// resolve runs VerifyShimProcess when a shim pid or pid file is given and
// returns the verified pid (0 if neither is given).
func (s *shimFlags) resolve(children ...int) (int, error) {
	if s.pidFile == "" && s.pid == 0 {
		return 0, nil
	}
	var kids []int
	for _, c := range children {
		if c != 0 {
			kids = append(kids, c)
		}
	}
	return vsockproof.VerifyShimProcess("/proc", vsockproof.ShimProcessOptions{
		ShimPID: s.pid, ShimPIDFile: s.pidFile, ExpectedExe: s.exe, ChildPIDs: kids,
	})
}

func verifyNoForeign(ns *os.File, pids []int, out map[string]any) error {
	childSocks, err := vsockproof.DumpVsock(ns)
	if err != nil {
		return err
	}
	globalSocks, err := vsockproof.DumpVsock(nil)
	if err != nil {
		return err
	}
	for _, pid := range pids {
		fds, err := vsockproof.ScanFDs("/proc", pid)
		if err != nil {
			return err
		}
		if err := vsockproof.VerifyNoForeignVsockFDs(fds, vsockproof.InodeSet(globalSocks), vsockproof.InodeSet(childSocks)); err != nil {
			return fmt.Errorf("pid %d: %w", pid, err)
		}
		out["no_foreign_vsock_fds_"+strconv.Itoa(pid)] = true
	}
	return nil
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

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

const exportUsage = "expected virtiofsd export DIR[=BACKING][:ro]; BACKING (default DIR) is resolved on /proc/1/mountinfo, and a split export needs --shim-pid-file/--export-ns-pid (repeatable)"

const nestedMountUsage = "expected nested virtiofsd mount bound to this task's snapshots, POINT=overlay:SNAPSHOTDIR:UPPERID:LOWERID[,LOWERID...] (repeatable)"

// verifyVirtiofsd runs VerifyVirtiofsExportsWith with C's unix socket table
// (read inside ns when given) and the direct pidfd SO_DOMAIN check, so every
// socket fd virtiofsd holds must be a known unix socket that also reports
// AF_UNIX.
func verifyVirtiofsd(ns *os.File, pid int, exports []string, nested []vsockproof.ExpectedNestedMount, exportNSPID int) (vsockproof.VirtiofsExports, error) {
	opts := vsockproof.VirtiofsOptions{Nested: nested, SocketDomain: vsockproof.PidfdSocketDomain, ExportNSPID: exportNSPID}
	if ns != nil {
		t, err := vsockproof.ReadNetNSUnixTable(ns)
		if err != nil {
			return vsockproof.VirtiofsExports{}, fmt.Errorf("read child unix socket table: %w", err)
		}
		opts.ChildUnixTable = t
	}
	return vsockproof.VerifyVirtiofsExportsWith("/proc", pid, exports, opts)
}

type nestedMountList []vsockproof.ExpectedNestedMount

func (l *nestedMountList) String() string { return "" }
func (l *nestedMountList) Set(v string) error {
	n, err := vsockproof.ParseExpectedNestedMount(v)
	if err != nil {
		return err
	}
	*l = append(*l, n)
	return nil
}

// verifyHost checks a running Kata sandbox: QEMU holds an active KVM VM and
// at least one vCPU, the guest kernel identity (release + SHA-256, never the
// host path), virtiofsd's effective exports, and the guest's interfaces and
// routes (captured inside the guest; a missing capture is a refusal, not an
// empty result).
func verifyHost(args []string) error {
	fs := flag.NewFlagSet("verify-host", flag.ContinueOnError)
	qemu := fs.Int("qemu-pid", 0, "QEMU pid")
	nsPath := fs.String("ns", "", "bind-mounted child netns C (its unix socket table identifies virtiofsd's inherited sockets)")
	vfs := fs.Int("virtiofsd-pid", 0, "virtiofsd pid (optional)")
	var exports stringList
	fs.Var(&exports, "export", exportUsage)
	var nested nestedMountList
	fs.Var(&nested, "nested-mount", nestedMountUsage)
	var shim shimFlags
	shim.register(fs, true)
	linksFile := fs.String("guest-links", "", "file with the guest's `ip -o link` output")
	routesFile := fs.String("guest-routes", "", "file with the guest's `ip -o route` output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *qemu <= 0 {
		return errors.New("verify-host needs --qemu-pid")
	}
	shimPID, err := shim.resolve(*qemu, *vfs)
	if err != nil {
		return err
	}
	out := map[string]any{}
	if shimPID > 0 {
		out["shim_pid"] = shimPID
	}
	kvm, err := vsockproof.VerifyActiveKVM("/proc", *qemu)
	if err != nil {
		return err
	}
	out["kvm"] = kvm
	kid, err := vsockproof.GuestKernelIdentity("/proc", *qemu)
	if err != nil {
		return err
	}
	out["guest_kernel"] = kid
	if *vfs > 0 {
		var ns *os.File
		if *nsPath != "" {
			f, err := os.Open(*nsPath)
			if err != nil {
				return err
			}
			defer f.Close()
			ns = f
		}
		ex, err := verifyVirtiofsd(ns, *vfs, exports, nested, shimPID)
		if err != nil {
			return fmt.Errorf("virtiofsd pid %d: %w", *vfs, err)
		}
		// Host paths stay out of the public verdict.
		out["virtiofs_exports_ok"] = len(ex.Exports)
	}
	if *linksFile != "" || *routesFile != "" {
		links, err := readOptional(*linksFile)
		if err != nil {
			return err
		}
		routes, err := readOptional(*routesFile)
		if err != nil {
			return err
		}
		if err := vsockproof.VerifyGuestNetwork(links, routes); err != nil {
			return err
		}
		out["guest_network"] = "lo only, no routes"
	}
	return emit(out)
}

// readOptional returns nil for an unset path (not captured).
func readOptional(path string) (*string, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := string(b)
	return &s, nil
}

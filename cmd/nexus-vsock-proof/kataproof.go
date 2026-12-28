// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

// kata-proof drives a live Kata runtime-rs + QEMU + containerd host (as
// root) with harmless ephemeral containers and a built-in inference stub.
// It uses no credentials.
//
// Wiring: containerd must resolve --runtime to the shim-wrap binary
// (containerd-shim-kata-vsock-proof-v2). Each sandbox gets its netns C in
// two ways: a shimNSDir/<id>.ns file, which shim-wrap reads so the shim and
// QEMU start inside C, and `ctr run --with-ns network:C`, so Kata uses C as
// the sandbox netns instead of creating another one. Per-sandbox containerd
// runtime options are out of scope. `ctr run` refuses --rm with -d, so
// containers are removed explicitly.
//
// The guest CID is chosen by the Kata runtime (a random 32-bit value), not by
// this driver: the Kata cases record the CIDs Kata assigned and never fail on
// them. Same-CID concurrency and CID reuse are proven deterministically by the
// qemu-same-cid case (qemusamecid.go), which launches QEMU/KVM microVMs with
// one fixed --guest-cid through the same CreateLocalChild and SCM_RIGHTS
// listener hand-off.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

const (
	kataCtrNamespace = "nexus-vsock-proof"
	kataControlPort  = 1024
	stubReply        = `{"object":"nexus-vsock-proof-stub","ok":true}`
	probeTimeout     = 500 * time.Millisecond
)

type kataCase struct {
	Name    string   `json:"name"`
	Pass    bool     `json:"pass"`
	Error   string   `json:"error,omitempty"`
	Details []string `json:"details,omitempty"`
}

func (c *kataCase) note(format string, a ...any) {
	c.Details = append(c.Details, fmt.Sprintf(format, a...))
}

type kataReport struct {
	Run   string      `json:"run"`
	Pass  bool        `json:"pass"`
	Cases []*kataCase `json:"cases"`
}

func (r *kataReport) add(name string, fn func(*kataCase) error) {
	c := &kataCase{Name: name}
	if err := fn(c); err != nil {
		c.Error = err.Error()
	} else {
		c.Pass = true
	}
	r.Cases = append(r.Cases, c)
}

// finish sets the overall verdict: every case passed and at least one ran.
func (r *kataReport) finish() error {
	var failed []string
	for _, c := range r.Cases {
		if !c.Pass {
			failed = append(failed, c.Name)
		}
	}
	r.Pass = len(r.Cases) > 0 && len(failed) == 0
	if !r.Pass {
		return fmt.Errorf("kata-proof failed: %d of %d cases [%s]", len(failed), len(r.Cases), strings.Join(failed, ", "))
	}
	return nil
}

// formatProbe substitutes port into a template holding exactly one %d and no
// other '%'.
func formatProbe(tmpl string, port uint32) (string, error) {
	if strings.Count(tmpl, "%") != 1 || strings.Count(tmpl, "%d") != 1 {
		return "", fmt.Errorf("probe template %q must contain exactly one %%d and no other %%", tmpl)
	}
	return strings.Replace(tmpl, "%d", strconv.FormatUint(uint64(port), 10), 1), nil
}

var probeRCRE = regexp.MustCompile(`(?m)nexus-probe-rc=(\d+)\s*$`)

// parseProbeRC extracts the guest exit status. A missing marker means the
// probe did not run, and 126/127 that its tool is unusable; neither may count
// as "connection refused".
func parseProbeRC(out string) (int, error) {
	m := probeRCRE.FindStringSubmatch(out)
	if m == nil {
		return 0, fmt.Errorf("guest probe did not run: %q", out)
	}
	rc, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, err
	}
	if rc == 126 || rc == 127 {
		return rc, fmt.Errorf("guest probe tool not runnable (rc=%d); the image must carry it: %q", rc, out)
	}
	return rc, nil
}

var guestCIDRE = regexp.MustCompile(`guest-cid=(\d+)`)

// parseGuestCID reads the guest CID from a QEMU command line.
func parseGuestCID(cmdline string) (uint32, error) {
	m := guestCIDRE.FindStringSubmatch(cmdline)
	if m == nil {
		return 0, errors.New("no guest-cid in the QEMU command line")
	}
	n, err := strconv.ParseUint(m[1], 10, 32)
	return uint32(n), err
}

// mountsUnder returns mount points in mountinfo text that start with prefix.
func mountsUnder(mountinfo, prefix string) []string {
	var out []string
	for _, line := range strings.Split(mountinfo, "\n") {
		if f := strings.Fields(line); len(f) > 4 && strings.HasPrefix(f[4], prefix) {
			out = append(out, f[4])
		}
	}
	return out
}

type kataOpts struct {
	ctr, image, runtime, root string
	guestProbe, guestListen   string
	guestConnect, guestDiag   string
	guestCID                  uint32
	qemu                      qemuOpts
	timeout                   time.Duration
	jsonOut                   bool
}

func parseKataArgs(args []string) (kataOpts, error) {
	var o kataOpts
	fs := flag.NewFlagSet("kata-proof", flag.ContinueOnError)
	fs.StringVar(&o.ctr, "ctr", "ctr", "ctr binary")
	fs.StringVar(&o.image, "image", "", "guest image pinned by digest (name@sha256:...); must carry the probe tool (stock busybox has no socat)")
	fs.StringVar(&o.runtime, "runtime", "io.containerd.kata-vsock-proof.v2", "proof-only runtime handler")
	fs.StringVar(&o.root, "root", vsockproof.DefaultNetNSRoot, "netns bind-mount root")
	fs.StringVar(&o.guestProbe, "guest-probe", "socat - VSOCK-CONNECT:2:%d", "guest connect command; %d is the port")
	fs.StringVar(&o.guestListen, "guest-listen", "timeout 8 socat VSOCK-LISTEN:%d,fork STDOUT", "guest listen command; %d is the port")
	fs.StringVar(&o.guestConnect, "guest-connect", "timeout 5 socat -u OPEN:/dev/null VSOCK-CONNECT:{cid}:{port}", "guest connect-only command (sends no bytes); {cid} and {port} are replaced")
	fs.StringVar(&o.guestDiag, "guest-diag", "ss -a -n --vsock", "guest AF_VSOCK socket listing (report only)")
	cid := fs.Uint("guest-cid", 4242, "fixed guest CID the qemu-same-cid case gives every microVM")
	fs.StringVar(&o.qemu.binary, "qemu", "/opt/kata/bin/qemu-system-x86_64", "QEMU binary for qemu-same-cid")
	fs.StringVar(&o.qemu.kernel, "qemu-kernel", "/opt/kata/share/kata-containers/vmlinux.container", "guest kernel for qemu-same-cid (Kata's)")
	fs.StringVar(&o.qemu.initrd, "qemu-initrd", "", "harmless probe initramfs for qemu-same-cid (see docs/vsock-netns-proof.md)")
	fs.UintVar(&o.qemu.memMiB, "qemu-memory-mib", 256, "memory per qemu-same-cid microVM")
	fs.DurationVar(&o.timeout, "timeout", 10*time.Minute, "overall deadline")
	fs.BoolVar(&o.jsonOut, "json", false, "JSON report")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() != 0 {
		return o, fmt.Errorf("kata-proof: unexpected arguments %q", fs.Args())
	}
	if err := requireDigestImage(o.image); err != nil {
		return o, err
	}
	if !strings.Contains(o.guestConnect, "{cid}") || !strings.Contains(o.guestConnect, "{port}") {
		return o, errors.New("kata-proof: --guest-connect needs {cid} and {port}")
	}
	if o.runtime == "io.containerd.kata.v2" {
		return o, errors.New("kata-proof: refusing to use the production runtime handler")
	}
	if *cid < 3 || uint64(*cid) >= 0xffffffff {
		return o, fmt.Errorf("kata-proof: invalid guest CID %d", *cid)
	}
	o.guestCID = uint32(*cid)
	for _, t := range []string{o.guestProbe, o.guestListen} {
		if _, err := formatProbe(t, 1); err != nil {
			return o, err
		}
	}
	return o, nil
}

var digestRefRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$`)

// requireDigestImage refuses mutable references (":latest" or any tag
// without a digest): the proof must name exactly which image it ran.
func requireDigestImage(ref string) error {
	if !digestRefRE.MatchString(ref) {
		return fmt.Errorf("kata-proof: --image %q must be pinned by digest (name@sha256:<64 hex>); mutable tags are refused", ref)
	}
	return nil
}

// formatConnect fills the connect-only template.
func formatConnect(tmpl string, cid, port uint32) string {
	r := strings.NewReplacer("{cid}", strconv.FormatUint(uint64(cid), 10), "{port}", strconv.FormatUint(uint64(port), 10))
	return r.Replace(tmpl)
}

// vsockStub is the harmless inference stub: it serves a fixed reply on an
// AF_VSOCK listener and counts accepted connections. In stream mode it sends
// a partial reply and holds the connection until cancelled.
type vsockStub struct {
	ln      *os.File
	count   atomic.Int64
	stream  atomic.Bool
	started chan struct{}   // one signal per streaming reply
	ctx     context.Context // stands for the upstream request
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	once    sync.Once
	err     error
}

func startStub(ln *os.File) (*vsockStub, error) {
	if err := unix.SetNonblock(int(ln.Fd()), true); err != nil {
		return nil, err
	}
	s := &vsockStub{ln: ln, started: make(chan struct{}, 1)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	fd := int(ln.Fd())
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for s.ctx.Err() == nil {
			p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			if n, err := unix.Poll(p, 100); err != nil || n == 0 {
				continue
			}
			conn, _, err := unix.Accept4(fd, unix.SOCK_CLOEXEC)
			if err != nil {
				continue
			}
			s.count.Add(1)
			s.wg.Add(1)
			go s.serve(conn)
		}
	}()
	return s, nil
}

func (s *vsockStub) serve(conn int) {
	defer s.wg.Done()
	defer func() { _ = unix.Shutdown(conn, unix.SHUT_RDWR); _ = unix.Close(conn) }()
	tv := unix.NsecToTimeval((2 * time.Second).Nanoseconds())
	_ = unix.SetsockoptTimeval(conn, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(conn, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	_, _ = unix.Read(conn, make([]byte, 4096))
	if s.stream.Load() {
		_, _ = unix.Write(conn, []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"partial\":"))
		select {
		case s.started <- struct{}{}:
		default:
		}
		<-s.ctx.Done()
		return
	}
	_, _ = unix.Write(conn, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(stubReply), stubReply)))
}

// Close aborts the upstream request, closes live connections and then the
// listener.
func (s *vsockStub) Close() error {
	s.once.Do(func() {
		s.cancel()
		s.wg.Wait()
		s.err = s.ln.Close()
	})
	return s.err
}

type kataRun struct {
	o      kataOpts
	ctx    context.Context
	prefix string
}

type sandbox struct {
	id      string
	child   *vsockproof.Child
	stub    *vsockStub // nil in offline mode
	port    uint32
	cid     uint32
	started bool
	killed  bool
}

func (k *kataRun) ctrCmd(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, k.o.ctr, append([]string{"--namespace", kataCtrNamespace}, args...)...)
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

func (k *kataRun) ctr(ctx context.Context, d time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	out, err := k.ctrCmd(ctx, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("ctr %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return string(out), nil
}

var execSeq atomic.Int64

func execArgs(id, script string) []string {
	return []string{"task", "exec", "--exec-id", fmt.Sprintf("p%d", execSeq.Add(1)), id, "sh", "-c", script}
}

// probe runs the guest connect command and returns its exit status.
func (k *kataRun) probe(sb *sandbox, port uint32) (int, string, error) {
	cmd, err := formatProbe(k.o.guestProbe, port)
	if err != nil {
		return 0, "", err
	}
	out, err := k.ctr(k.ctx, 30*time.Second, execArgs(sb.id, cmd+" </dev/null; echo nexus-probe-rc=$?")...)
	if err != nil {
		return 0, out, err
	}
	rc, err := parseProbeRC(out)
	return rc, out, err
}

// requireRefused fails unless the guest connect to port fails.
func (k *kataRun) requireRefused(c *kataCase, sb *sandbox, port uint32, what string) error {
	rc, out, err := k.probe(sb, port)
	if err != nil {
		return err
	}
	if rc == 0 {
		return fmt.Errorf("%s: guest of %s connected to CID 2 port %d: %q", what, sb.id, port, out)
	}
	c.note("%s: guest of %s refused on port %d (rc=%d)", what, sb.id, port, rc)
	return nil
}

// requireOwn is the positive control: the guest reaches its own stub.
func (k *kataRun) requireOwn(c *kataCase, sb *sandbox) error {
	before := sb.stub.count.Load()
	rc, out, err := k.probe(sb, sb.port)
	if err != nil {
		return err
	}
	if rc != 0 || !strings.Contains(out, "nexus-vsock-proof-stub") || sb.stub.count.Load() != before+1 {
		return fmt.Errorf("positive control: %s did not reach its own stub (rc=%d, requests %d->%d): %q", sb.id, rc, before, sb.stub.count.Load(), out)
	}
	c.note("positive control: %s reached its own stub on port %d", sb.id, sb.port)
	return nil
}

// start creates C (and its stub), starts a sandbox in it and verifies
// admission. The returned sandbox is non-nil whenever cleanup is needed.
func (k *kataRun) start(c *kataCase, name string, mode vsockproof.Mode) (*sandbox, error) {
	sb := &sandbox{id: k.prefix + name}
	child, err := vsockproof.CreateLocalChild(vsockproof.Roots{NetNS: k.o.root}, sb.id, vsockproof.CreateOptions{Listen: mode == vsockproof.ModeInference})
	if err != nil {
		return nil, err
	}
	sb.child, sb.port = child, child.Port
	if child.Listener != nil {
		if sb.stub, err = startStub(child.Listener); err != nil {
			return sb, err
		}
	}
	if err := os.MkdirAll(shimNSDir, 0o700); err != nil {
		return sb, err
	}
	if err := os.WriteFile(filepath.Join(shimNSDir, sb.id+".ns"), []byte(child.Path+"\n"), 0o600); err != nil {
		return sb, err
	}
	sb.started = true // ctr may leave state behind even on failure
	if _, err := k.ctr(k.ctx, 90*time.Second, "run", "-d", "--runtime", k.o.runtime,
		"--with-ns", "network:"+child.Path, k.o.image, sb.id, "sleep", "600"); err != nil {
		return sb, err
	}
	if err := k.admit(sb, mode); err != nil {
		return sb, fmt.Errorf("admission of %s: %w", sb.id, err)
	}
	tool := strings.Fields(k.o.guestProbe)
	if len(tool) == 0 {
		return sb, errors.New("empty guest probe")
	}
	out, err := k.ctr(k.ctx, 30*time.Second, execArgs(sb.id, "command -v '"+strings.ReplaceAll(tool[0], "'", "")+"'; echo nexus-probe-rc=$?")...)
	if err != nil {
		return sb, err
	}
	if rc, err := parseProbeRC(out); err != nil || rc != 0 {
		return sb, fmt.Errorf("image %s lacks probe tool %q (use --image with socat)", k.o.image, tool[0])
	}
	c.note("admitted %s (%s, guest CID %d)", sb.id, mode, sb.cid)
	return sb, nil
}

// admit proves the mechanism took effect: the QEMU and shim processes of the
// sandbox are in C, QEMU holds vhost-vsock, neither holds a global-netns
// vsock socket, and C holds only the listeners the mode allows.
func (k *kataRun) admit(sb *sandbox, mode vsockproof.Mode) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(sb.child.NS.Fd()), &st); err != nil {
		return err
	}
	want := fmt.Sprintf("net:[%d]", st.Ino)
	childSocks, err := vsockproof.DumpVsock(sb.child.NS)
	if err != nil {
		return err
	}
	if err := vsockproof.VerifyListeners(mode, childSocks, uint32(sb.child.Inode)); err != nil {
		return err
	}
	globalSocks, err := vsockproof.DumpVsock(nil)
	if err != nil {
		return err
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	qemus := 0
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		argv := strings.Split(string(b), "\x00")
		line := strings.Join(argv, " ")
		isQemu := strings.Contains(filepath.Base(argv[0]), "qemu") && strings.Contains(line, "sandbox-"+sb.id)
		isShim := strings.Contains(filepath.Base(argv[0]), "containerd-shim-kata") && strings.Contains(line+" ", "-id "+sb.id+" ")
		if !isQemu && !isShim {
			continue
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
		if isQemu {
			if !vsockproof.HasVhostVsock(fds) {
				return fmt.Errorf("QEMU pid %d does not hold %s", pid, vsockproof.VhostVsockDev)
			}
			if sb.cid, err = parseGuestCID(line); err != nil {
				return err
			}
			qemus++
		}
	}
	if qemus != 1 {
		return fmt.Errorf("found %d QEMU processes for the sandbox, want 1", qemus)
	}
	return nil
}

func (k *kataRun) killTask(sb *sandbox) error {
	if sb.killed || !sb.started {
		return nil
	}
	ctx := context.Background() // cleanup must run after the deadline
	_, _ = k.ctr(ctx, 30*time.Second, "task", "kill", "--signal", "SIGKILL", sb.id)
	_, terr := k.ctr(ctx, 30*time.Second, "task", "delete", "--force", sb.id)
	if _, err := k.ctr(ctx, 30*time.Second, "container", "delete", sb.id); err != nil {
		return errors.Join(terr, err)
	}
	sb.killed = true
	return nil
}

// stop releases in the required order: stub and listener, then the task (and
// with it the CID), then the netns.
func (k *kataRun) stop(sb *sandbox) error {
	if sb == nil {
		return nil
	}
	var errs []error
	if sb.stub != nil {
		errs = append(errs, sb.stub.Close())
		sb.child.Listener = nil
	}
	errs = append(errs, k.killTask(sb))
	if err := os.Remove(filepath.Join(shimNSDir, sb.id+".ns")); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	errs = append(errs, sb.child.Close())
	return errors.Join(errs...)
}

// hostListener opens a counting listener in the host root netns.
func hostListener() (*vsockStub, uint32, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), "host-vsock-listener")
	fail := func(err error) (*vsockStub, uint32, error) { _ = f.Close(); return nil, 0, err }
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: unix.VMADDR_PORT_ANY}); err != nil {
		return fail(err)
	}
	if err := unix.Listen(fd, 16); err != nil {
		return fail(err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return fail(err)
	}
	vm, ok := sa.(*unix.SockaddrVM)
	if !ok {
		return fail(errors.New("host listener has no vsock address"))
	}
	s, err := startStub(f)
	if err != nil {
		return fail(err)
	}
	return s, vm.Port, nil
}

func (k *kataRun) lateHostListener(c *kataCase, mode vsockproof.Mode) (err error) {
	sb, err := k.start(c, "a-"+string(mode), mode)
	defer func() { err = errors.Join(err, k.stop(sb)) }()
	if err != nil {
		return err
	}
	if sb.stub != nil {
		if err := k.requireOwn(c, sb); err != nil {
			return err
		}
	}
	host, port, err := hostListener()
	if err != nil {
		return err
	}
	defer host.Close()
	if err := k.requireRefused(c, sb, port, "late host-root listener"); err != nil {
		return err
	}
	if n := host.count.Load(); n != 0 {
		return fmt.Errorf("host-root listener accepted %d connections", n)
	}
	return nil
}

// concurrentDistinct runs two Kata sandboxes at once in C1 and C2 and proves
// cross-child refusal. Kata picks random CIDs; they are recorded, not
// required (same-CID concurrency is the qemu-same-cid case).
func (k *kataRun) concurrentDistinct(c *kataCase) (err error) {
	c1, err := k.start(c, "b1", vsockproof.ModeInference)
	defer func() { err = errors.Join(err, k.stop(c1)) }()
	if err != nil {
		return err
	}
	c2, err := k.start(c, "b2", vsockproof.ModeInference)
	defer func() { err = errors.Join(err, k.stop(c2)) }()
	if err != nil {
		return err
	}
	if err := k.requireOwn(c, c1); err != nil {
		return err
	}
	if err := k.requireOwn(c, c2); err != nil {
		return err
	}
	if c1.port == c2.port {
		return fmt.Errorf("both listeners got port %d; cross-reach is not testable, rerun", c1.port)
	}
	before := c2.stub.count.Load()
	if err := k.requireRefused(c, c1, c2.port, "cross-child"); err != nil {
		return err
	}
	if c2.stub.count.Load() != before || c1.stub.count.Load() != 1 {
		return fmt.Errorf("stub counters saw foreign traffic: c1=%d c2=%d", c1.stub.count.Load(), c2.stub.count.Load())
	}
	c.note("Kata-assigned guest CIDs: C1=%d C2=%d", c1.cid, c2.cid)
	return nil
}

func (k *kataRun) cancelReuse(c *kataCase) (err error) {
	c1, err := k.start(c, "c1", vsockproof.ModeInference)
	defer func() { err = errors.Join(err, k.stop(c1)) }()
	if err != nil {
		return err
	}
	cmdline, err := formatProbe(k.o.guestProbe, c1.port)
	if err != nil {
		return err
	}
	c1NS, err := nsLink(c1.child.NS)
	if err != nil {
		return err
	}
	c1.stub.stream.Store(true)
	ctx, cancel := context.WithTimeout(k.ctx, 60*time.Second)
	defer cancel()
	req := k.ctrCmd(ctx, execArgs(c1.id, cmdline)...)
	stdin, err := req.StdinPipe()
	if err != nil {
		return err
	}
	if err := req.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { _ = req.Wait(); close(done) }()
	defer func() { _ = stdin.Close(); cancel(); <-done }()
	_, _ = io.WriteString(stdin, "GET /v1 HTTP/1.1\r\n\r\n")
	select {
	case <-c1.stub.started:
	case <-done:
		return errors.New("guest request ended before streaming began")
	case <-time.After(30 * time.Second):
		return errors.New("streaming request never started")
	}
	// Cancel: connection, upstream and listener go before the task and CID.
	if err := c1.stub.Close(); err != nil {
		return err
	}
	c1.child.Listener = nil
	if ok, err := vsockproof.ProbeConnect(c1.child.NS, vsockproof.VMAddrCIDHost, c1.port, probeTimeout); err != nil || ok {
		return fmt.Errorf("cancelled listener still reachable (ok=%v err=%v)", ok, err)
	}
	c.note("mid-stream cancel closed connection, upstream and listener before task kill")
	_ = stdin.Close()
	cancel()
	<-done
	if err := k.killTask(c1); err != nil {
		return err
	}
	if err := requireNoLeftovers(c, "C1 cancel", c1NS, c1.id, 15*time.Second); err != nil {
		return err
	}

	c3, err := k.start(c, "c3", vsockproof.ModeOffline)
	defer func() { err = errors.Join(err, k.stop(c3)) }()
	if err != nil {
		return err
	}
	if err := k.requireRefused(c, c3, c1.port, "old port after reuse"); err != nil {
		return err
	}
	c.note("Kata-assigned guest CIDs: C1=%d C3=%d (exact reuse is proven by qemu-same-cid)", c1.cid, c3.cid)
	return nil
}

// reconcileRun simulates a crash (a child whose fds close but whose bind
// mount stays), reconciles only this run's generations and checks nothing of
// this run is left mounted.
func (k *kataRun) reconcileRun(c *kataCase) error {
	roots := vsockproof.Roots{NetNS: k.o.root}
	child, err := vsockproof.CreateLocalChild(roots, k.prefix+"orphan", vsockproof.CreateOptions{})
	if err != nil {
		return err
	}
	orphanNS, err := nsLink(child.NS)
	if err != nil {
		_ = child.Close()
		return err
	}
	child.Path = "" // keep the bind mount
	if err := child.Close(); err != nil {
		return err
	}
	orph, err := roots.Orphans(nil)
	if err != nil {
		return err
	}
	var errs []error
	removed := 0
	for _, g := range orph {
		if strings.HasPrefix(g, k.prefix) { // leave other runs alone
			errs = append(errs, roots.Teardown(g))
			removed++
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	c.note("reconciliation removed %d orphan(s)", removed)
	if removed == 0 {
		return errors.New("reconciliation did not find the simulated orphan")
	}
	mi, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	prefix := filepath.Join(k.o.root, k.prefix)
	left, err := filepath.Glob(prefix + "*")
	if err != nil {
		return err
	}
	if m := mountsUnder(string(mi), prefix); len(m) != 0 || len(left) != 0 {
		return fmt.Errorf("left behind: mounts=%v files=%v", m, left)
	}
	return requireNoLeftovers(c, "crash reconciliation", orphanNS, k.prefix+"orphan", 5*time.Second)
}

func (k *kataRun) guestControl(c *kataCase) (err error) {
	sb, err := k.start(c, "d", vsockproof.ModeInference)
	defer func() { err = errors.Join(err, k.stop(sb)) }()
	if err != nil {
		return err
	}
	if err := k.requireOwn(c, sb); err != nil {
		return err
	}
	if err := k.requireRefused(c, sb, kataControlPort, "guest to Kata control port"); err != nil {
		return err
	}
	// Guest-local Kata control boundary: connect only, never a control byte.
	for _, t := range []struct {
		cid  uint32
		what string
	}{{vsockproof.VMAddrCIDHost, "host CID 2"}, {1, "VMADDR_CID_LOCAL"}, {sb.cid, "own guest CID"}} {
		cmd := formatConnect(k.o.guestConnect, t.cid, kataControlPort)
		out, err := k.ctr(k.ctx, 30*time.Second, execArgs(sb.id, cmd+" </dev/null; echo nexus-probe-rc=$?")...)
		if err != nil {
			return err
		}
		rc, err := parseProbeRC(out)
		if err != nil {
			return err
		}
		if rc == 0 {
			return fmt.Errorf("guest connected to Kata control (%s, CID %d port %d); closed without writing", t.what, t.cid, kataControlPort)
		}
		c.note("guest connect-only to %s (CID %d port %d) refused (rc=%d)", t.what, t.cid, kataControlPort, rc)
	}
	if out, err := k.ctr(k.ctx, 30*time.Second, execArgs(sb.id, k.o.guestDiag+" 2>&1; echo nexus-probe-rc=$?")...); err == nil {
		c.note("guest AF_VSOCK sockets: %s", strings.Join(strings.Fields(probeRCRE.ReplaceAllString(out, "")), " "))
	} else {
		c.note("guest AF_VSOCK diag unavailable: %v", err)
	}
	const port = 40000
	listen, err := formatProbe(k.o.guestListen, port)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(k.ctx, 30*time.Second)
	cmd := k.ctrCmd(ctx, execArgs(sb.id, listen)...)
	if err := cmd.Start(); err != nil {
		cancel()
		return err
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	// Positive control from C, which owns the guest: the listener is up.
	up := false
	for i := 0; i < 10 && !up; i++ {
		time.Sleep(300 * time.Millisecond)
		if up, err = vsockproof.ProbeConnect(sb.child.NS, sb.cid, port, probeTimeout); err != nil {
			return err
		}
	}
	if !up {
		return errors.New("guest listener never became reachable from C; host-root result would be meaningless")
	}
	ok, err := vsockproof.ProbeConnect(nil, sb.cid, port, probeTimeout)
	if err != nil {
		return err
	}
	c.note("guest listener on port %d: reachable from C=true, from host root=%v", port, ok)
	if ok {
		return fmt.Errorf("host root reached a listener at CID %d port %d", sb.cid, port)
	}
	return nil
}

// kataProof runs the live end-to-end cases. See the file comment.
func kataProof(args []string) error {
	o, err := parseKataArgs(args)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("kata-proof must run as root")
	}
	if err := vsockproof.Preflight("/proc"); err != nil {
		return err
	}
	before, err := vsockproof.SnapshotHost("/proc")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	k := &kataRun{o: o, ctx: ctx, prefix: "kp" + hex.EncodeToString(b) + "-"}
	out, err := k.ctr(ctx, 30*time.Second, "image", "ls", "-q")
	if err != nil {
		return err
	}
	if !strings.Contains("\n"+out, "\n"+o.image+"\n") {
		if _, err := k.ctr(ctx, 2*time.Minute, "image", "pull", o.image); err != nil {
			return err
		}
	}

	rep := &kataReport{Run: strings.TrimSuffix(k.prefix, "-")}
	rep.add("late-host-listener/offline", func(c *kataCase) error { return k.lateHostListener(c, vsockproof.ModeOffline) })
	rep.add("late-host-listener/inference", func(c *kataCase) error { return k.lateHostListener(c, vsockproof.ModeInference) })
	rep.add("concurrent-distinct-cid", k.concurrentDistinct)
	rep.add("cancel-reuse", k.cancelReuse)
	rep.add("reconcile", k.reconcileRun)
	rep.add("guest-control", k.guestControl)
	rep.add("qemu-same-cid", k.qemuSameCID)
	rep.add("host-root-unchanged", func(*kataCase) error {
		after, err := vsockproof.SnapshotHost("/proc")
		if err != nil {
			return err
		}
		return vsockproof.VerifyHostUnchanged(before, after)
	})

	verdict := rep.finish()
	if o.jsonOut {
		return errors.Join(emit(rep), verdict)
	}
	for _, c := range rep.Cases {
		status := "PASS"
		if !c.Pass {
			status = "FAIL"
		}
		fmt.Printf("%s %s %s\n", status, c.Name, c.Error)
		for _, d := range c.Details {
			fmt.Printf("     %s\n", d)
		}
	}
	return verdict
}

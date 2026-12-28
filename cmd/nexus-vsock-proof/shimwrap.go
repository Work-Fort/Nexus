// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

const (
	envShimNS     = "NEXUS_VSOCK_PROOF_NS"
	envShimStrace = "NEXUS_VSOCK_PROOF_STRACE"

	defaultKataShim = "/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"

	// shimNSDir holds one "<container-id>.ns" file per proof sandbox, whose
	// content is the bind-mount path of that sandbox's netns C. It is created
	// root-only by kata-proof.
	shimNSDir = "/run/nexus/vsockproof/shim"

	// shimTraceSet also traces mount and path changes, so verify-trace can
	// prove nothing traced changed C's bind-mount path before a setns that
	// strace -y names by that path.
	shimTraceSet = "trace=?open,openat,?openat2,socket,setns,unshare,clone,?clone3,?fork,?vfork," +
		"mount,umount2,?move_mount,?rename,renameat,?renameat2,?unlink,unlinkat,?rmdir,?symlink,symlinkat"

	// startAddressTimeout bounds the wait for a traced "start" to print its
	// address.
	startAddressTimeout = 30 * time.Second
	// startDrainGrace bounds the wait for output still buffered in the pipe
	// after the "start" process has exited.
	startDrainGrace = 200 * time.Millisecond
	startOutputMax  = 64 << 10
)

var shimIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,75}$`)

type shimConfig struct {
	NS     string
	Shim   string
	Strace string
	Args   []string // passed to the real shim verbatim
}

// parseShimArgs consumes the wrapper's own flags only while they lead the
// argument list (or up to "--"). Everything else belongs to the Kata shim,
// which containerd invokes with its own flags (-namespace, -id, ...).
// Flags override the environment.
func parseShimArgs(args []string, getenv func(string) string) (shimConfig, error) {
	c := shimConfig{NS: getenv(envShimNS), Shim: defaultKataShim, Strace: getenv(envShimStrace)}
	for len(args) > 0 {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		name, val, hasVal := strings.Cut(args[0], "=")
		var dst *string
		switch name {
		case "--ns":
			dst = &c.NS
		case "--shim":
			dst = &c.Shim
		case "--strace-log":
			dst = &c.Strace
		}
		if dst == nil {
			break
		}
		args = args[1:]
		if !hasVal {
			if len(args) == 0 {
				return c, fmt.Errorf("shim-wrap: %s needs a value", name)
			}
			val, args = args[0], args[1:]
		}
		*dst = val
	}
	c.Args = args
	return c, nil
}

// shimID returns the value of containerd's -id argument ("" if absent).
func shimID(args []string) (string, error) {
	for i, a := range args {
		name, val, hasVal := strings.Cut(a, "=")
		if name != "-id" && name != "--id" {
			continue
		}
		if !hasVal {
			if i+1 >= len(args) {
				return "", errors.New("shim-wrap: -id without a value")
			}
			val = args[i+1]
		}
		if err := validateShimID(val); err != nil {
			return "", err
		}
		return val, nil
	}
	return "", nil
}

func validateShimID(id string) error {
	if !shimIDRE.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("shim-wrap: invalid container id %q", id)
	}
	return nil
}

// lookupNSFile reads dir/<id>.ns. The file must be a regular file (no
// symlink) holding one clean absolute path.
func lookupNSFile(dir, id string) (string, error) {
	if err := validateShimID(id); err != nil {
		return "", err
	}
	f, err := os.OpenFile(filepath.Join(dir, id+".ns"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("shim-wrap: ns file is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return "", err
	}
	p := strings.TrimSuffix(string(b), "\n")
	if len(b) > 4096 || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\n\x00") {
		return "", errors.New("shim-wrap: ns file does not hold a clean absolute path")
	}
	return p, nil
}

// shimQuery reports invocations that only print shim information.
func shimQuery(args []string) bool {
	return slices.Contains(args, "-info") || slices.Contains(args, "-v") || slices.Contains(args, "--version")
}

// shimAction returns the shim's action, its first positional argument, with
// the flag syntax of Go's flag package ("" if there is none).
func shimAction(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if len(a) < 2 || a[0] != '-' {
			return a
		}
		switch strings.TrimLeft(a, "-") {
		case "debug", "v", "info", "version": // boolean flags take no value
		default:
			if !strings.Contains(a, "=") {
				i++
			}
		}
	}
	return ""
}

// startAddress finds the first line of out holding a socket address (or a
// JSON bootstrap response carrying one). An unterminated last line counts
// only if final is set.
func startAddress(out []byte, final bool) string {
	for len(out) > 0 {
		line, rest, terminated := bytes.Cut(out, []byte("\n"))
		if (terminated || final) && bytes.Contains(line, []byte("://")) {
			return string(bytes.TrimSpace(line))
		}
		out = rest
	}
	return ""
}

// relayStartAddress reads the shim's "start" output from r and, once the
// start process has exited 0, writes the address to w and closes w. Under
// strace -D the foreground process is "shim start" itself (the tracer is
// detached), so its exit status is the shim's verdict: a non-zero exit fails
// closed even when an address was printed. It does not depend on r reaching
// EOF, which never happens while a daemon holds the write end: the exit of
// the start process, reported once on exited, plus a short drain grace ends
// the output. The caller must close r to release the reading goroutine.
func relayStartAddress(r io.Reader, w io.WriteCloser, exited <-chan error, timeout time.Duration) (string, error) {
	chunks := make(chan []byte)
	done := make(chan struct{})
	defer close(done)
	go func() {
		defer close(chunks)
		for {
			buf := make([]byte, 4096)
			n, err := r.Read(buf)
			if n > 0 {
				select {
				case chunks <- buf[:n]:
				case <-done:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	var out []byte
	var exitErr error
	var drained <-chan time.Time
	hasExited, eof := false, false
	deadline := time.After(timeout)
	for !hasExited || !eof {
		select {
		case b, ok := <-chunks:
			if !ok {
				chunks, eof = nil, true
				break
			}
			out = append(out, b...)
			if len(out) > startOutputMax {
				return "", errors.New("shim-wrap: start printed too much without exiting")
			}
		case exitErr = <-exited:
			exited, hasExited = nil, true
			drained = time.After(startDrainGrace)
		case <-drained:
			eof = true
		case <-deadline:
			return "", fmt.Errorf("shim-wrap: start did not exit within %s (stdout %q)", timeout, out)
		}
	}
	if exitErr != nil {
		return "", fmt.Errorf("shim-wrap: start failed: %w (stdout %q)", exitErr, out)
	}
	addr := startAddress(out, true)
	if addr == "" {
		return "", fmt.Errorf("shim-wrap: start exited without an address (stdout %q)", out)
	}
	if _, err := io.WriteString(w, addr); err != nil {
		return "", err
	}
	return addr, w.Close()
}

// startAndRelay runs cmd in netns nsFD (nil = the caller's) in its own
// session, with stdout on a pipe owned by this process, and relays the
// address to w. On success the daemonized descendants are left running. The
// caller sets cmd.Stderr; it must not be a pipe that the caller's parent
// reads, or the daemon would hold that open too.
func startAndRelay(nsFD *os.File, cmd *exec.Cmd, w io.WriteCloser, timeout time.Duration) error {
	r, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	cmd.Stdout = pw
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = vsockproof.InNetNS(nsFD, cmd.Start)
	pw.Close()
	if err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	if _, err := relayStartAddress(r, w, exited, timeout); err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // no usable shim; leave nothing behind
		return err
	}
	return nil
}

// tracedStart is the "start" path under strace. containerd reads the shim's
// combined stdout and stderr until EOF, and the detached tracer and daemon
// keep whatever they inherit open, so they get neither of ours: stdout is
// relayed and stderr goes to the file errLog.
func tracedStart(nsFD *os.File, argv []string, errLog string) error {
	ef, err := os.OpenFile(errLog, os.O_RDWR|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer ef.Close()
	off, err := ef.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = os.Stdin // containerd passes runtime options here
	cmd.Stderr = ef
	if err := startAndRelay(nsFD, cmd, os.Stdout, startAddressTimeout); err != nil {
		msg, _ := io.ReadAll(io.NewSectionReader(ef, off, 4096))
		return fmt.Errorf("%w (stderr %q)", err, msg)
	}
	return nil
}

// writeRootNetNS records "0 net:[N] NSPATH" for verify-trace, where N is
// read from a thread that has joined nsFD, pid 0 means the first traced
// process (strace's tracee, which starts in that netns) and NSPATH is C's
// bind-mount path, proven to be an nsfs file with inode N in a root-only
// directory (strace -y prints setns fds opened from it as this path).
func writeRootNetNS(nsFD *os.File, nsPath, path string) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(nsFD.Fd()), &st); err != nil {
		return err
	}
	var got string
	if err := vsockproof.InNetNS(nsFD, func() error {
		var err error
		got, err = os.Readlink("/proc/thread-self/ns/net")
		return err
	}); err != nil {
		return err
	}
	if want := fmt.Sprintf("net:[%d]", st.Ino); got != want {
		return fmt.Errorf("shim-wrap: joined %s, want %s", got, want)
	}
	canon, err := vsockproof.VerifyNetNSPath(nsPath, st.Ino)
	if err != nil {
		return err
	}
	return os.WriteFile(path, []byte("0 "+got+" "+canon+"\n"), 0o600)
}

// shimWrap is the PROOF-ONLY shim for the runtime handler
// io.containerd.kata-vsock-proof.v2 (containerd resolves it to the binary
// containerd-shim-kata-vsock-proof-v2). It is never installed for
// io.containerd.kata.v2. It joins netns C and execs the real Kata shim, so
// the shim, and the QEMU and virtiofsd it spawns, start inside C. All
// containerd, Kata and virtiofsd control sockets are filesystem unix domain
// sockets, which are not scoped by network namespace, so moving the shim
// into C does not break any control path.
//
// The netns is chosen by --ns, then NEXUS_VSOCK_PROOF_NS, then the
// per-sandbox file shimNSDir/<-id>.ns. The last is what kata-proof uses:
// shim environment comes from the containerd daemon, not from the container,
// so it cannot vary per sandbox. Without a netns it fails closed, except for
// information queries and "delete" (cleanup only; boots no VM).
//
// With a strace log, strace runs with -D (detached tracer) so that the
// "start" invocation can exit while the daemonized shim stays traced (its
// output is relayed, see tracedStart; stderr goes to LOG.stderr), and
// with -A so later invocations do not truncate the log. --decode-pids=pidns
// translates pids returned inside virtiofsd's private PID namespace into
// strace's, so verify-trace can tie those threads to their parent. Use one log per
// sandbox. LOG.netns records the traced root's netns for verify-trace.
func shimWrap(args []string) error {
	cfg, err := parseShimArgs(args, os.Getenv)
	if err != nil {
		return err
	}
	argv := append([]string{cfg.Shim}, cfg.Args...)
	direct := func() error { return syscall.Exec(cfg.Shim, argv, os.Environ()) }
	if shimQuery(cfg.Args) {
		return direct()
	}
	deleting := slices.Contains(cfg.Args, "delete")
	if cfg.NS == "" {
		id, err := shimID(cfg.Args)
		if err != nil {
			return err
		}
		if id != "" {
			cfg.NS, err = lookupNSFile(shimNSDir, id)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if cfg.NS == "" {
		if deleting {
			return direct()
		}
		return errors.New("shim-wrap: no netns configured; refusing to start the shim in the current netns")
	}
	f, err := os.Open(cfg.NS)
	if err != nil {
		if deleting && errors.Is(err, os.ErrNotExist) {
			return direct()
		}
		return err
	}
	defer f.Close()
	if err := vsockproof.VerifyChildNS(f); err != nil {
		return err
	}
	if cfg.Strace != "" && !deleting {
		if err := writeRootNetNS(f, cfg.NS, cfg.Strace+".netns"); err != nil {
			return err
		}
		argv = append([]string{"strace", "-D", "-f", "-y", "--decode-pids=pidns", "-A", "-o", cfg.Strace, "-e", shimTraceSet}, argv...)
		if shimAction(cfg.Args) == "start" {
			return tracedStart(f, argv, cfg.Strace+".stderr")
		}
	}
	return vsockproof.ExecInNetNS(f, argv)
}

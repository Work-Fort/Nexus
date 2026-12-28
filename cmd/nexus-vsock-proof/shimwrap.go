// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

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

	shimTraceSet = "trace=?open,openat,?openat2,socket,setns,unshare,clone,?clone3,?fork,?vfork"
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

// writeRootNetNS records "0 net:[N]" for verify-trace, where N is read from
// a thread that has joined nsFD and pid 0 means the first traced process
// (strace's tracee, which starts in that netns).
func writeRootNetNS(nsFD *os.File, path string) error {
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
	return os.WriteFile(path, []byte("0 "+got+"\n"), 0o600)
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
// "start" invocation can exit while the daemonized shim stays traced, and
// with -A so later invocations do not truncate the log. Use one log per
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
		if err := writeRootNetNS(f, cfg.Strace+".netns"); err != nil {
			return err
		}
		argv = append([]string{"strace", "-D", "-f", "-A", "-o", cfg.Strace, "-e", shimTraceSet}, argv...)
	}
	return vsockproof.ExecInNetNS(f, argv)
}

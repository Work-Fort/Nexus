// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Command containerd-shim-kata-isolated-v2 is the containerd shim of the runtime
// io.containerd.kata-isolated.v2. It joins the sandbox's own child network namespace and execs
// the real Kata shim there, so the shim, and the QEMU and virtiofsd it spawns, start inside it.
// The control sockets are filesystem unix sockets, which network namespaces do not scope.
//
// The namespace and the Kata configuration come from the sandbox's bundle (config.json in the
// working directory, where containerd starts a shim). Both are verified, and nothing falls back:
// not to the current namespace, and not to Kata's default configuration files.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/helperroots"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/kataconf"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

const kataShim = isolatedproto.KataShimExe

// ownerGroup is the group whose members' daemons may own a netns directory, besides root.
const ownerGroup = "nexus"

var errRefused = errors.New("refused")

// shim is the wrapper; its fields are replaced by tests.
type shim struct {
	real       string // the Kata shim
	bundle     string
	parseRoot  func(dir string) (vsockproof.IsolatedRoot, error)
	inGroup    func(uid uint32) (bool, error) // uid is a member of ownerGroup
	verifyPath func(path string, inode uint64, ownerOK func(uid uint32) error) (string, error)
	verifyNS   func(ns *os.File) error
	exec       func(argv []string) error
	execInNS   func(ns *os.File, argv []string) error
}

func newShim() shim {
	return shim{
		real: kataShim, bundle: ".", parseRoot: parseRoot, inGroup: inOwnerGroup,
		verifyPath: vsockproof.VerifyNetNSPathOwned,
		verifyNS:   vsockproof.VerifyChildNS,
		exec:       func(argv []string) error { return syscall.Exec(argv[0], argv, os.Environ()) },
		execInNS:   vsockproof.ExecInNetNS,
	}
}

func main() {
	if err := newShim().run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "containerd-shim-kata-isolated-v2:", err)
		os.Exit(1)
	}
}

// run replaces the process with the Kata shim, given the same arguments, stdin, stdout and
// stderr. It returns only on an error.
func (s shim) run(args []string) error {
	argv := append([]string{s.real}, args...)
	action := shimAction(args)
	switch action {
	case "":
		// Only prints information; starts nothing.
		if slices.ContainsFunc(args, func(a string) bool {
			return slices.Contains([]string{"info", "v", "version"}, strings.TrimLeft(a, "-"))
		}) {
			return s.exec(argv)
		}
		return fmt.Errorf("%w: no action", errRefused)
	case "start", "delete":
	default:
		return fmt.Errorf("%w: unknown action %q", errRefused, action)
	}

	// delete only cleans up and boots no VM, so what is already gone does not stop it.
	deleting := action == "delete"
	nsPath, conf, err := readBundle(s.bundle)
	if deleting && errors.Is(err, os.ErrNotExist) {
		return s.execWithConfig(kataconf.IsolatedPath, func() error { return s.exec(argv) })
	}
	if err != nil {
		return err
	}
	if deleting {
		err = kataconf.CheckPath(conf)
	} else {
		err = kataconf.RequireQEMU(conf)
	}
	if err != nil {
		return err
	}
	ns, err := s.openNetNS(nsPath)
	if deleting && errors.Is(err, os.ErrNotExist) {
		return s.execWithConfig(conf, func() error { return s.exec(argv) })
	}
	if err != nil {
		return err
	}
	defer ns.Close()
	return s.execWithConfig(conf, func() error { return s.execInNS(ns, argv) })
}

// execWithConfig runs exec with the Kata configuration path set in the environment, over
// whatever containerd's own environment has.
func (s shim) execWithConfig(conf string, exec func() error) error {
	if err := os.Setenv(kataconf.PathEnv, conf); err != nil {
		return err
	}
	return exec()
}

// readBundle returns the network namespace path and the Kata configuration path of the sandbox
// whose bundle is dir. Either may be empty.
func readBundle(dir string) (nsPath, conf string, err error) {
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return "", "", fmt.Errorf("read the sandbox's bundle: %w", err)
	}
	var spec specs.Spec
	if err := json.Unmarshal(b, &spec); err != nil {
		return "", "", fmt.Errorf("parse the sandbox's config.json: %w", err)
	}
	if spec.Linux != nil {
		n := 0
		for _, ns := range spec.Linux.Namespaces {
			if ns.Type == specs.NetworkNamespace {
				nsPath = ns.Path
				n++
			}
		}
		if n > 1 {
			return "", "", fmt.Errorf("%w: the sandbox has %d network namespaces", errRefused, n)
		}
	}
	return nsPath, spec.Annotations[kataconf.PathAnnotation], nil
}

// parseRoot accepts the isolated netns roots, including those of the operator's root-owned
// allowlist, and nothing else.
func parseRoot(dir string) (vsockproof.IsolatedRoot, error) {
	listed, err := helperroots.Allowlisted(helperroots.NetNS)
	if err != nil {
		return vsockproof.IsolatedRoot{}, err
	}
	return vsockproof.ParseIsolatedRoot(dir, listed)
}

func inOwnerGroup(uid uint32) (bool, error) {
	g, err := user.LookupGroup(ownerGroup)
	if err != nil {
		return false, err
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return false, err
	}
	gids, err := u.GroupIds()
	if err != nil {
		return false, err
	}
	return slices.Contains(gids, g.Gid), nil
}

// ownerOK accepts root, and a member of ownerGroup; a user's own runtime directory must also
// belong to that user.
func (s shim) ownerOK(root vsockproof.IsolatedRoot) func(uid uint32) error {
	return func(uid uint32) error {
		if uid == 0 {
			return nil
		}
		if root.PerUser && uid != root.UID {
			return fmt.Errorf("owned by uid %d, not %d", uid, root.UID)
		}
		ok, err := s.inGroup(uid)
		if err != nil {
			return fmt.Errorf("owner uid %d: %w", uid, err)
		}
		if !ok {
			return fmt.Errorf("owner uid %d is neither root nor in group %s", uid, ownerGroup)
		}
		return nil
	}
}

// openNetNS opens the child namespace bind-mounted at path, which must be directly beneath an
// isolated root (vsockproof.ParseIsolatedRoot) and named after a sandbox generation, and verifies that it is one.
func (s shim) openNetNS(path string) (*os.File, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: the sandbox names no network namespace", errRefused)
	}
	root, err := s.parseRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("%w: network namespace %q: %w", errRefused, path, err)
	}
	want, err := vsockproof.Roots{NetNS: root.Dir}.NSPath(filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("%w: network namespace %q: %w", errRefused, path, err)
	}
	if path != want {
		return nil, fmt.Errorf("%w: network namespace %q is not directly beneath %s", errRefused, path, root.Dir)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := s.verifyNetNS(f, path, root); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func (s shim) verifyNetNS(f *os.File, path string, root vsockproof.IsolatedRoot) error {
	ino, err := vsockproof.SocketInode(f)
	if err != nil {
		return err
	}
	if _, err := s.verifyPath(path, ino, s.ownerOK(root)); err != nil {
		return err
	}
	return s.verifyNS(f)
}

// shimAction returns the shim's action, its first positional argument, with the flag syntax of
// Go's flag package, which containerd's arguments follow ("" if there is none).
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

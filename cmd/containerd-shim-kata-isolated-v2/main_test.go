// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/infra/kataconf"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// TestMain lets the test binary be the shim, with $TEST_REAL_SHIM as Kata's.
func TestMain(m *testing.M) {
	if real := os.Getenv("TEST_REAL_SHIM"); real != "" {
		s := newShim()
		s.real, s.parseRoot = real, onlyRoot(os.Getenv("TEST_NETNS_ROOT"))
		s.verifyPath = acceptPath
		s.verifyNS = func(*os.File) error { return nil }
		s.execInNS = func(_ *os.File, argv []string) error { return s.exec(argv) }
		if err := s.run(os.Args[1:]); err != nil {
			_, _ = os.Stderr.WriteString(err.Error())
		}
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// onlyRoot accepts one netns root, in place of the fixed ones a test cannot create.
func onlyRoot(root string) func(string) (vsockproof.IsolatedRoot, error) {
	return func(dir string) (vsockproof.IsolatedRoot, error) {
		if dir != root {
			return vsockproof.IsolatedRoot{}, vsockproof.ErrRefused
		}
		return vsockproof.IsolatedRoot{Dir: dir}, nil
	}
}

func acceptPath(p string, _ uint64, _ func(uint32) error) (string, error) { return p, nil }

var startArgs = []string{"-namespace", "nexus", "-address", "/a.sock", "-publish-binary", "/usr/bin/containerd", "-id", "nexus-iso-g-1", "start"}

func deleteArgs() []string { return append(slices.Clone(startArgs[:len(startArgs)-1]), "delete") }

// env is a sandbox bundle with a valid configuration, and a shim that records what it execs.
type env struct {
	t        *testing.T
	s        shim
	conf, ns string
	root     string   // the accepted netns root
	execs    []string // "host" or the path of the namespace file joined
	argv     []string
	confSet  bool // KATA_CONF_FILE was in the environment of the last exec
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{t: t, conf: filepath.Join(dir, "configuration.toml"), ns: filepath.Join(dir, "netns", "g-1")}
	e.root = filepath.Dir(e.ns)
	t.Setenv(kataconf.PathEnv, "/from/containerd.toml")
	e.write(e.conf, "[hypervisor.qemu]\npath = \"/q\"\n")
	e.write(e.ns, "")
	record := func(where string, argv []string) error {
		e.execs, e.argv = append(e.execs, where), argv
		_, e.confSet = os.LookupEnv(kataconf.PathEnv)
		return nil
	}
	e.s = shim{
		real: "/real/shim", bundle: filepath.Join(dir, "bundle"), parseRoot: onlyRoot(e.root),
		inGroup:    func(uint32) (bool, error) { return false, nil },
		verifyPath: acceptPath,
		verifyNS:   func(*os.File) error { return nil },
		exec:       func(argv []string) error { return record("host", argv) },
		execInNS:   func(f *os.File, argv []string) error { return record(f.Name(), argv) },
	}
	e.bundle(e.ns, e.conf)
	return e
}

func (e *env) write(path, content string) {
	e.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) bundle(ns, conf string) {
	e.t.Helper()
	spec := specs.Spec{Linux: &specs.Linux{Namespaces: []specs.LinuxNamespace{{Type: specs.PIDNamespace}, {Type: specs.NetworkNamespace, Path: ns}}}}
	if conf != "" {
		spec.Annotations = map[string]string{kataconf.PathAnnotation: conf}
	}
	b, err := json.Marshal(spec)
	if err != nil {
		e.t.Fatal(err)
	}
	e.write(filepath.Join(e.s.bundle, "config.json"), string(b))
}

func (e *env) refused(args []string) error {
	e.t.Helper()
	err := e.s.run(args)
	if err == nil || len(e.execs) != 0 {
		e.t.Fatalf("not refused: %v, execs %v", err, e.execs)
	}
	return err
}

// execed checks that args exec the Kata shim once, without KATA_CONF_FILE (which containerd's
// environment has here): Kata 4.5.0 refuses the isolated configuration there.
func (e *env) execed(args []string, where string) {
	e.t.Helper()
	if err := e.s.run(args); err != nil {
		e.t.Fatal(err)
	}
	if !slices.Equal(e.execs, []string{where}) || !slices.Equal(e.argv, append([]string{"/real/shim"}, args...)) || e.confSet {
		e.t.Fatalf("execs %v, argv %v, %s set: %v", e.execs, e.argv, kataconf.PathEnv, e.confSet)
	}
}

func TestStartJoinsTheBundlesNetNS(t *testing.T) {
	e := newEnv(t)
	e.execed(startArgs, e.ns)
}

func TestInfoNeedsNoBundle(t *testing.T) {
	for _, a := range []string{"-info", "-v", "--version"} {
		e := newEnv(t)
		e.s.bundle = t.TempDir()
		e.execed([]string{a}, "host")
	}
	e := newEnv(t)
	e.s.bundle = t.TempDir()
	e.refused([]string{"-info", "start"}) // an action is never an information query
	e.refused(nil)
	e.refused([]string{"serve"})
}

func TestStartRefusesNetNSPaths(t *testing.T) {
	for name, path := range map[string]func(e *env) string{
		"none":       func(*env) string { return "" },
		"host":       func(*env) string { return "/proc/1/ns/net" },
		"own":        func(*env) string { return "/proc/self/ns/net" },
		"elsewhere":  func(e *env) string { return filepath.Join(e.t.TempDir(), "g-1") },
		"escape":     func(e *env) string { return e.root + "/../netns/g-1" },
		"the root":   func(e *env) string { return e.root },
		"nested":     func(e *env) string { return e.root + "/sub/g-1" },
		"relative":   func(*env) string { return "g-1" },
		"dot-dot":    func(e *env) string { return e.root + "/.." },
		"bad name":   func(e *env) string { return e.root + "/G_1" },
		"missing":    func(e *env) string { return e.root + "/g-2" },
		"symlink to": func(e *env) string { return e.symlink("/proc/self/ns/net") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.bundle(path(e), e.conf)
			e.refused(startArgs)
		})
	}
}

func (e *env) symlink(to string) string {
	e.t.Helper()
	p := filepath.Join(e.root, "g-link")
	if err := os.Symlink(to, p); err != nil {
		e.t.Fatal(err)
	}
	return p
}

// The production verifiers are the ones in use, and they refuse a file that is no namespace and
// the namespace this process is in.
func TestProductionVerifiers(t *testing.T) {
	e := newEnv(t)
	p := newShim()
	if p.real != kataShim || p.bundle != "." {
		t.Fatalf("production shim: %+v", p)
	}
	for dir, ok := range map[string]bool{
		"/run/nexus/netns/isolated": true, "/run/user/1000/nexus/netns/isolated": true,
		e.root: false, "/run/nexus/netns": false, "/run/user/1000/nexus/netns": false, "/run/user/x/nexus/netns/isolated": false,
		"/tmp/nexus-netns-1000/isolated": false,
	} {
		if _, err := p.parseRoot(dir); (err == nil) != ok {
			t.Errorf("production root %s: %v", dir, err)
		}
	}
	e.s.verifyPath, e.s.verifyNS = p.verifyPath, p.verifyNS
	if err := e.refused(startArgs); !errors.Is(err, vsockproof.ErrRefused) {
		t.Fatalf("a regular file: %v", err)
	}
	own, err := os.Open("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = own.Close() }()
	if err := p.verifyNS(own); err == nil {
		t.Fatal("the current namespace passed as an isolated child")
	}
}

func TestStartRefusesUnverifiedNetNS(t *testing.T) {
	bad := errors.New("not isolated")
	e := newEnv(t)
	e.s.verifyNS = func(*os.File) error { return bad }
	for _, args := range [][]string{startArgs, deleteArgs()} {
		if err := e.refused(args); !errors.Is(err, bad) {
			t.Fatal(err)
		}
	}
	e = newEnv(t)
	e.s.verifyPath = func(string, uint64, func(uint32) error) (string, error) { return "", bad }
	if err := e.refused(startArgs); !errors.Is(err, bad) {
		t.Fatal(err)
	}
}

// Without an explicit QEMU-only configuration nothing starts, even when containerd's environment
// names one: Kata's own default files are never used.
func TestStartRequiresExplicitQEMUConfig(t *testing.T) {
	for name, setup := range map[string]func(e *env){
		"unset":            func(e *env) { e.bundle(e.ns, "") },
		"relative":         func(e *env) { e.bundle(e.ns, "configuration.toml") },
		"missing":          func(e *env) { e.bundle(e.ns, e.conf+".gone") },
		"empty":            func(e *env) { e.write(e.conf, "") },
		"firecracker":      func(e *env) { e.write(e.conf, "[hypervisor.firecracker]\n") },
		"multi-hypervisor": func(e *env) { e.write(e.conf, "[hypervisor.qemu]\n[hypervisor.clh]\n") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			setup(e)
			if err := e.refused(startArgs); !errors.Is(err, kataconf.ErrRefused) {
				t.Fatal(err)
			}
		})
	}
}

func TestStartRefusesBadBundle(t *testing.T) {
	e := newEnv(t)
	e.write(filepath.Join(e.s.bundle, "config.json"), "{")
	e.refused(startArgs)
	e.write(filepath.Join(e.s.bundle, "config.json"),
		`{"linux":{"namespaces":[{"type":"network","path":"/a"},{"type":"network","path":"`+e.ns+`"}]}}`)
	e.refused(startArgs)
	if err := os.Remove(filepath.Join(e.s.bundle, "config.json")); err != nil {
		t.Fatal(err)
	}
	e.refused(startArgs)
}

// delete cleans up what is left, but not for a sandbox without the explicit configuration.
func TestDeleteAfterCleanup(t *testing.T) {
	newEnv(t).execedDelete(func(e *env) {}, func(e *env) string { return e.ns })
	newEnv(t).execedDelete(func(e *env) { _ = os.Remove(e.ns) }, func(*env) string { return "host" })
	newEnv(t).execedDelete(func(e *env) { _ = os.Remove(e.conf) }, func(e *env) string { return e.ns })
	newEnv(t).execedDelete(func(e *env) { _ = os.RemoveAll(e.s.bundle) }, func(*env) string { return "host" })
	e := newEnv(t)
	e.bundle(e.ns, "")
	e.refused(deleteArgs())
	e.bundle("/proc/1/ns/net", e.conf)
	e.refused(deleteArgs())
}

func (e *env) execedDelete(setup func(*env), where func(*env) string) {
	e.t.Helper()
	setup(e)
	e.execed(deleteArgs(), where(e))
}

// The Kata shim takes the wrapper's place: containerd talks to it with nothing in between.
func TestRelay(t *testing.T) {
	e := newEnv(t)
	real := filepath.Join(t.TempDir(), "kata-shim")
	script := "#!/bin/sh\necho \"$@\"\necho \"conf=${KATA_CONF_FILE-unset}\"\ncat\necho oops >&2\nexit 7\n"
	if err := os.WriteFile(real, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(dir string, args ...string) (stdout, stderr string, code int) {
		cmd := exec.Command(self, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "TEST_REAL_SHIM="+real, "TEST_NETNS_ROOT="+e.root)
		cmd.Stdin = strings.NewReader("runtime options")
		var o, r bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &r
		var ee *exec.ExitError
		if err := cmd.Run(); err != nil && !errors.As(err, &ee) {
			t.Fatal(err)
		}
		return o.String(), r.String(), cmd.ProcessState.ExitCode()
	}
	out, stderr, code := run(e.s.bundle, startArgs...)
	if want := strings.Join(startArgs, " ") + "\nconf=unset\nruntime options"; out != want || stderr != "oops\n" || code != 7 {
		t.Fatalf("stdout %q, want %q; stderr %q, exit %d", out, want, stderr, code)
	}
	if out, stderr, code := run(t.TempDir(), startArgs...); out != "" || stderr == "" || code != 1 {
		t.Fatalf("without a bundle: stdout %q, stderr %q, exit %d", out, stderr, code)
	}
}

// The directory of a namespace belongs to root or to a member of group nexus; one in a user's
// runtime directory to that user.
func TestNetNSRootOwner(t *testing.T) {
	const member, other = 1000, 1001
	s := shim{inGroup: func(uid uint32) (bool, error) {
		if uid == 9 {
			return false, errors.New("no such user")
		}
		return uid == member || uid == 1002, nil
	}}
	system := vsockproof.IsolatedRoot{Dir: vsockproof.IsolatedNetNSRoot}
	personal := vsockproof.IsolatedRoot{Dir: vsockproof.UserIsolatedNetNSRoot(member), UID: member, PerUser: true}
	for _, c := range []struct {
		root vsockproof.IsolatedRoot
		uid  uint32
		ok   bool
	}{
		{system, 0, true}, {system, member, true}, {system, other, false}, {system, 9, false},
		{personal, 0, true}, {personal, member, true}, {personal, other, false}, {personal, 1002, false},
		{vsockproof.IsolatedRoot{Dir: vsockproof.UserIsolatedNetNSRoot(other), UID: other, PerUser: true}, other, false},
	} {
		if err := s.ownerOK(c.root)(c.uid); (err == nil) != c.ok {
			t.Errorf("%s owned by %d: %v", c.root.Dir, c.uid, err)
		}
	}
}

// The shim hands the owner policy to the path verifier and refuses what it refuses.
func TestStartEnforcesNetNSOwner(t *testing.T) {
	for _, inGroup := range []bool{true, false} {
		e := newEnv(t)
		e.s.inGroup = func(uid uint32) (bool, error) { return inGroup && uid == 4242, nil }
		e.s.verifyPath = func(p string, _ uint64, ownerOK func(uint32) error) (string, error) { return p, ownerOK(4242) }
		if inGroup {
			e.execed(startArgs, e.ns)
		} else {
			e.refused(startArgs)
		}
	}
}

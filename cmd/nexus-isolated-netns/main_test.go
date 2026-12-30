// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// testHelper works in a root of its own. Its namespaces are plain files: a test cannot mount.
func testHelper(t *testing.T) helper {
	t.Helper()
	base := t.TempDir()
	hr, err := helperroots.LoadWith(helperroots.Options{Kind: helperroots.NetNS, AllowlistPath: filepath.Join(base, "none"),
		AllowlistOwner: uint32(os.Getuid()), UID: uint32(os.Getuid()), Getenv: func(string) string { return "" }, System: []string{base}})
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "isolated")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	h := newHelper(vsockproof.Roots{NetNS: root, Confine: hr, OwnerOnly: true})
	h.control = func() (*os.File, error) { t.Error("control socket used"); return nil, errors.New("unused") }
	h.listen = func(*os.File, uint32) (*os.File, error) { t.Error("listener bound"); return nil, errors.New("unused") }
	return h
}

func TestCheckRoot(t *testing.T) {
	listed := []string{"/srv/nexus/netns"}
	for dir, ok := range map[string]bool{
		vsockproof.IsolatedNetNSRoot: true, vsockproof.UserIsolatedNetNSRoot(1000): true, "/srv/nexus/netns": true,
		vsockproof.UserIsolatedNetNSRoot(1001): false, "/run/nexus/netns": false, "/tmp/x": false, "/proc/1/ns": false,
		"/run/nexus/netns/isolated/..": false,
	} {
		if err := checkRoot(dir, listed, 1000); (err == nil) != ok {
			t.Errorf("%s: %v", dir, err)
		}
	}
}

func TestParse(t *testing.T) {
	h, args, err := parse([]string{"list"})
	if err != nil || h.roots.NetNS != vsockproof.IsolatedNetNSRoot || !h.roots.OwnerOnly || !slices.Equal(args, []string{"list"}) {
		t.Fatalf("%+v %v %v", h.roots, args, err)
	}
	for _, argv := range [][]string{{"-root", "/tmp", "list"}, {"-root", t.TempDir(), "create", "g-1"}, {"-pid", "1", "list"}, {"-root"}} {
		if _, _, err := parse(argv); err == nil {
			t.Errorf("%q accepted", argv)
		}
	}
}

func TestRefusals(t *testing.T) {
	h := testHelper(t)
	if err := os.WriteFile(filepath.Join(h.roots.NetNS, "plain"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc/self/ns/net", filepath.Join(h.roots.NetNS, "link")); err != nil {
		t.Fatal(err)
	}
	h.bindGate = func(string) (string, error) { t.Error("mounted a gate"); return "", errors.New("unused") }
	h.newChild = func(string) (*vsockproof.Child, error) {
		t.Error("built a namespace")
		return nil, errors.New("unused")
	}
	cases := [][]string{nil, {"exec", "g-1"}, {"build-in-userns"}, {"list", "g-1"}, {"create"}, {"create", "g-1", "/x"}, {"gate"}, {"gate", "g-1", "/bin/sh"}, {"listen", "g-1"}, {"inspect"},
		{"inspect", "stale"}, {"inspect", "plain"}, {"inspect", "link"}, {"teardown", "link"}}
	for _, gen := range []string{"", ".", "..", "../x", "/proc/1/ns/net", "a/b", "G", "g_1", "1/ns/net"} {
		for _, op := range []string{"create", "gate", "teardown", "inspect"} {
			cases = append(cases, []string{op, gen})
		}
		cases = append(cases, []string{"listen", gen, "1025"})
	}
	for _, port := range []string{"0", "1", "1023", "1024", "4294967295", "4294967296", "-1", "x", "", "1025 "} {
		cases = append(cases, []string{"listen", "plain", port})
	}
	for _, args := range cases {
		var out bytes.Buffer
		if err := h.run(args, &out); err == nil || out.Len() != 0 {
			t.Errorf("%q: %v, output %q", args, err, out.String())
		}
	}
	for _, name := range []string{"plain", "link"} {
		if _, err := os.Lstat(filepath.Join(h.roots.NetNS, name)); err != nil {
			t.Errorf("a refused operation removed %s", name)
		}
	}
}

func TestListAndTeardown(t *testing.T) {
	h := testHelper(t)
	for _, g := range []string{"g-1", "g-2"} {
		if err := os.WriteFile(filepath.Join(h.roots.NetNS, g), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list := func() []string {
		var out bytes.Buffer
		var l isolatedproto.List
		if err := errors.Join(h.run([]string{"list"}, &out), isolatedproto.Decode(&out, &l)); err != nil {
			t.Fatal(err)
		}
		slices.Sort(l.Generations)
		return l.Generations
	}
	if got := list(); !slices.Equal(got, []string{"g-1", "g-2"}) {
		t.Fatal(got)
	}
	for range 2 { // idempotent
		if err := h.run([]string{"teardown", "g-1"}, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	if got := list(); !slices.Equal(got, []string{"g-2"}) {
		t.Fatal(got)
	}
}

// The gate the helper mounts is its own: this test binary has none next to it.
func TestGate(t *testing.T) {
	h := testHelper(t)
	var out bytes.Buffer
	if err := h.run([]string{"gate", "g-1"}, &out); !errors.Is(err, os.ErrNotExist) || out.Len() != 0 {
		t.Fatalf("%v, output %q", err, out.String())
	}
	if ents, err := os.ReadDir(h.roots.NetNS); err != nil || len(ents) != 0 {
		t.Fatalf("left %v, %v", ents, err)
	}
	h.bindGate = func(gen string) (string, error) { return h.roots.GatePath(gen) }
	var m isolatedproto.GateMount
	if err := errors.Join(h.run([]string{"gate", "g-1"}, &out), isolatedproto.Decode(&out, &m)); err != nil {
		t.Fatal(err)
	}
	if want := (isolatedproto.GateMount{Generation: "g-1", Path: h.roots.NetNS + "/g-1.gate/nexus-isolated-gate"}); m != want {
		t.Fatalf("%+v, want %+v", m, want)
	}
	// A generation left with only its gate is listed and torn down.
	if err := errors.Join(os.Mkdir(filepath.Dir(m.Path), 0o700), os.WriteFile(m.Path, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if gens, err := h.roots.Orphans(nil); err != nil || !slices.Equal(gens, []string{"g-1"}) {
		t.Fatal(gens, err)
	}
	if err := h.run([]string{"teardown", "g-1"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if ents, err := os.ReadDir(h.roots.NetNS); err != nil || len(ents) != 0 {
		t.Fatalf("left %v, %v", ents, err)
	}
}

func TestCreateFailureLeavesNothing(t *testing.T) {
	h := testHelper(t)
	h.newChild = func(gen string) (*vsockproof.Child, error) { return nil, errors.New("no namespace " + gen) }
	var out bytes.Buffer
	if err := h.run([]string{"create", "g-1"}, &out); err == nil || out.Len() != 0 {
		t.Fatalf("%v, output %q", err, out.String())
	}
	if ents, err := os.ReadDir(h.roots.NetNS); err != nil || len(ents) != 0 {
		t.Fatalf("left %v, %v", ents, err)
	}
}

// listen refuses the caller's own namespace and an unverified one, and otherwise sends exactly
// one listener whose inode it names.
func TestListen(t *testing.T) {
	h := testHelper(t)
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	daemon := os.NewFile(uintptr(fds[0]), "daemon")
	defer func() { _ = daemon.Close() }()
	theirs := os.NewFile(uintptr(fds[1]), "helper")
	defer func() { _ = theirs.Close() }()
	h.control = func() (*os.File, error) {
		fd, err := unix.FcntlInt(theirs.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		return os.NewFile(uintptr(fd), "helper"), err
	}
	args := []string{"listen", "g-1", "1025"}

	h.open = func(string) (*os.File, error) { return os.Open("/proc/self/ns/net") }
	if err := h.run(args, io.Discard); !errors.Is(err, vsockproof.ErrRefused) {
		t.Fatalf("listened in the host namespace: %v", err)
	}
	h.open = func(gen string) (*os.File, error) { return os.Open(os.DevNull) }
	bad := errors.New("not isolated")
	h.verifyNS = func(*os.File) error { return bad }
	if err := h.run(args, io.Discard); !errors.Is(err, bad) {
		t.Fatal(err)
	}
	h.verifyNS = func(*os.File) error { return nil }
	h.listen = func(_ *os.File, port uint32) (*os.File, error) {
		if port != 1025 {
			t.Errorf("port %d", port)
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		defer func() { _ = ln.Close() }()
		return ln.(*net.TCPListener).File()
	}
	if err := h.run(args, io.Discard); err != nil {
		t.Fatal(err)
	}
	b, files, err := vsockproof.RecvFDs(daemon, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = files[0].Close() }()
	var msg isolatedproto.Listener
	ino, ierr := vsockproof.SocketInode(files[0])
	if err := errors.Join(ierr, isolatedproto.Decode(bytes.NewReader(b), &msg)); err != nil {
		t.Fatal(err)
	}
	if msg.Generation != "g-1" || msg.Port != 1025 || msg.Inode != ino || msg.NSInode == 0 {
		t.Fatalf("%+v, socket inode %s", msg, strconv.FormatUint(ino, 10))
	}
}

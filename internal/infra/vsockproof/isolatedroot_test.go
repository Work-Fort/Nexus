// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestParseIsolatedRoot(t *testing.T) {
	listed := []string{"/srv/nexus/netns"}
	for dir, want := range map[string]IsolatedRoot{
		"/run/nexus/netns/isolated":         {Dir: "/run/nexus/netns/isolated"},
		"/run/user/42/nexus/netns/isolated": {Dir: "/run/user/42/nexus/netns/isolated", UID: 42, PerUser: true},
		"/srv/nexus/netns":                  {Dir: "/srv/nexus/netns"},
		"/srv/nexus/netns/isolated":         {Dir: "/srv/nexus/netns/isolated"},
	} {
		if got, err := ParseIsolatedRoot(dir, listed); err != nil || got != want {
			t.Errorf("%s: %+v, %v", dir, got, err)
		}
	}
	for _, dir := range []string{"", "/", "run/nexus/netns/isolated", "/run/nexus/netns", "/run/nexus/netns/vsockproof",
		"/run/nexus/netns/isolated/", "/run/nexus/netns/isolated/../isolated", "/run/nexus/netns/isolated/x",
		"/run/user/42/nexus/netns", "/run/user/042/nexus/netns/isolated", "/run/user/-1/nexus/netns/isolated",
		"/run/user/4294967296/nexus/netns/isolated", "/run/user/42/x/nexus/netns/isolated", "/srv/nexus/netns/other",
		"/srv/nexus", "/tmp/nexus-netns-42/isolated", "/proc/1/ns"} {
		if got, err := ParseIsolatedRoot(dir, listed); !errors.Is(err, ErrRefused) {
			t.Errorf("%q accepted: %+v, %v", dir, got, err)
		}
	}
}

// The setcap helper's root must be the caller's own and closed to everyone else, for every
// operation.
func TestOwnerOnlyRoot(t *testing.T) {
	r, _ := confinedRoots(t)
	r.OwnerOnly = true
	p, err := r.NSPath("gen-1")
	if err != nil {
		t.Fatal(err)
	}
	fd, _, err := r.createMountPoint(p)
	if err != nil {
		t.Fatal(err)
	}
	closeFd(fd)
	for _, mode := range []os.FileMode{0o710, 0o701, 0o750, 0o777} {
		if err := os.Chmod(r.NetNS, mode); err != nil {
			t.Fatal(err)
		}
		_, lerr := r.Orphans(nil)
		_, oerr := r.OpenGeneration("gen-1")
		_, _, cerr := r.createMountPoint(filepath.Join(r.NetNS, "gen-2"))
		for op, err := range map[string]error{"list": lerr, "open": oerr, "create": cerr, "teardown": r.Teardown("gen-1")} {
			if !errors.Is(err, ErrRefused) {
				t.Errorf("%s in a root of mode %#o: %v", op, mode, err)
			}
		}
	}
	if _, err := os.Lstat(p); err != nil {
		t.Fatal("removed from a refused root", err)
	}
	if err := os.Chmod(r.NetNS, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.Teardown("gen-1"); err != nil {
		t.Fatal(err)
	}
}

func TestOpenGenerationRefusals(t *testing.T) {
	r, base := confinedRoots(t)
	if err := os.Mkdir(r.NetNS, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.NetNS, "plain"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, to := range map[string]string{"link": "/proc/self/ns/net", "link-out": base} {
		if err := os.Symlink(to, filepath.Join(r.NetNS, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, gen := range []string{"", ".", "..", "../vsockproof/plain", "/proc/self/ns/net", "a/b", "A", "stale", "plain", "link", "link-out"} {
		if f, err := r.OpenGeneration(gen); err == nil {
			_ = f.Close()
			t.Errorf("opened %q", gen)
		}
	}
	// Teardown removes its own plain mount points only.
	for _, gen := range []string{"link", "link-out", ".."} {
		if err := r.Teardown(gen); err == nil {
			t.Errorf("tore down %q", gen)
		}
	}
	if fi, err := os.Lstat(filepath.Join(r.NetNS, "link")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink removed", err)
	}
}

func TestVerifyNetNSPathOwned(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ns")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "g-1")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	var sfs unix.Statfs_t
	if err := errors.Join(unix.Stat(p, &st), unix.Statfs(p, &sfs)); err != nil {
		t.Fatal(err)
	}
	var asked []uint32
	accept := func(uid uint32) error { asked = append(asked, uid); return nil }
	if _, err := checkNetNSPath(p, st.Ino, int64(sfs.Type), accept); err != nil || len(asked) != 1 || asked[0] != uint32(os.Getuid()) {
		t.Fatalf("asked about %v: %v", asked, err)
	}
	if _, err := VerifyNetNSPathOwned(p, st.Ino, accept); !errors.Is(err, ErrRefused) {
		t.Errorf("a plain file accepted: %v", err)
	}
	refuse := func(uint32) error { return errors.New("not a member") }
	if _, err := checkNetNSPath(p, st.Ino, int64(sfs.Type), refuse); !errors.Is(err, ErrRefused) {
		t.Errorf("owner accepted: %v", err)
	}
	for _, mode := range []os.FileMode{0o710, 0o701, 0o770} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := checkNetNSPath(p, st.Ino, int64(sfs.Type), accept); !errors.Is(err, ErrRefused) {
			t.Errorf("mode %#o accepted: %v", mode, err)
		}
	}
}

const buildTestOp = "vsockproof-test-build"

// The test binary is also the child half of BuildInUserNS. It sends its new namespace as is:
// the vsock sysctls need a kernel that has them.
func init() {
	if len(os.Args) != 3 || os.Args[1] != buildTestOp {
		return
	}
	err := serveBuild(func() (*os.File, error) {
		if os.Args[2] == "fail" {
			return nil, errors.New("no namespace today")
		}
		return os.Open("/proc/self/ns/net")
	})
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error())
		os.Exit(1)
	}
	os.Exit(0)
}

func TestBuildInUserNS(t *testing.T) {
	probe := exec.Command("/proc/self/exe", "-test.run=^$")
	probe.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNET}
	available := probe.Run() == nil
	ns, err := BuildInUserNS(buildTestOp, "ok")
	if !available {
		if err == nil {
			t.Fatal("built a namespace on a host without unprivileged user namespaces")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close() }()
	var own unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &own); err != nil {
		t.Fatal(err)
	}
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(int(ns.Fd()), &sfs); err != nil || int64(sfs.Type) != unix.NSFS_MAGIC {
		t.Fatalf("not a namespace: %#x %v", sfs.Type, err)
	}
	if ino, err := SocketInode(ns); err != nil || ino == own.Ino {
		t.Fatalf("got the caller's own namespace: %d %v", ino, err)
	}
	if _, err := BuildInUserNS(buildTestOp, "fail"); err == nil || !strings.Contains(err.Error(), "no namespace today") {
		t.Fatalf("failed build: %v", err)
	}
}

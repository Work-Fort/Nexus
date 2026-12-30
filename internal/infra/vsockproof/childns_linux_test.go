// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

func ident(ino uint64) netNSIdent {
	return netNSIdent{net: nsID{4, ino}, owner: nsID{4, initUserNSIno}}
}

// fakeKernel gives the host, P and C the identities ns and records every step.
type fakeKernel struct {
	ns    [3]netNSIdent
	at    int
	steps []string
	fail  string // the step that fails
	host  HostSnapshot
	drift string // the step during which a host sysctl changes
}

var errInjected = errors.New("injected")

func newFakeKernel() *fakeKernel {
	return &fakeKernel{ns: [3]netNSIdent{ident(1), ident(2), ident(3)}, host: HostSnapshot{NSMode: "global", ChildNSMode: "global", G2HFallback: "1"}}
}

func (f *fakeKernel) step(s string) error {
	f.steps = append(f.steps, s)
	if s == f.drift {
		f.host.G2HFallback = "0"
	}
	if s == f.fail {
		return errInjected
	}
	return nil
}

func (f *fakeKernel) kernel() childKernel {
	names := [3]string{"host", "P", "C"}
	return childKernel{
		userNS:    initUserNSIno,
		preflight: func() error { return nil },
		snapshot:  func() (HostSnapshot, error) { return f.host, f.step("snapshot") },
		identify:  func() (netNSIdent, error) { return f.ns[f.at], f.step("identify " + names[f.at]) },
		unshare:   func() error { f.at++; return f.step("unshare " + names[f.at]) },
		write:     func(n, v string) error { return f.step("write " + names[f.at] + " " + n + "=" + v) },
		verify:    func() error { return f.step("verify " + names[f.at]) },
		bind:      func(string) error { return f.step("bind " + names[f.at]) },
	}
}

var childSteps = []string{"identify host", "snapshot",
	"unshare P", "identify P", "write P child_ns_mode=local",
	"unshare C", "identify C", "write C g2h_fallback=0", "verify C", "bind C", "snapshot"}

func mountPoints(t *testing.T, r Roots) int {
	t.Helper()
	ents, err := os.ReadDir(r.NetNS)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return len(ents)
}

func TestCreateLocalChildSteps(t *testing.T) {
	r, _ := confinedRoots(t)
	f := newFakeKernel()
	c, err := createLocalChild(r, "g-1", CreateOptions{}, f.kernel())
	if err != nil || !slices.Equal(f.steps, childSteps) || c.Host != f.host {
		t.Fatalf("%q, %v", f.steps, err)
	}
	if err := c.Close(); err != nil || mountPoints(t, r) != 0 {
		t.Fatal("mount point left", err)
	}
}

// Whatever step fails, the host sysctls are compared again, a change is reported with the
// failure, and no mount point stays.
func TestCreateLocalChildFailures(t *testing.T) {
	for _, step := range childSteps[2 : len(childSteps)-1] {
		for _, drift := range []bool{false, true} {
			r, _ := confinedRoots(t)
			f := newFakeKernel()
			f.fail = step
			if drift {
				f.drift = step
			}
			_, err := createLocalChild(r, "g-1", CreateOptions{}, f.kernel())
			if !errors.Is(err, errInjected) || strings.Contains(fmt.Sprint(err), "sysctls changed") != drift {
				t.Errorf("%s failed, host changed %t: %v", step, drift, err)
			}
			if i := slices.Index(childSteps, step); !slices.Equal(f.steps, append(slices.Clone(childSteps[:i+1]), "snapshot")) {
				t.Errorf("%s failed: steps %q", step, f.steps)
			}
			if mountPoints(t, r) != 0 {
				t.Errorf("%s failed: mount point left", step)
			}
		}
	}
	// A change during a build that succeeds refuses as well.
	r, _ := confinedRoots(t)
	f := newFakeKernel()
	f.drift = "bind C"
	if _, err := createLocalChild(r, "g-1", CreateOptions{}, f.kernel()); err == nil || mountPoints(t, r) != 0 {
		t.Errorf("host sysctl change accepted: %v", err)
	}
}

// No sysctl is written in a namespace of the wrong owner, or in one that is not new.
func TestCreateLocalChildIdentity(t *testing.T) {
	foreign := func(ino uint64) netNSIdent {
		return netNSIdent{net: nsID{4, ino}, owner: nsID{4, 4026532999}}
	}
	for name, c := range map[string]struct {
		ns     [3]netNSIdent
		writes int
	}{
		"host of another user namespace": {[3]netNSIdent{foreign(1), ident(2), ident(3)}, 0},
		"P of another user namespace":    {[3]netNSIdent{ident(1), foreign(2), ident(3)}, 0},
		"C of another user namespace":    {[3]netNSIdent{ident(1), ident(2), foreign(3)}, 1},
		"P is the host":                  {[3]netNSIdent{ident(1), ident(1), ident(3)}, 0},
		"C is the host":                  {[3]netNSIdent{ident(1), ident(2), ident(1)}, 1},
		"C is P":                         {[3]netNSIdent{ident(1), ident(2), ident(2)}, 1},
		"P unknown":                      {[3]netNSIdent{ident(1), {}, ident(3)}, 0},
	} {
		r, _ := confinedRoots(t)
		f := newFakeKernel()
		f.ns = c.ns
		_, err := createLocalChild(r, "g-1", CreateOptions{}, f.kernel())
		writes := 0
		for _, s := range f.steps {
			if strings.HasPrefix(s, "write") {
				writes++
			}
		}
		if !errors.Is(err, ErrRefused) || writes != c.writes || mountPoints(t, r) != 0 {
			t.Errorf("%s: %v, steps %q", name, err, f.steps)
		}
	}
}

func TestIdentifyNetNS(t *testing.T) {
	id, err := identifyThreadNetNS()
	if err != nil {
		t.Fatal(err)
	}
	var own, user unix.Stat_t
	if err := errors.Join(unix.Stat("/proc/self/ns/net", &own), unix.Stat("/proc/self/ns/user", &user)); err != nil {
		t.Fatal(err)
	}
	if id.net.ino != own.Ino || id.owner.ino == 0 {
		t.Fatalf("%+v, want net %d owned by a user namespace", id, own.Ino)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	if _, err := identifyNetNS(null); !errors.Is(err, ErrRefused) {
		t.Errorf("a plain file identified: %v", err)
	}
}

// userNSOp makes this test binary the process below, root of a user namespace of its own.
const userNSOp = "vsockproof-test-userns"

func init() {
	if len(os.Args) != 3 || os.Args[1] != userNSOp {
		return
	}
	if err := inUserNS(os.Args[2]); err != nil {
		_, _ = os.Stderr.WriteString(err.Error())
		os.Exit(1)
	}
	os.Exit(0)
}

// loMTU and setLoMTU act on the calling thread's network namespace.
func loMTU() (int, error) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return 0, err
	}
	return lo.MTU, nil
}

func setLoMTU(mtu uint32) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	ifr.SetUint32(mtu)
	return unix.IoctlIfreq(fd, unix.SIOCSIFMTU, ifr)
}

// inUserNS has the test user's uid and every capability in its own user namespace: the
// strongest unprivileged peer of a daemon. Its inherited network namespace plays the host.
func inUserNS(base string) error {
	hostNS := os.NewFile(3, "host-netns")
	if err := InNetNS(hostNS, func() error { return nil }); !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("entered a namespace of the initial user namespace: %v", err)
	}
	if _, err := identifyNetNS(hostNS); !errors.Is(err, ErrRefused) {
		return fmt.Errorf("identified a namespace owned outside its user namespace: %v", err)
	}
	own, err := identifyThreadNetNS()
	if err != nil {
		return err
	}
	if err := verifyOwner("own", own, initUserNSIno); !errors.Is(err, ErrRefused) {
		return fmt.Errorf("a namespace of this user namespace accepted: %v", err)
	}
	hr, err := helperroots.LoadWith(helperroots.Options{Kind: helperroots.NetNS, AllowlistPath: filepath.Join(base, "none"),
		Getenv: func(string) string { return "" }, System: []string{base}})
	if err != nil {
		return err
	}
	roots := Roots{NetNS: filepath.Join(base, "isolated"), Confine: hr}

	// The real sequence. Loopback's MTU stands in for the vsock sysctls, which this kernel may
	// lack: each network namespace has its own, and writing it needs the same capability.
	k := hostKernel()
	k.preflight = func() error { return nil }
	k.snapshot = func() (HostSnapshot, error) {
		mtu, err := loMTU()
		return HostSnapshot{NSMode: strconv.Itoa(mtu)}, err
	}
	values := map[string]uint32{SysctlChildNSMode: 1111, SysctlG2HFallback: 2222}
	var written []netNSIdent
	k.write = func(name, _ string) error {
		id, err := identifyThreadNetNS()
		written = append(written, id)
		return errors.Join(err, setLoMTU(values[name]))
	}
	var verr error
	k.verify = func() error { return errors.Join(verr, VerifyNoUplinks("/proc/thread-self")) }
	if _, err := createLocalChild(roots, "g-1", CreateOptions{}, k); !errors.Is(err, ErrRefused) || len(written) != 0 {
		return fmt.Errorf("built C in a user namespace that is not the initial one: %v", err)
	}
	k.userNS = own.owner.ino

	before, err := k.snapshot()
	if err != nil {
		return err
	}
	unchanged := func() error {
		after, err := k.snapshot()
		return errors.Join(err, VerifyHostUnchanged(before, after))
	}
	verr = errInjected
	if _, err := createLocalChild(roots, "g-1", CreateOptions{}, k); !errors.Is(err, errInjected) || len(written) != 2 {
		return fmt.Errorf("injected failure: %v, %d writes", err, len(written))
	}
	if err := unchanged(); err != nil {
		return err
	}
	verr, written = nil, nil
	c, err := createLocalChild(roots, "g-1", CreateOptions{}, k)
	if err != nil {
		return err
	}
	if err := unchanged(); err != nil {
		return err
	}
	mounted, err := roots.OpenGeneration("g-1")
	if err != nil {
		return err
	}
	id, err := identifyNetNS(mounted)
	if err != nil {
		return err
	}
	if len(written) != 2 || written[0].net == own.net || written[1].net == own.net || written[0].net == written[1].net || written[1] != id {
		return fmt.Errorf("host %+v, written in %+v, mounted %+v", own, written, id)
	}
	if err := InNetNS(mounted, func() error {
		if mtu, err := loMTU(); err != nil || mtu != 2222 {
			return fmt.Errorf("setting of C is %d, %v", mtu, err)
		}
		return VerifyNoUplinks("/proc/thread-self")
	}); err != nil {
		return err
	}
	// Neither listen nor the shim takes a child that a daemon's user namespace owns.
	if err := VerifyChildNS(mounted); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "owned by user namespace") {
		return fmt.Errorf("a child of another user namespace verified: %v", err)
	}
	return errors.Join(mounted.Close(), c.Close())
}

func TestUserNamespaceBoundary(t *testing.T) {
	attr := func() *syscall.SysProcAttr {
		return &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNET | unix.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
	}
	probe := exec.Command("unshare", "--net", "true")
	probe.SysProcAttr = attr()
	if out, err := probe.CombinedOutput(); err != nil {
		t.Skipf("this host gives an unprivileged user no usable user namespace: %v: %s", err, out)
	}
	hostNS, err := os.Open("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hostNS.Close() }()
	cmd := exec.Command("/proc/self/exe", userNSOp, t.TempDir())
	cmd.SysProcAttr = attr()
	cmd.ExtraFiles = []*os.File{hostNS}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

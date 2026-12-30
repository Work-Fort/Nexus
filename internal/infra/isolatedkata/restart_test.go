// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// dirNetNS stands in for the bind mounts: Path is a file under root that Teardown
// removes (unless keep is set).
type dirNetNS struct {
	fakeNetNS
	root string
	keep bool
}

func (n *dirNetNS) Path(gen string) (string, error) { return filepath.Join(n.root, gen), nil }
func (n *dirNetNS) Teardown(gen string) error {
	if n.keep {
		return nil
	}
	return os.RemoveAll(filepath.Join(n.root, gen))
}

type fakeCD struct{ container bool }

func (f fakeCD) TaskExists(context.Context, string, string) (bool, error) { return false, nil }
func (f fakeCD) ContainerExists(context.Context, string, string) (bool, error) {
	return f.container, nil
}
func (f fakeCD) SnapshotExists(context.Context, string, string) (bool, error) { return false, nil }

type zeroListeners struct{}

func (zeroListeners) OpenListeners(context.Context, string) (int, error) { return 0, nil }

type hostSysctls struct{}

func (hostSysctls) Read() (string, string, int, error) { return "global", "global", 1, nil }

type recordingVerifier struct {
	isolatedteardown.Verifier
	targets []isolatedteardown.Target
}

func (r *recordingVerifier) Verify(ctx context.Context, t isolatedteardown.Target) isolatedteardown.Report {
	r.targets = append(r.targets, t)
	return r.Verifier.Verify(ctx, t)
}

func writeProc(t *testing.T, root string, pid, ppid int, start uint64, cmdline string) {
	t.Helper()
	d := filepath.Join(root, fmt.Sprint(pid))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (p) S %d", pid, ppid) + strings.Repeat(" 0", 17) + fmt.Sprintf(" %d 0 0\n", start)
	if err := os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "cmdline"), []byte(cmdline), 0o644); err != nil {
		t.Fatal(err)
	}
}

type restartEnv struct {
	ops     Ops
	rv      *recordingVerifier
	rt      *fakeRuntime
	ns      *dirNetNS
	proc    string
	mi      string
	scratch string
}

// newRestart builds a fresh Ops (empty sandbox map, as after a daemon restart) for
// generation g-1, whose scratch dir, netns mount and (if shim) processes exist.
func newRestart(t *testing.T, shim bool) *restartEnv {
	t.Helper()
	gen := "g-1"
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	// an unrelated process naming a different generation must not match
	writeProc(t, proc, 77, 1, 5, "qemu\x00-name\x00sandbox-"+ContainerID("g-10")+"\x00")
	rt := &fakeRuntime{report: guestReport, taskDir: t.TempDir(), digest: testImageDigest}
	ns := &dirNetNS{root: t.TempDir()}
	nsPath, _ := ns.Path(gen)
	if err := os.WriteFile(nsPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	mi := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(mi, []byte("22 1 0:21 / /proc rw - proc proc rw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := New(Config{NetNS: ns, Runtime: rt, ScratchRoot: t.TempDir(), StagedRoot: t.TempDir(), ProcRoot: proc})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(l.scratch(gen), "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if shim {
		pf := rt.ShimPIDFile(ContainerID(gen))
		if err := os.MkdirAll(filepath.Dir(pf), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pf, []byte("4242\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		writeProc(t, proc, 4242, 1, 100, "containerd-shim-kata-isolated-v2\x00-id\x00"+ContainerID(gen)+"\x00")
		writeProc(t, proc, 4243, 4242, 101, "qemu-system-x86_64\x00-name\x00sandbox-"+ContainerID(gen)+"\x00")
		writeProc(t, proc, 4244, 4243, 102, "virtiofsd\x00--socket-path=/run/vc/vm/"+ContainerID(gen)+"/vhost-fs.sock\x00")
	}
	rv := &recordingVerifier{Verifier: isolatedteardown.Verifier{
		ProcRoot: proc, MountInfoPath: mi, CD: fakeCD{}, Listeners: zeroListeners{}, Sysctls: hostSysctls{},
		ExitTimeout: 5 * time.Millisecond, ExitInterval: time.Millisecond,
	}}
	// the delete kills the shim and its children
	rt.onDelete = func(string) {
		for _, p := range []string{"4242", "4243", "4244"} {
			_ = os.RemoveAll(filepath.Join(proc, p))
		}
	}
	return &restartEnv{ops: Ops{L: l, Verifier: rv}, rv: rv, rt: rt, ns: ns, proc: proc, mi: mi, scratch: l.scratch(gen)}
}

func TestRestartTeardownClean(t *testing.T) {
	for _, shim := range []bool{true, false} {
		t.Run(fmt.Sprint("shim=", shim), func(t *testing.T) {
			e := newRestart(t, shim)
			ok, err := e.ops.Teardown(context.Background(), "job-1", "g-1")
			if err != nil || !ok {
				t.Fatalf("teardown %v %v", ok, err)
			}
			tg := e.rv.targets[0]
			if tg.NetNSPath != filepath.Join(e.ns.root, "g-1") {
				t.Fatalf("netns path %q", tg.NetNSPath)
			}
			if shim && len(tg.Procs) != 3 {
				t.Fatalf("procs %+v", tg.Procs)
			}
			if _, err := os.Stat(e.scratch); !os.IsNotExist(err) {
				t.Fatal("scratch kept")
			}
		})
	}
}

func TestRestartTeardownLingering(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(*restartEnv){
		"vmm survives delete": func(e *restartEnv) {
			e.rt.onDelete = func(string) { _ = os.RemoveAll(filepath.Join(e.proc, "4242")) }
		},
		"virtiofsd survives delete": func(e *restartEnv) {
			e.rt.onDelete = func(string) {
				_ = os.RemoveAll(filepath.Join(e.proc, "4242"))
				_ = os.RemoveAll(filepath.Join(e.proc, "4243"))
			}
		},
		"orphan vmm without shim.pid": func(e *restartEnv) {
			_ = os.Remove(e.rt.ShimPIDFile(ContainerID("g-1")))
			e.rt.onDelete = func(string) {
				_ = os.RemoveAll(filepath.Join(e.proc, "4242"))
				_ = os.RemoveAll(filepath.Join(e.proc, "4244"))
			}
		},
		"netns still mounted": func(e *restartEnv) {
			p, _ := e.ns.Path("g-1")
			_ = os.WriteFile(e.mi, []byte("30 1 0:4 net:[9] "+p+" rw - nsfs nsfs rw\n"), 0o644)
		},
		"netns path kept": func(e *restartEnv) { e.ns.keep = true },
		"container kept": func(e *restartEnv) {
			e.rv.CD = fakeCD{container: true}
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			e := newRestart(t, true)
			mut(e)
			ok, err := e.ops.Teardown(ctx, "job-1", "g-1")
			if ok || err == nil {
				t.Fatalf("lingering %s reported clean", name)
			}
		})
	}
}

// virtiofsd exits shortly after the delete returned: the teardown is verified, so the node is
// not quarantined. TestRestartTeardownLingering has the processes that stay.
func TestTeardownWaitsForVirtiofsdExit(t *testing.T) {
	e := newRestart(t, true)
	e.rv.ExitTimeout = time.Minute
	gone := make(chan error, 1)
	e.rt.onDelete = func(string) {
		_ = os.RemoveAll(filepath.Join(e.proc, "4242"))
		_ = os.RemoveAll(filepath.Join(e.proc, "4243"))
		time.AfterFunc(50*time.Millisecond, func() { gone <- os.RemoveAll(filepath.Join(e.proc, "4244")) })
	}
	ok, err := e.ops.Teardown(context.Background(), "job-1", "g-1")
	if rerr := <-gone; rerr != nil {
		t.Fatal(rerr)
	}
	if !ok || err != nil {
		t.Fatalf("teardown %v %v", ok, err)
	}
}

func TestVsockNetNSDefaultRoot(t *testing.T) {
	p, err := VsockNetNS{}.Path("g-1")
	if err != nil || p != "/run/nexus/netns/isolated/g-1" {
		t.Fatalf("%q %v", p, err)
	}
	p, err = VsockNetNS{Roots: vsockproof.Roots{NetNS: "/run/nexus/netns/other"}}.Path("g-1")
	if err != nil || p != "/run/nexus/netns/other/g-1" {
		t.Fatalf("%q %v", p, err)
	}
}

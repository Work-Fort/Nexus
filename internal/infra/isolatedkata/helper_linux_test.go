// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedkata/helpertest"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
	"github.com/Work-Fort/Nexus/internal/infra/procident"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// The split helpers of these tests are this test binary, run under their names.
func init() { helpertest.Main() }

// lnChannel is a channel around a listener received from the netns helper.
type lnChannel struct {
	fakeChannel
	ln *os.File
}

func (c *lnChannel) Revoke(ctx context.Context, why string) error {
	if err := c.ln.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		return err
	}
	return c.fakeChannel.Revoke(ctx, why)
}

// splitEnv is a launcher whose privileged steps all run in the helpers.
type splitEnv struct {
	l     *Launcher
	rt    *fakeRuntime
	ns    *HelperNetNS
	fake  helpertest.Fake
	ch    *lnChannel // nil until bound
	ops   Ops
	procs *procTable
	rv    *recordingVerifier
}

// procTable is the live processes the daemon sees: pid -> start time.
type procTable struct {
	mu sync.Mutex
	m  map[int]uint64
}

func (p *procTable) set(pid int, start uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if start == 0 {
		delete(p.m, pid)
		return
	}
	p.m[pid] = start
}

func (p *procTable) startTime(_ string, pid int) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if st, ok := p.m[pid]; ok {
		return st, nil
	}
	return 0, fs.ErrNotExist
}

func newSplit(t *testing.T) *splitEnv {
	t.Helper()
	e := &splitEnv{fake: helpertest.Install(t), procs: &procTable{m: map[int]uint64{100: 1000, 101: 1010, 102: 1020}}}
	e.l, e.rt, _ = newTest(t, "qemu", nil)
	e.ns = &HelperNetNS{Bin: e.fake.NetNSBin(), Root: t.TempDir(), Identify: helpertest.Identify,
		VerifyGate: func(string, string) error { return nil }}
	c := &e.l.cfg
	proc := t.TempDir()
	writeProc(t, proc, 1, 0, 1, "init")
	if err := os.Mkdir(filepath.Join(proc, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "self", "mountinfo"), []byte("1 0 8:1 / / rw - ext4 src rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ProcRoot, c.NetNS, c.VerifyShim, c.StartTime = proc, e.ns, nil, e.procs.startTime
	c.VerifyLive = HelperVerifier{Bin: e.fake.VerifyBin()}.VerifyLive
	c.ShimExe, c.VirtiofsExports, c.Sysctls = isolatedproto.KataShimExe, isolatedproto.VirtiofsExports, fakeSysctls{}
	c.BindInference = func(_ context.Context, b InferenceBind) (InferenceChannel, error) {
		f, err := e.ns.Listen(b.NetNSPath, b.Port)
		if err != nil {
			return nil, err
		}
		e.ch = &lnChannel{fakeChannel: fakeChannel{calls: &[]string{}}, ln: f}
		return e.ch, nil
	}
	e.rv = &recordingVerifier{Verifier: isolatedteardown.Verifier{ProcRoot: proc, CD: fakeCD{}, Sysctls: hostSysctls{},
		Listeners: Listeners{L: e.l}, Host: HelperVerifier{Bin: e.fake.VerifyBin()}.VerifyTeardown,
		ExitTimeout: 5 * time.Millisecond, ExitInterval: time.Millisecond}}
	e.ops = Ops{L: e.l, Verifier: e.rv}
	return e
}

func (e *splitEnv) released() bool {
	return slices.ContainsFunc(e.rt.tasks, func(f *fakeTask) bool { return f.stdin.Len() != 0 })
}

func (e *splitEnv) mounted(gen string) bool {
	_, err := os.Lstat(filepath.Join(e.ns.Root, gen))
	return err == nil
}

func TestSplitHelpersLifecycle(t *testing.T) {
	for name, s := range map[string]Step{"offline": step, "inference": inferenceStep} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			e := newSplit(t)
			sb, err := e.l.Launch(ctx, "job-1", "g-1", s, "tok")
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := sb.Verify(ctx); err != nil {
				t.Fatal(err)
			}
			if s.Profile == ProfileKataInference {
				if e.ch.cid != helpertest.GuestCID || !e.ch.alive() {
					t.Fatalf("bound to cid %d", e.ch.cid)
				}
				e.procs.set(helpertest.VMM.PID, 999999) // the pid now names another process
				if e.ch.alive() {
					t.Fatal("a process that took over the VMM's pid counts as the VMM")
				}
				e.procs.set(helpertest.VMM.PID, helpertest.VMM.StartTime)
			} else if e.ch != nil {
				t.Fatal("offline sandbox got a listener")
			}
			if err := sb.Release(ctx, "tok"); err != nil {
				t.Fatal(err)
			}
			if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); !ok || err != nil {
				t.Fatal(ok, err)
			}
			if r := readState(t, e.l, "g-1"); r.State != NetNSVerifiedClosed {
				t.Fatalf("%+v", r)
			}
			// Closure is observed before the namespace is unmounted, and the exact verified
			// instances are what both verifiers must find gone.
			calls := e.fake.Calls()
			down := slices.Index(calls, "teardown:g-1")
			if e.mounted("g-1") || down < 1 || calls[down-1] != "inspect:g-1" || slices.Contains(calls, "listen:g-1") != (name == "inference") {
				t.Fatalf("calls %v", calls)
			}
			want := []procident.ProcRef{helpertest.Shim, helpertest.VMM, helpertest.Virtiofsd}
			r, err := e.fake.TeardownRequest("g-1")
			if err != nil || !slices.Equal(r.ExpectedProcs, want) || !slices.Equal(e.rv.targets[0].Procs, want) {
				t.Fatalf("%+v, %v", r, err)
			}
		})
	}
}

// Any helper failure before the release aborts: the workload never starts.
func TestSplitHelperFailureNeverReleases(t *testing.T) {
	ctx := context.Background()
	for fault, launches := range map[string]bool{
		helpertest.FaultCreate: false, helpertest.FaultGate: false, helpertest.FaultListen: false, helpertest.FaultTwoFDs: false, helpertest.FaultForeignInode: false,
		helpertest.FaultInspect: false, helpertest.FaultVerify: true, helpertest.FaultNoVMMIdentity: true,
	} {
		t.Run(fault, func(t *testing.T) {
			e := newSplit(t)
			e.fake.SetFault(t, fault)
			sb, err := e.l.Launch(ctx, "job-1", "g-1", inferenceStep, "tok")
			if (err == nil) != launches {
				t.Fatalf("launch: %v", err)
			}
			if launches {
				if _, _, err := sb.Verify(ctx); err == nil || fault == helpertest.FaultNoVMMIdentity && !errors.Is(err, ErrProcessIdentity) {
					t.Fatalf("verify: %v", err)
				}
				if e.ch.cid != 0 {
					t.Fatal("bound a live target without a verified VMM")
				}
				if err := sb.Kill(ctx); err != nil { // what the executor does then
					t.Fatal(err)
				}
			} else if len(e.rt.specs) != 0 || e.ch != nil {
				t.Fatal("started a sandbox without its channel")
			}
			if e.released() {
				t.Fatal("the release token was sent")
			}
			// Once the helper works again, everything is verified gone. Only a failed create
			// leaves it unknown whether a namespace ever existed, which is never called clean.
			e.fake.SetFault(t, "")
			ok, err := e.ops.Teardown(ctx, "job-1", "g-1")
			if clean := fault != helpertest.FaultCreate; ok != clean || (err == nil) != clean || e.mounted("g-1") {
				t.Fatal(ok, err)
			}
		})
	}
	t.Run("missing binaries", func(t *testing.T) {
		e := newSplit(t)
		e.ns.Bin = filepath.Join(t.TempDir(), "absent")
		if _, err := e.l.Launch(ctx, "job-1", "g-1", step, "tok"); err == nil || len(e.rt.specs) != 0 {
			t.Fatal(err)
		}
	})
}

// A process that no longer is the one the helper verified is never tracked or bound.
func TestSplitVerifiedProcessReplaced(t *testing.T) {
	ctx := context.Background()
	for name, ref := range map[string]procident.ProcRef{"shim": helpertest.Shim, "VMM": helpertest.VMM, "virtiofsd": helpertest.Virtiofsd} {
		for change, start := range map[string]uint64{"reused": 424242, "gone": 0} {
			t.Run(name+" "+change, func(t *testing.T) {
				e := newSplit(t)
				sb, err := e.l.Launch(ctx, "job-1", "g-1", inferenceStep, "tok")
				if err != nil {
					t.Fatal(err)
				}
				e.procs.set(ref.PID, start)
				if _, _, err := sb.Verify(ctx); !errors.Is(err, ErrProcessIdentity) {
					t.Fatal(err)
				}
				if e.ch.cid != 0 || e.released() {
					t.Fatal("bound or released")
				}
			})
		}
	}
}

// Without an exact VMM identity, or once its pid names another process, nothing is bound.
func TestBindLiveTargetNeedsTheSameVMM(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		vmm procident.ProcRef
		ok  bool
	}{
		"verified":      {vmmRef, true},
		"missing":       {procident.ProcRef{}, false},
		"no start time": {procident.ProcRef{PID: vmmRef.PID}, false},
		"pid reused":    {procident.ProcRef{PID: vmmRef.PID, StartTime: vmmRef.StartTime + 1}, false},
	} {
		t.Run(name, func(t *testing.T) {
			l, _, ch, _ := newInferenceTest(t, nil)
			sb, err := l.Launch(ctx, "job-1", "g-1", inferenceStep, "tok")
			if err != nil {
				t.Fatal(err)
			}
			err = sb.bindLiveTarget(42, c.vmm)
			if c.ok != (err == nil) || c.ok != (ch.cid == 42) || !c.ok && !errors.Is(err, ErrProcessIdentity) {
				t.Fatalf("cid %d, %v", ch.cid, err)
			}
		})
	}
	// The in-process verifier must return an identity too.
	l, rt, _ := newTest(t, "qemu", func(e isolatedverify.Expect) (isolatedverify.Result, error) {
		return isolatedverify.Result{Shim: shimRef, VMM: "qemu", Virtiofsd: vfsRef}, nil
	})
	sb, err := l.Launch(ctx, "job-1", "g-1", step, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sb.Verify(ctx); !errors.Is(err, ErrProcessIdentity) || rt.tasks[0].stdin.Len() != 0 {
		t.Fatal(err)
	}
}

func TestHelperListenRefusals(t *testing.T) {
	e := newSplit(t)
	path := func(gen string) string { return filepath.Join(e.ns.Root, gen) }
	if _, err := e.l.Launch(context.Background(), "job-1", "g-1", step, "tok"); err != nil {
		t.Fatal(err)
	}
	refused := func(name, nsPath string, port uint32) {
		t.Helper()
		if f, err := e.ns.Listen(nsPath, port); err == nil {
			_ = f.Close()
			t.Errorf("%s: got a listener", name)
		}
	}
	refused("offline", path("g-1"), 1025)
	for _, port := range []uint32{0, 1, 1023, 1024, 4294967295} {
		e.ns.PermitListener("g-1", port)
		refused("invalid port", path("g-1"), port)
	}
	e.ns.PermitListener("g-1", 1025)
	refused("another port", path("g-1"), 1026)
	refused("permit used up", path("g-1"), 1025)
	e.ns.PermitListener("g-1", 1025)
	for _, p := range []string{"/proc/1/ns/net", "/run/nexus/netns/isolated/g-1", e.ns.Root + "/x/../g-1", e.ns.Root + "/x/g-1", "g-1", ""} {
		refused("path "+p, p, 1025)
	}
	if slices.Contains(e.fake.Calls(), "listen:g-1") {
		t.Fatal("the helper was asked for a listener")
	}
	for _, p := range []string{"/proc/1/ns/net", e.ns.Root, e.ns.Root + "/../x/g-1"} {
		if _, err := e.ns.DumpVsockAt(p); err == nil {
			t.Errorf("dumped %s", p)
		}
	}
	// One permit is one listener.
	f, err := e.ns.Listen(path("g-1"), 1025)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	refused("second listener", path("g-1"), 1025)
}

// A socket whose identity differs from the child's one listener is refused and closed.
func TestHelperListenChecksSocketIdentity(t *testing.T) {
	for name, edit := range map[string]func(*vsockproof.SocketIdentity){
		"family": func(id *vsockproof.SocketIdentity) { id.Domain = 2 }, "state": func(id *vsockproof.SocketIdentity) { id.Listening = false },
		"port": func(id *vsockproof.SocketIdentity) { id.Port = 1026 }, "inode": func(id *vsockproof.SocketIdentity) { id.Inode++ },
	} {
		t.Run(name, func(t *testing.T) {
			e := newSplit(t)
			var addr string
			e.ns.Identify = func(f *os.File) (vsockproof.SocketIdentity, error) {
				ln, err := net.FileListener(f)
				if err != nil {
					return vsockproof.SocketIdentity{}, err
				}
				addr = ln.Addr().String()
				_ = ln.Close()
				id, err := helpertest.Identify(f)
				edit(&id)
				return id, err
			}
			if _, err := e.l.Launch(context.Background(), "job-1", "g-1", inferenceStep, "tok"); !errors.Is(err, ErrChannelRefused) {
				t.Fatal(err)
			}
			if len(e.rt.specs) != 0 {
				t.Fatal("started a sandbox")
			}
			if ok, err := e.ops.Teardown(context.Background(), "job-1", "g-1"); !ok || err != nil {
				t.Fatalf("the refused socket is still open: %v %v", ok, err)
			}
			if c, err := net.Dial("tcp", addr); addr == "" || err == nil {
				_ = c.Close()
				t.Fatalf("the refused socket %q still accepts connections", addr)
			}
		})
	}
	// The production identity check refuses the stand-in socket: it is not AF_VSOCK.
	e := newSplit(t)
	e.ns.Identify = nil
	if _, err := e.l.Launch(context.Background(), "job-1", "g-1", inferenceStep, "tok"); !errors.Is(err, ErrChannelRefused) || !strings.Contains(err.Error(), "AF_VSOCK") {
		t.Fatal(err)
	}
}

// Whatever a helper cannot prove during teardown leaves the cleanup unverified, which
// quarantines the node.
func TestSplitTeardownFailsClosed(t *testing.T) {
	ctx := context.Background()
	for _, fault := range []string{helpertest.FaultInspect, helpertest.FaultTeardown, helpertest.FaultHostTeardown} {
		t.Run(fault, func(t *testing.T) {
			e := newSplit(t)
			sb, err := e.l.Launch(ctx, "job-1", "g-1", step, "tok")
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := sb.Verify(ctx); err != nil {
				t.Fatal(err)
			}
			e.fake.SetFault(t, fault)
			if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); ok || err == nil {
				t.Fatalf("verified with a failing helper: %v %v", ok, err)
			}
			if r := readState(t, e.l, "g-1"); (r.State == NetNSVerifiedClosed) == (fault == helpertest.FaultInspect) {
				t.Fatalf("state %+v", r)
			}
		})
	}
	t.Run("listener still open", func(t *testing.T) {
		e := newSplit(t)
		if _, err := e.l.Launch(ctx, "job-1", "g-1", inferenceStep, "tok"); err != nil {
			t.Fatal(err)
		}
		dup, err := net.FileListener(e.ch.ln) // a copy that the revocation does not close
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = dup.Close() }()
		if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); ok || err == nil {
			t.Fatal("an open listener was reported closed")
		}
		if r := readState(t, e.l, "g-1"); r.State != NetNSAllocated {
			t.Fatalf("%+v", r)
		}
	})
}

// After a restart the namespaces are found through list and torn down by generation.
func TestHelperOrphans(t *testing.T) {
	e := newSplit(t)
	for _, g := range []string{"g-1", "g-2"} {
		if _, err := e.ns.Create(g); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := e.ns.Orphans(map[string]bool{"g-1": true}); err != nil || !slices.Equal(got, []string{"g-2"}) {
		t.Fatal(got, err)
	}
	if err := e.ns.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.ns.Root, "Bad_Name"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ns.Orphans(nil); err == nil {
		t.Fatal("accepted a name that is no generation")
	}
	absent := &HelperNetNS{Bin: "/nonexistent", Root: filepath.Join(t.TempDir(), "none")}
	if got, err := absent.Orphans(nil); err != nil || got != nil {
		t.Fatal(got, err)
	}
	if err := absent.Check(context.Background()); err == nil {
		t.Fatal("a missing helper is usable")
	}
}

// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/isogate"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedkata/helpertest"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

const guestReport = "== /proc/version\nLinux version 6.12.1-kata (b@h) #1 SMP\n" +
	"== /sys/class/net\nlo\n== /proc/net/route\n== /proc/net/ipv6_route\n" +
	"00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 00000001       lo\n"

type fakeChild struct {
	path   string
	closed bool
	socks  []vsockproof.VsockSocket
	dumped bool // DumpVsock ran while the handle was still open
}

func (c *fakeChild) Path() string  { return c.path }
func (c *fakeChild) Inode() string { return "net:[2]" }
func (c *fakeChild) DumpVsock() ([]vsockproof.VsockSocket, error) {
	if c.closed {
		return nil, errors.New("handle closed")
	}
	c.dumped = true
	return c.socks, nil
}
func (c *fakeChild) UnixTable() ([]byte, error) { return nil, nil }
func (c *fakeChild) Close() error               { c.closed = true; return nil }

type fakeNetNS struct {
	mu         sync.Mutex
	atSocks    []vsockproof.VsockSocket // returned by DumpVsockAt
	atDumps    []string
	childSocks []vsockproof.VsockSocket
	children   map[string]*fakeChild
	created    map[string]bool
	orphans    []string
	gates      []string // sources of the read-only gate mounts
	gateErr    error
	tornDown   []string
}

func (n *fakeNetNS) Create(gen string) (ChildNS, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.created == nil {
		n.created = map[string]bool{}
	}
	n.created[gen] = true
	c := &fakeChild{path: "/run/nexus/netns/isolated/" + gen, socks: n.childSocks}
	if n.children == nil {
		n.children = map[string]*fakeChild{}
	}
	n.children[gen] = c
	return c, nil
}
func (n *fakeNetNS) BindGate(gen, source string) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.gateErr != nil {
		return "", n.gateErr
	}
	n.gates = append(n.gates, source)
	return fakeGatePath(gen), nil
}

func fakeGatePath(gen string) string {
	return "/run/nexus/netns/isolated/" + gen + ".gate/nexus-isolated-gate"
}

func (n *fakeNetNS) Teardown(gen string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tornDown = append(n.tornDown, gen)
	return nil
}
func (n *fakeNetNS) Orphans(live map[string]bool) ([]string, error) {
	var out []string
	for _, g := range n.orphans {
		if !live[g] {
			out = append(out, g)
		}
	}
	return out, nil
}
func (n *fakeNetNS) Path(gen string) (string, error) { return "/run/nexus/netns/isolated/" + gen, nil }
func (n *fakeNetNS) DumpVsockAt(path string) ([]vsockproof.VsockSocket, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.atDumps = append(n.atDumps, path)
	return n.atSocks, nil
}
func (n *fakeNetNS) HostInode() (string, error)                   { return "net:[1]", nil }
func (n *fakeNetNS) HostVsock() ([]vsockproof.VsockSocket, error) { return nil, nil }

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

type fakeTask struct {
	stdin  *bytes.Buffer
	stdout io.Reader
	code   int
	killed bool
	out    string // file the "workload" writes to /out on Wait
	outDir string
	digest string // resolved image digest; "" fails verification
}

func (t *fakeTask) Stdin() io.WriteCloser       { return nopCloser{t.stdin} }
func (t *fakeTask) Stdout() io.Reader           { return t.stdout }
func (t *fakeTask) ShimPIDFile() string         { return "/run/containerd/x/shim.pid" }
func (t *fakeTask) ResolvedImageDigest() string { return t.digest }
func (t *fakeTask) Kill(context.Context) error {
	t.killed = true
	return nil
}
func (t *fakeTask) Close() error { return nil }
func (t *fakeTask) Wait(context.Context) (int, error) {
	if t.out != "" {
		if err := os.WriteFile(filepath.Join(t.outDir, "result.txt"), []byte(t.out), 0o600); err != nil {
			return -1, err
		}
	}
	return t.code, nil
}

type fakeRuntime struct {
	mu        sync.Mutex
	report    string
	code      int
	specs     []TaskSpec
	tasks     []*fakeTask
	deleted   []string
	deleteErr error
	isolated  []IsolatedContainer
	taskDir   string
	onDelete  func(id string)
	digest    string
	layersErr error
}

var testLayers = isolatedproto.RootfsLayers{Upper: "3", Lowers: []string{"2", "1"}}

func (r *fakeRuntime) ShimPIDFile(id string) string {
	return filepath.Join(r.taskDir, "nexus", id, "shim.pid")
}

func (r *fakeRuntime) Start(_ context.Context, s TaskSpec) (Task, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	framed, err := isogate.FrameReport(r.report)
	if err != nil {
		return nil, err
	}
	t := &fakeTask{stdin: &bytes.Buffer{}, stdout: strings.NewReader(framed), code: r.code, digest: r.digest, out: "hello", outDir: s.OutputHostDir}
	r.specs = append(r.specs, s)
	r.tasks = append(r.tasks, t)
	return t, nil
}
func (r *fakeRuntime) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deleted = append(r.deleted, id)
	if r.onDelete != nil {
		r.onDelete(id)
	}
	return r.deleteErr
}
func (r *fakeRuntime) ListIsolated(context.Context) ([]IsolatedContainer, error) {
	return r.isolated, nil
}
func (r *fakeRuntime) RootfsLayers(context.Context, string) (isolatedproto.RootfsLayers, error) {
	return testLayers, r.layersErr
}
func (r *fakeRuntime) Namespace() string   { return "nexus" }
func (r *fakeRuntime) Snapshotter() string { return "overlayfs" }

type fakeVerifier struct {
	ok      bool
	targets []isolatedteardown.Target
}

func (v *fakeVerifier) Verify(_ context.Context, t isolatedteardown.Target) isolatedteardown.Report {
	v.targets = append(v.targets, t)
	if !v.ok {
		return isolatedteardown.Report{Checks: []isolatedteardown.Check{{Name: isolatedteardown.CheckProcesses, Detail: "vmm alive"}}}
	}
	return isolatedteardown.Report{Verified: true}
}

func (v *fakeVerifier) VerifyContainerGone(ctx context.Context, t isolatedteardown.Target) isolatedteardown.Report {
	return v.Verify(ctx, t)
}

func newTest(t *testing.T, vmm string, verify func(isolatedverify.Expect) (isolatedverify.Result, error)) (*Launcher, *fakeRuntime, *fakeNetNS) {
	t.Helper()
	rt := &fakeRuntime{report: guestReport, taskDir: t.TempDir(), digest: testImageDigest}
	ns := &fakeNetNS{}
	l, err := New(Config{
		NetNS: ns, Runtime: rt, ScratchRoot: t.TempDir(), StagedRoot: t.TempDir(), GateHostPath: "/usr/lib/nexus/nexus-isolated-gate",
		ShimExe: "/usr/bin/containerd-shim-kata-isolated-v2", ConfiguredVMM: vmm, HostKernel: "6.18.0",
		VirtiofsExports: func(string) []string { return []string{"/run/kata/ro:ro"} },
		ReportTimeout:   time.Second,
		VerifyShim:      func(string, vsockproof.ShimProcessOptions) (int, error) { return 100, nil },
		Verify:          verify,
		StartTime:       func(_ string, pid int) (uint64, error) { return uint64(pid * 10), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return l, rt, ns
}

// The fake shim, VMM and virtiofsd; newTest's StartTime agrees.
var shimRef, vmmRef, vfsRef = helpertest.Shim, helpertest.VMM, helpertest.Virtiofsd

func passVerify(e isolatedverify.Expect) (isolatedverify.Result, error) {
	if e.ChannelMode != "NONE" || e.RequiredVMM != "qemu" || e.Shim != shimRef || len(e.VirtiofsExports) == 0 {
		return isolatedverify.Result{}, errors.New("unexpected expectation")
	}
	if _, err := isolatedverify.ParseGuestReport(e.GuestReport); err != nil {
		return isolatedverify.Result{}, err
	}
	return isolatedverify.Result{Shim: shimRef, VMMProc: vmmRef, Virtiofsd: vfsRef, VMM: "qemu", GuestKernel: "6.12.1-kata"}, nil
}

var step = Step{Name: "build", Image: "registry.example/app@sha256:" + strings.Repeat("a", 64), Argv: []string{"make", "test"}, Attempt: 1, Profile: 3, Final: true}

// A guest workload that is not root writes to /out through virtiofsd: everyone may create files in
// the directory but not list it, whatever the umask, while both parents keep other host users out.
func TestOutputDirWritableByNonRootGuest(t *testing.T) {
	for _, umask := range []int{0o022, 0o077, 0} {
		t.Run(fmt.Sprintf("umask %#o", umask), func(t *testing.T) { testOutputDirModes(t, umask) })
	}
}

func testOutputDirModes(t *testing.T, umask int) {
	l, rt, _ := newTest(t, "qemu", passVerify)
	// The umask is process-wide: this test must not run in parallel with others.
	old := syscall.Umask(umask)
	defer syscall.Umask(old)
	if err := os.MkdirAll(l.cfg.ScratchRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(l.cfg.ScratchRoot, 0o755); err != nil { // left too open by someone
		t.Fatal(err)
	}
	sb, err := l.Launch(context.Background(), "job-1", "g-1", step, "tok123")
	if err != nil {
		t.Fatal(err)
	}
	out := rt.specs[0].OutputHostDir
	if out != filepath.Join(sb.scratch, "out") {
		t.Fatalf("output dir %s", out)
	}
	for dir, want := range map[string]os.FileMode{l.cfg.ScratchRoot: 0o700, sb.scratch: 0o700, out: 0o733} {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %#o", dir, fi, err, want)
		}
	}
	// Every generation has its own output directory; none is shared.
	if _, err := l.Launch(context.Background(), "job-2", "g-2", step, "tok456"); err != nil {
		t.Fatal(err)
	}
	if other := rt.specs[1].OutputHostDir; other == out || filepath.Dir(other) == filepath.Dir(out) {
		t.Errorf("generations share an output directory: %s and %s", out, other)
	}
}

func TestHappyPath(t *testing.T) {
	l, rt, ns := newTest(t, "qemu", passVerify)
	ctx := context.Background()
	sb, err := l.Launch(ctx, "job-1", "g-1", step, "tok123")
	if err != nil {
		t.Fatal(err)
	}
	spec := rt.specs[0]
	if spec.RuntimeHandler != RuntimeHandler || spec.ID != ContainerID("g-1") || spec.NetNSPath != "/run/nexus/netns/isolated/g-1" {
		t.Fatalf("spec %+v", spec)
	}
	wantArgs := []string{GateGuestPath, "-timeout", "5m0s", "--", "make", "test"}
	if strings.Join(spec.Args, " ") != strings.Join(wantArgs, " ") {
		t.Fatalf("args %v", spec.Args)
	}
	for k, v := range map[string]string{LabelIsolated: "true", LabelMemberJob: "job-1", LabelAttempt: "1", LabelStep: "build", LabelGeneration: "g-1"} {
		if spec.Labels[k] != v {
			t.Fatalf("label %s=%q", k, spec.Labels[k])
		}
	}
	if fi, err := os.Stat(filepath.Join(l.cfg.ScratchRoot, "g-1")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("scratch: %v %v", fi, err)
	}
	ev, hv, err := sb.Verify(ctx)
	if err != nil || hv != "qemu" {
		t.Fatalf("verify: %v %q", err, hv)
	}
	var e map[string]any
	if err := json.Unmarshal([]byte(ev), &e); err != nil {
		t.Fatal(err)
	}
	if e["kernel_identity"] != "6.12.1-kata" || e["verification_result"] != resultPassed || e["sandbox_generation"] != "g-1" || e["actual_vmm"] != "qemu" || e["kvm_vcpu_active"] != true {
		t.Fatalf("evidence %s", ev)
	}
	if !strings.Contains(ev, `dev lo"`) {
		t.Fatalf("routes not rendered as loopback: %s", ev)
	}
	if rt.tasks[0].stdin.Len() != 0 {
		t.Fatal("release written before Release")
	}
	if err := sb.Release(ctx, "tok123"); err != nil {
		t.Fatal(err)
	}
	if got := rt.tasks[0].stdin.String(); got != "RELEASE tok123\n" {
		t.Fatalf("release line %q", got)
	}
	if err := sb.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	d1, err := sb.Output(ctx)
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(d1) {
		t.Fatalf("digest %q %v", d1, err)
	}
	// deterministic: the same tree archives to the same digest
	d2, err := ArchiveOutput(filepath.Join(l.cfg.ScratchRoot, "g-1", "out"), filepath.Join(t.TempDir(), "x.tar"))
	if err != nil || d1 != d2 {
		t.Fatalf("not deterministic: %s %s %v", d1, d2, err)
	}
	v := &fakeVerifier{ok: true}
	ok, err := Ops{L: l, Verifier: v}.Teardown(ctx, "job-1", "g-1")
	if err != nil || !ok {
		t.Fatalf("teardown %v %v", ok, err)
	}
	tg := v.targets[0]
	if len(tg.Procs) != 3 || tg.Procs[1].PID != 101 || tg.Procs[1].StartTime != 1010 || tg.ContainerID != ContainerID("g-1") || tg.SnapshotKey != ContainerID("g-1") {
		t.Fatalf("target %+v", tg)
	}
	if _, err := os.Stat(filepath.Join(l.cfg.ScratchRoot, "g-1")); !os.IsNotExist(err) {
		t.Fatal("scratch not removed")
	}
	if len(ns.tornDown) != 1 || len(rt.deleted) != 1 {
		t.Fatalf("netns %v deleted %v", ns.tornDown, rt.deleted)
	}
}

func TestFailedVerificationNeverReleases(t *testing.T) {
	cases := map[string]error{
		"no kvm":         isolatedverify.ErrNoKVM,
		"foreign vsock":  isolatedverify.ErrForeignVsock,
		"virtiofs":       isolatedverify.ErrVirtiofs,
		"guest network":  isolatedverify.ErrGuestNetwork,
		"vmm mismatch":   isolatedverify.ErrVMMMismatch,
		"unsupported vm": isolatedverify.ErrUnsupportedVMM,
	}
	for name, verr := range cases {
		t.Run(name, func(t *testing.T) {
			l, rt, _ := newTest(t, "qemu", func(isolatedverify.Expect) (isolatedverify.Result, error) { return isolatedverify.Result{}, verr })
			sb, err := l.Launch(context.Background(), "job-1", "g-1", step, "tok")
			if err != nil {
				t.Fatal(err)
			}
			ev, hv, err := sb.Verify(context.Background())
			if !errors.Is(err, verr) || hv != "" || !strings.Contains(ev, resultFailed) {
				t.Fatalf("verify %v %q %s", err, hv, ev)
			}
			if err := sb.Kill(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !rt.tasks[0].killed || rt.tasks[0].stdin.Len() != 0 {
				t.Fatal("killed without writing a release token expected")
			}
		})
	}
}

func TestObservedNonQEMURefused(t *testing.T) {
	l, _, _ := newTest(t, "qemu", func(isolatedverify.Expect) (isolatedverify.Result, error) {
		return isolatedverify.Result{VMM: "firecracker"}, nil
	})
	sb, _ := l.Launch(context.Background(), "job-1", "g-1", step, "tok")
	if _, _, err := sb.Verify(context.Background()); !errors.Is(err, ErrUnsupportedVMM) {
		t.Fatal(err)
	}
}

func TestBadGuestReportRefused(t *testing.T) {
	l, rt, _ := newTest(t, "qemu", passVerify)
	rt.report = "garbage"
	sb, _ := l.Launch(context.Background(), "job-1", "g-1", step, "tok")
	if _, _, err := sb.Verify(context.Background()); err == nil {
		t.Fatal("bad guest report passed")
	}
}

func TestLaunchRefusals(t *testing.T) {
	for _, vmm := range []string{"firecracker", "cloud-hypervisor", ""} {
		l, rt, _ := newTest(t, vmm, passVerify)
		if _, err := l.Launch(context.Background(), "job-1", "g-1", step, "tok"); !errors.Is(err, ErrUnsupportedVMM) {
			t.Fatalf("%q: %v", vmm, err)
		}
		if len(rt.specs) != 0 {
			t.Fatal("started a sandbox")
		}
	}
	l, rt, _ := newTest(t, "qemu", passVerify)
	bad := step
	bad.Surfaces = []string{"device_classes"}
	if _, err := l.Launch(context.Background(), "job-1", "g-1", bad, "tok"); !errors.Is(err, ErrSurfaceRefused) {
		t.Fatal(err)
	}
	if _, err := l.Launch(context.Background(), "job-1", "Bad/Gen", step, "tok"); err == nil {
		t.Fatal("invalid generation accepted")
	}
	if len(rt.specs) != 0 {
		t.Fatal("started a sandbox")
	}
}

func TestTeardownNotVerified(t *testing.T) {
	l, _, _ := newTest(t, "qemu", passVerify)
	if _, err := l.Launch(context.Background(), "job-1", "g-1", step, "tok"); err != nil {
		t.Fatal(err)
	}
	ok, err := Ops{L: l, Verifier: &fakeVerifier{ok: false}}.Teardown(context.Background(), "job-1", "g-1")
	if ok || err == nil {
		t.Fatal("unverified teardown reported clean")
	}
	ok, err = Ops{L: l}.Teardown(context.Background(), "job-1", "g-1")
	if ok || err == nil {
		t.Fatal("teardown without verifier reported clean")
	}
}

func TestCleanOrphans(t *testing.T) {
	l, rt, ns := newTest(t, "qemu", passVerify)
	rt.isolated = []IsolatedContainer{{ID: ContainerID("g-old"), Labels: map[string]string{LabelGeneration: "g-old"}}}
	ns.orphans = []string{"g-ns"}
	if err := os.MkdirAll(filepath.Join(l.cfg.ScratchRoot, "g-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	v := &fakeVerifier{ok: true}
	if err := (Ops{L: l, Verifier: v}).CleanOrphans(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(v.targets) != 3 {
		t.Fatalf("verified %d orphans", len(v.targets))
	}
	if _, err := os.Stat(filepath.Join(l.cfg.ScratchRoot, "g-dir")); !os.IsNotExist(err) {
		t.Fatal("orphan scratch kept")
	}
	rt.deleteErr = errors.New("containerd unavailable")
	if err := (Ops{L: l, Verifier: v}).CleanOrphans(context.Background()); err == nil {
		t.Fatal("orphan removal failure not reported")
	}
	rt.deleteErr = nil
	if err := (Ops{L: l, Verifier: &fakeVerifier{ok: false}}).CleanOrphans(context.Background()); err == nil {
		t.Fatal("unverified orphan teardown not reported")
	}
}

const testImageDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

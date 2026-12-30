package service_test

// End-to-end restart recovery of the offline isolated executor through the REAL host backend:
// real sqlite.Store, real isolatedkata.Launcher, Ops and Listeners, and the real
// isolatedteardown.Verifier, paired with a fake containerd runtime, fake child namespaces (a
// file per bind mount), a fake output sink and a fake live verifier. Each "restart" builds a
// fresh Service, Launcher, Ops, Listeners and Verifier over the same database and host state.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/isogate"
	ik "github.com/Work-Fort/Nexus/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedkata/helpertest"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	schedik "github.com/Work-Fort/Nexus/scheduler/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

const e2eGuestReport = "== /proc/version\nLinux version 6.12.1-kata (b@h) #1 SMP\n" +
	"== /sys/class/net\nlo\n== /proc/net/route\n== /proc/net/ipv6_route\n" +
	"00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 00000001       lo\n"

// e2eHost is the host state that survives daemon restarts: directories, the fake containerd
// and the fake child namespaces (one file per bind mount under nsRoot).
type e2eHost struct {
	t                                    *testing.T
	nsRoot, scratch, staged, state, proc string
	rt                                   *e2eRuntime
	// hostVerify is the teardown verification of the split helpers, nil in process.
	hostVerify        func(context.Context, isolatedteardown.Target) error
	mu                sync.Mutex
	stateAtClose      map[string]string // gen -> netns state when the retained handle was closed
	dumpedBeforeClose map[string]bool
	created           []string
}

func newE2EHost(t *testing.T) *e2eHost {
	t.Helper()
	d := t.TempDir()
	h := &e2eHost{t: t, nsRoot: filepath.Join(d, "netns"), scratch: filepath.Join(d, "scratch"),
		staged: filepath.Join(d, "state", "isolated-staged"), state: filepath.Join(d, "state", "isolated-netns-state"),
		proc: filepath.Join(d, "proc"), rt: &e2eRuntime{live: map[string]map[string]string{}, shimDir: filepath.Join(d, "tasks")},
		stateAtClose: map[string]string{}, dumpedBeforeClose: map[string]bool{}}
	for _, p := range []string{h.nsRoot, filepath.Join(h.proc, "self")} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(h.proc, "self", "mountinfo"), []byte("22 1 0:21 / /proc rw - proc proc rw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *e2eHost) nsPath(gen string) string { return filepath.Join(h.nsRoot, gen) }

func (h *e2eHost) netnsState(gen string) string {
	b, err := os.ReadFile(filepath.Join(h.state, gen+".json"))
	if err != nil {
		return ""
	}
	var r struct {
		State string `json:"state"`
	}
	_ = json.Unmarshal(b, &r)
	return r.State
}

func (h *e2eHost) stagedFiles() []string {
	var out []string
	_ = filepath.WalkDir(h.staged, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(h.staged, p)
			out = append(out, rel)
		}
		return nil
	})
	return out
}

func pathExists(p string) bool { _, err := os.Lstat(p); return err == nil }

type e2eChild struct {
	h      *e2eHost
	gen    string
	closed bool
}

func (c *e2eChild) Path() string  { return c.h.nsPath(c.gen) }
func (c *e2eChild) Inode() string { return "net:[2]" }
func (c *e2eChild) DumpVsock() ([]vsockproof.VsockSocket, error) {
	if c.closed {
		return nil, errors.New("handle closed")
	}
	c.h.mu.Lock()
	c.h.dumpedBeforeClose[c.gen] = true
	c.h.mu.Unlock()
	return nil, nil
}
func (c *e2eChild) UnixTable() ([]byte, error) { return nil, nil }
func (c *e2eChild) Close() error {
	c.closed = true
	st := c.h.netnsState(c.gen)
	c.h.mu.Lock()
	c.h.stateAtClose[c.gen] = st
	c.h.mu.Unlock()
	return nil
}

type e2eNetNS struct{ h *e2eHost }

func (n e2eNetNS) Create(gen string) (ik.ChildNS, error) {
	if err := os.WriteFile(n.h.nsPath(gen), nil, 0o600); err != nil {
		return nil, err
	}
	n.h.mu.Lock()
	n.h.created = append(n.h.created, gen)
	n.h.mu.Unlock()
	return &e2eChild{h: n.h, gen: gen}, nil
}
func (n e2eNetNS) Teardown(gen string) error {
	err := os.Remove(n.h.nsPath(gen))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
func (n e2eNetNS) BindGate(gen, _ string) (string, error) {
	return n.h.nsPath(gen) + ".gate/nexus-isolated-gate", nil
}
func (n e2eNetNS) Path(gen string) (string, error)                      { return n.h.nsPath(gen), nil }
func (n e2eNetNS) DumpVsockAt(string) ([]vsockproof.VsockSocket, error) { return nil, nil }
func (n e2eNetNS) Orphans(live map[string]bool) ([]string, error) {
	ents, err := os.ReadDir(n.h.nsRoot)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if !live[e.Name()] {
			out = append(out, e.Name())
		}
	}
	return out, nil
}
func (n e2eNetNS) HostInode() (string, error)                   { return "net:[1]", nil }
func (n e2eNetNS) HostVsock() ([]vsockproof.VsockSocket, error) { return nil, nil }

type e2eNop struct{ *bytes.Buffer }

func (e2eNop) Close() error { return nil }

type e2eTask struct {
	stdin  *bytes.Buffer
	stdout io.Reader
	outDir string
	pid    string
	rt     *e2eRuntime
}

func (t *e2eTask) Stdin() io.WriteCloser       { return e2eNop{t.stdin} }
func (t *e2eTask) Stdout() io.Reader           { return t.stdout }
func (t *e2eTask) ShimPIDFile() string         { return t.pid }
func (t *e2eTask) ResolvedImageDigest() string { return "sha256:" + strings.Repeat("a", 64) }
func (t *e2eTask) Kill(context.Context) error {
	t.rt.mu.Lock()
	onKill := t.rt.onKill
	t.rt.mu.Unlock()
	if onKill != nil {
		onKill()
	}
	return nil
}
func (t *e2eTask) Close() error { return nil }
func (t *e2eTask) Wait(context.Context) (int, error) {
	t.rt.mu.Lock()
	code, onWait := t.rt.exit, t.rt.onWait
	t.rt.mu.Unlock()
	if onWait != nil {
		onWait()
	}
	return code, os.WriteFile(filepath.Join(t.outDir, "result.txt"), []byte("ok"), 0o600)
}

type e2eRuntime struct {
	mu      sync.Mutex
	live    map[string]map[string]string
	shimDir string
	exit    int           // the workload's exit code
	onWait  func()        // runs as the released workload
	onKill  func()        // runs as the task is killed
	stuck   bool          // Delete reports success but leaves the container behind
	started []ik.TaskSpec // every sandbox ever started
}

func (r *e2eRuntime) RootfsLayers(context.Context, string) (isolatedproto.RootfsLayers, error) {
	return isolatedproto.RootfsLayers{Upper: "2", Lowers: []string{"1"}}, nil
}
func (r *e2eRuntime) ShimPIDFile(id string) string { return filepath.Join(r.shimDir, id, "shim.pid") }
func (r *e2eRuntime) Start(_ context.Context, s ik.TaskSpec) (ik.Task, error) {
	framed, err := isogate.FrameReport(e2eGuestReport)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.live[s.ID] = s.Labels
	r.started = append(r.started, s)
	r.mu.Unlock()
	return &e2eTask{stdin: &bytes.Buffer{}, stdout: strings.NewReader(framed), outDir: s.OutputHostDir, pid: r.ShimPIDFile(s.ID), rt: r}, nil
}
func (r *e2eRuntime) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	if !r.stuck {
		delete(r.live, id)
	}
	r.mu.Unlock()
	return nil
}
func (r *e2eRuntime) ListIsolated(context.Context) ([]ik.IsolatedContainer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []ik.IsolatedContainer
	for id, l := range r.live {
		out = append(out, ik.IsolatedContainer{ID: id, Labels: l})
	}
	return out, nil
}
func (r *e2eRuntime) Namespace() string   { return "nexus" }
func (r *e2eRuntime) Snapshotter() string { return "overlayfs" }

// e2eCD answers the verifier from the fake runtime's live containers.
type e2eCD struct{ rt *e2eRuntime }

func (c e2eCD) has(id string) bool {
	c.rt.mu.Lock()
	defer c.rt.mu.Unlock()
	_, ok := c.rt.live[id]
	return ok
}
func (c e2eCD) TaskExists(_ context.Context, _, id string) (bool, error)      { return c.has(id), nil }
func (c e2eCD) ContainerExists(_ context.Context, _, id string) (bool, error) { return c.has(id), nil }
func (c e2eCD) SnapshotExists(_ context.Context, _, k string) (bool, error)   { return c.has(k), nil }

type e2eSysctls struct{}

func (e2eSysctls) Read() (string, string, int, error) { return "global", "global", 1, nil }

// e2eSink stores uploads by (sinkKey, digest); while down every call fails transiently.
type e2eSink struct {
	mu      sync.Mutex
	down    bool
	objects map[string]bool
	uploads int
	last    string
}

func (s *e2eSink) receipt(digest string) string {
	return `{"type":"blob-store","ref":"upload-1","digest":"` + digest + `"}`
}
func (s *e2eSink) Lookup(_ context.Context, _, key, digest string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return "", false, errors.New("sink unreachable")
	}
	if s.objects[key+"@"+digest] {
		return s.receipt(digest), true, nil
	}
	return "", false, nil
}
func (s *e2eSink) Upload(_ context.Context, _, key, digest string, r io.Reader) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return "", errors.New("sink unreachable")
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return "", errors.New("digest mismatch")
	}
	s.objects[key+"@"+digest] = true
	s.uploads++
	s.last = digest
	return s.receipt(digest), nil
}

// e2eStack is one daemon lifetime's backend: a fresh Launcher, Ops, Listeners and Verifier.
type e2eStack struct {
	l   *ik.Launcher
	ops ik.Ops
}

func newE2EStack(t *testing.T, h *e2eHost, sink *e2eSink, opts ...func(*ik.Config)) e2eStack {
	t.Helper()
	cfg := ik.Config{
		NetNS: e2eNetNS{h}, Runtime: h.rt, ScratchRoot: h.scratch, StagedRoot: h.staged, NetNSStateRoot: h.state,
		GateHostPath: "/usr/lib/nexus/nexus-isolated-gate", ShimExe: "/usr/bin/containerd-shim-kata-isolated-v2",
		ConfiguredVMM: "qemu", HostKernel: "6.18.0", ProcRoot: h.proc, ReportTimeout: 5 * time.Second,
		VirtiofsExports: func(string) []string { return []string{"/run/kata/ro:ro"} },
		VerifyShim:      func(string, vsockproof.ShimProcessOptions) (int, error) { return 100, nil },
		Verify: func(isolatedverify.Expect) (isolatedverify.Result, error) {
			return isolatedverify.Result{Shim: helpertest.Shim, VMMProc: helpertest.VMM, Virtiofsd: helpertest.Virtiofsd, VMM: "qemu", GuestKernel: "6.12.1-kata"}, nil
		},
		StartTime: func(_ string, pid int) (uint64, error) { return uint64(pid * 10), nil },
	}
	for _, o := range opts {
		o(&cfg)
	}
	l, err := ik.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	v := isolatedteardown.Verifier{ProcRoot: h.proc, CD: e2eCD{h.rt}, Listeners: ik.Listeners{L: l}, Sysctls: e2eSysctls{},
		Host: h.hostVerify}
	ops := ik.Ops{L: l, Verifier: v}
	if sink != nil {
		ops.Sink = sink
	}
	return e2eStack{l: l, ops: ops}
}

// restartService builds a fresh Service over the same database, as after a daemon restart.
func restartService(be *buildEnv) {
	be.build()
	be.svc.SetIsolatedCapabilityProbe(func(context.Context, domain.IsolationReq) (bool, string) { return true, "" })
	be.svc.SetIsolatedCapabilityAdvertiser(func(context.Context) []domain.IsolatedCapability {
		return []domain.IsolatedCapability{{Profile: domain.IsolationProfileKataOffline, Token: "isolation.v1.kata_offline",
			VMM: "qemu", VsockNetnsVerified: true}}
	})
}

func e2eStep(b domain.IsolatedBinding) []service.IsolatedOfflineStep {
	return []service.IsolatedOfflineStep{{Name: "build", Image: "img@sha256:" + reconDigest, Argv: []string{"make"},
		Final: true, Attempt: int(b.Attempt), Profile: int32(b.Isolation.Profile)}}
}

func quarantined(t *testing.T, be *buildEnv, ex domain.IsolatedExecutor) bool {
	t.Helper()
	q, err := ex.IsolatedQuarantined(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return q || caps(t, be) == 0
}

// (a) Sink recovery across two restarts with the real backend.
func TestRealOpsSinkRecoveryAfterTwoRestarts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, ex := reconEnv(t)
	h := newE2EHost(t)
	sink := &e2eSink{down: true, objects: map[string]bool{}}
	b := execClaim(t, be, "a1")
	const gen = "e2e-a1"

	st := newE2EStack(t, h, sink)
	run := service.IsolatedRun{Launcher: schedik.Launcher{L: st.l}, Ops: st.ops, Sink: st.ops,
		PolicyAllows: allowPolicy, NewGeneration: func() string { return gen }}
	if err := be.svc.RunIsolatedOffline(ctx, b.MemberJobID, e2eStep(b), run); err == nil {
		t.Fatal("upload with the sink down reported success")
	} else if !strings.Contains(err.Error(), "upload") {
		t.Fatal(err)
	}
	a := record(t, be, b)
	if a.JobState != domain.JobRunning.String() {
		t.Fatalf("after lost upload: %+v", a)
	}
	// The immediate teardown observed C through the retained handle and persisted
	// verified_closed BEFORE closing the handle and removing C.
	if !h.dumpedBeforeClose[gen] || h.stateAtClose[gen] != ik.NetNSVerifiedClosed {
		t.Fatalf("dumped before close %v, state at close %q", h.dumpedBeforeClose[gen], h.stateAtClose[gen])
	}
	if pathExists(h.nsPath(gen)) || len(h.rt.live) != 0 {
		t.Fatal("runtime resources left after the immediate teardown")
	}
	if got := h.stagedFiles(); len(got) != 1 || got[0] != filepath.Join(b.MemberJobID, gen+".tar") {
		t.Fatalf("staged %v", got)
	}
	if quarantined(t, be, ex) {
		t.Fatal("verified teardown after a lost upload quarantined the node")
	}

	// Restart 1: sink still down, C already gone.
	restartService(be)
	st = newE2EStack(t, h, sink)
	err := be.svc.ReconcileIsolated(ctx, st.ops)
	if !errors.Is(err, service.ErrIsolatedUploadPending) {
		t.Fatalf("restart 1: %v", err)
	}
	if a := record(t, be, b); a.JobState != domain.JobRunning.String() {
		t.Fatalf("restart 1: %+v", a)
	}
	if len(h.stagedFiles()) != 1 || h.netnsState(gen) != ik.NetNSVerifiedClosed {
		t.Fatalf("restart 1 lost staging %v or netns state %q", h.stagedFiles(), h.netnsState(gen))
	}
	if quarantined(t, be, ex) {
		t.Fatal("restart 1: false quarantine")
	}

	// Restart 2: sink recovers.
	sink.mu.Lock()
	sink.down = false
	sink.mu.Unlock()
	restartService(be)
	st = newE2EStack(t, h, sink)
	if err := be.svc.ReconcileIsolated(ctx, st.ops); err != nil {
		t.Fatal("restart 2:", err)
	}
	a = record(t, be, b)
	if a.JobState != domain.JobDone.String() || a.CleanupStatus != domain.CleanupVerified ||
		!domain.ReceiptMatchesDigest(a.SinkReceipt, sink.last) {
		t.Fatalf("restart 2: %+v", a)
	}
	if sink.uploads != 1 {
		t.Fatalf("uploads %d", sink.uploads)
	}
	if len(h.stagedFiles()) != 0 || h.netnsState(gen) != "" {
		t.Fatalf("restart 2 left staging %v or netns state %q", h.stagedFiles(), h.netnsState(gen))
	}
	if quarantined(t, be, ex) {
		t.Fatal("restart 2: quarantined")
	}
}

// (b) Crash after BeginIsolatedSandbox, before NetNS.Create: never created, cleanly finished.
func TestRealOpsCrashBeforeNamespaceCreation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, ex := reconEnv(t)
	h := newE2EHost(t)
	b := reconClaim(t, be, ex, "b1", false) // gen g-b1 persisted, nothing allocated
	if pathExists(h.nsPath("g-b1")) || h.netnsState("g-b1") != "" {
		t.Fatal("setup")
	}
	restartService(be)
	st := newE2EStack(t, h, nil)
	if err := be.svc.ReconcileIsolated(ctx, st.ops); err != nil {
		t.Fatal(err)
	}
	a := record(t, be, b)
	if a.JobState != domain.JobFailed.String() || a.ErrorCode != domain.CodeDaemonRestarted ||
		a.CleanupStatus != domain.CleanupVerified || a.FailedPreExecution {
		t.Fatalf("%+v", a)
	}
	if quarantined(t, be, ex) {
		t.Fatal("false quarantine for a never-created namespace")
	}
}

// (c) Unexplained missing path: allocated but no verified closure, and a released row whose
// path and record both vanished, fail closed and quarantine.
func TestRealOpsUnexplainedMissingNamespaceFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, released := range []bool{false, true} {
		be, ex := reconEnv(t)
		h := newE2EHost(t)
		b := reconClaim(t, be, ex, "c1", released)
		if !released {
			// allocated written (write-ahead before Create), then C vanished unobserved
			if err := os.MkdirAll(h.state, 0o700); err != nil {
				t.Fatal(err)
			}
			rec := `{"generation":"g-c1","ns_path":"` + h.nsPath("g-c1") + `","state":"allocated","observed_vsock_listeners":0}`
			if err := os.WriteFile(filepath.Join(h.state, "g-c1.json"), []byte(rec), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		restartService(be)
		st := newE2EStack(t, h, nil)
		if err := be.svc.ReconcileIsolated(ctx, st.ops); err == nil {
			t.Fatalf("released=%v: unexplained missing netns reconciled clean", released)
		}
		a := record(t, be, b)
		if a.CleanupStatus != domain.CleanupFailed {
			t.Fatalf("released=%v: %+v", released, a)
		}
		if !quarantined(t, be, ex) {
			t.Fatalf("released=%v: not quarantined", released)
		}
		if !released && h.netnsState("g-c1") != ik.NetNSAllocated {
			t.Fatal("allocated record of a cleanup-failed row removed")
		}
	}
}

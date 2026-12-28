package service_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// fakeSandbox is a harmless stand-in for a launched Kata sandbox: it records whether the
// workload was ever released and never runs anything.
type fakeSandbox struct {
	l        *fakeLauncher
	b        domain.IsolatedBinding
	gen, tok string
}

func (f *fakeSandbox) Verify(context.Context) (string, string, error) {
	if f.l.verifyErr != nil {
		return "", "", f.l.verifyErr
	}
	return passedEvidenceGen(f.b, f.gen), hypervisor, nil
}

func (f *fakeSandbox) Release(_ context.Context, token string) error {
	if token != f.tok {
		return errors.New("wrong token")
	}
	f.l.released = append(f.l.released, f.gen)
	return nil
}

func (f *fakeSandbox) Wait(ctx context.Context) error {
	if f.l.onWait != nil {
		f.l.onWait()
	}
	return ctx.Err()
}
func (f *fakeSandbox) Kill(context.Context) error { f.l.killed++; return nil }
func (f *fakeSandbox) Output(context.Context) (string, error) {
	return reconDigest, nil
}

type fakeLauncher struct {
	b         domain.IsolatedBinding
	verifyErr error
	onWait    func()
	launched  []string
	released  []string
	killed    int
}

func (f *fakeLauncher) Launch(_ context.Context, _, gen string, _ service.IsolatedOfflineStep, token string) (service.IsolatedSandbox, error) {
	f.launched = append(f.launched, gen)
	return &fakeSandbox{l: f, b: f.b, gen: gen, tok: token}, nil
}

type fakeIsoSink struct {
	err    error
	before func()
	n      int
}

func (f *fakeIsoSink) Upload(ctx context.Context, _, _, _, _ string) (string, error) {
	f.n++
	if f.before != nil {
		f.before()
	}
	if f.err != nil {
		return "", f.err
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return validReceipt, nil
}

func execClaim(t *testing.T, be *buildEnv, headJob string) domain.IsolatedBinding {
	t.Helper()
	b, raw := isoReq(be, "head", headJob, 1, 1)
	if res, err := be.svc.AdmitIsolatedPlacement(context.Background(), "head", b, raw, false, false); err != nil || res.Outcome != domain.AdmitAdmitted {
		t.Fatalf("admit %s: %+v %v", headJob, res, err)
	}
	if err := be.svc.PreExecuteIsolated(context.Background(), b.MemberJobID); err != nil {
		t.Fatal(err)
	}
	return b
}

func twoSteps() []service.IsolatedOfflineStep {
	return []service.IsolatedOfflineStep{
		{Name: "build", Image: "img@sha256:" + reconDigest, Argv: []string{"make"}, Profile: domain.IsolationProfileKataOffline},
		{Name: "test", Image: "img@sha256:" + reconDigest, Argv: []string{"make", "test"}, Profile: domain.IsolationProfileKataOffline, Final: true},
	}
}

func seqGen() func() string {
	n := 0
	return func() string { n++; return fmt.Sprintf("x-%d", n) }
}

func record(t *testing.T, be *buildEnv, b domain.IsolatedBinding) *domain.StoredIsolatedAttempt {
	t.Helper()
	r, err := be.svc.ResolveOrFenceIsolated(context.Background(), "head", b)
	if err != nil {
		t.Fatal(err)
	}
	return r.Attempt
}

func allowPolicy() bool { return true }

// Happy path: two steps, each verified and released through the fence, evidence of both steps
// kept after the receipt, verified teardown, done.
func TestRunIsolatedOfflineHappyPath(t *testing.T) {
	t.Parallel()
	be, _ := reconEnv(t)
	b := execClaim(t, be, "e1")
	l := &fakeLauncher{b: b}
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
	run := service.IsolatedRun{Launcher: l, Ops: ops, Sink: &fakeIsoSink{}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
	if err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, twoSteps(), run); err != nil {
		t.Fatal(err)
	}
	a := record(t, be, b)
	if a.JobState != domain.JobDone.String() || a.CleanupStatus != domain.CleanupVerified || a.SinkReceipt == "" {
		t.Fatalf("record: %+v", a)
	}
	if strings.Count(a.IsolationEvidence, `"sandbox_generation"`) != 2 || len(l.released) != 2 {
		t.Fatalf("evidence %s, released %v", a.IsolationEvidence, l.released)
	}
}

// A failed live verification never releases the workload; the job fails after teardown.
func TestRunIsolatedOfflineVerificationFailureNeverReleases(t *testing.T) {
	t.Parallel()
	for _, why := range []string{"unsupported VMM firecracker", "missing kvm-vcpu fd", "guest route via eth0",
		"foreign vsock fd", "virtiofsd export not read-only", "host root vsock sysctl drift"} {
		be, _ := reconEnv(t)
		b := execClaim(t, be, "v1")
		l := &fakeLauncher{b: b, verifyErr: errors.New(why)}
		ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
		run := service.IsolatedRun{Launcher: l, Ops: ops, Sink: &fakeIsoSink{}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
		if err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, twoSteps(), run); err == nil {
			t.Fatalf("%s: run succeeded", why)
		}
		if len(l.released) != 0 || l.killed != 1 {
			t.Fatalf("%s: released %v killed %d", why, l.released, l.killed)
		}
		if a := record(t, be, b); a.JobState != domain.JobFailed.String() || a.FailedPreExecution {
			t.Fatalf("%s: record %+v", why, a)
		}
	}
}

// A refusing live policy at the fence aborts without release.
func TestRunIsolatedOfflineFenceRefusalNeverReleases(t *testing.T) {
	t.Parallel()
	be, _ := reconEnv(t)
	b := execClaim(t, be, "f1")
	l := &fakeLauncher{b: b}
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
	run := service.IsolatedRun{Launcher: l, Ops: ops, Sink: &fakeIsoSink{}, PolicyAllows: func() bool { return false }, NewGeneration: seqGen()}
	if err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, twoSteps(), run); err == nil {
		t.Fatal("refused fence reported success")
	}
	if len(l.released) != 0 {
		t.Fatalf("released %v", l.released)
	}
}

// Forbidden host surfaces are refused before any sandbox is launched.
func TestRunIsolatedOfflineRefusesHostSurfaces(t *testing.T) {
	t.Parallel()
	for name, mut := range map[string]func(*service.IsolatedOfflineStep){
		"host_shares":    func(s *service.IsolatedOfflineStep) { s.HostShares = []string{"/srv"} },
		"volumes":        func(s *service.IsolatedOfflineStep) { s.Volumes = []string{"/data:/data"} },
		"caches":         func(s *service.IsolatedOfflineStep) { s.Caches = []string{"sccache"} },
		"gpu":            func(s *service.IsolatedOfflineStep) { s.DeviceClasses = []string{"gpu"} },
		"remote_devices": func(s *service.IsolatedOfflineStep) { s.RemoteDevices = []string{"r1"} },
		"workspace":      func(s *service.IsolatedOfflineStep) { s.ReuseWorkspace = true },
		"network":        func(s *service.IsolatedOfflineStep) { s.Network = "bridge" },
	} {
		steps := twoSteps()
		mut(&steps[0])
		if err := service.ValidateOfflineIsolatedStep(steps[0]); !errors.Is(err, service.ErrIsolatedSurfaceRefused) {
			t.Fatalf("%s: %v", name, err)
		}
		be, _ := reconEnv(t)
		b := execClaim(t, be, "s1")
		l := &fakeLauncher{b: b}
		run := service.IsolatedRun{Launcher: l, Ops: &fakeOps{teardownOK: true, uploads: map[string]string{}},
			Sink: &fakeIsoSink{}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
		if err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, steps, run); !errors.Is(err, service.ErrIsolatedSurfaceRefused) {
			t.Fatalf("%s: run %v", name, err)
		}
		if len(l.launched) != 0 {
			t.Fatalf("%s: launched %v", name, l.launched)
		}
	}
}

// A cancel arriving while the workload runs kills it and finishes cancelled (may have run).
func TestRunIsolatedOfflineCancelWhileRunning(t *testing.T) {
	t.Parallel()
	be, _ := reconEnv(t)
	b := execClaim(t, be, "c1")
	ctx, cancel := context.WithCancel(context.Background())
	l := &fakeLauncher{b: b, onWait: cancel}
	run := service.IsolatedRun{Launcher: l, Ops: &fakeOps{teardownOK: true, uploads: map[string]string{}},
		Sink: &fakeIsoSink{}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
	if err := be.svc.RunIsolatedOffline(ctx, b.MemberJobID, twoSteps(), run); err == nil {
		t.Fatal("cancelled run reported success")
	}
	if a := record(t, be, b); a.JobState != domain.JobCancelled.String() || a.FailedPreExecution || l.killed != 1 {
		t.Fatalf("record %+v killed %d", a, l.killed)
	}
}

// A cancel after the final success intent committed loses: the job still finishes done.
func TestRunIsolatedOfflineCommittedSuccessBeatsLateCancel(t *testing.T) {
	t.Parallel()
	be, _ := reconEnv(t)
	b := execClaim(t, be, "c2")
	ctx, cancel := context.WithCancel(context.Background())
	sink := &fakeIsoSink{before: cancel}
	run := service.IsolatedRun{Launcher: &fakeLauncher{b: b}, Ops: &fakeOps{teardownOK: true, uploads: map[string]string{}},
		Sink: sink, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
	if err := be.svc.RunIsolatedOffline(ctx, b.MemberJobID, twoSteps(), run); err != nil {
		t.Fatal(err)
	}
	if a := record(t, be, b); a.JobState != domain.JobDone.String() {
		t.Fatalf("record %+v", a)
	}
}

// A lost upload reply leaves the committed success running; startup reconciliation finishes it
// done by (sink_key, digest) instead of failing it.
func TestRunIsolatedOfflineUploadCrashReconciled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, _ := reconEnv(t)
	b := execClaim(t, be, "u1")
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
	run := service.IsolatedRun{Launcher: &fakeLauncher{b: b}, Ops: ops,
		Sink: &fakeIsoSink{err: errors.New("connection reset")}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
	if err := be.svc.RunIsolatedOffline(ctx, b.MemberJobID, twoSteps(), run); err == nil {
		t.Fatal("lost upload reported success")
	}
	if a := record(t, be, b); a.JobState != domain.JobRunning.String() {
		t.Fatalf("record after lost upload %+v", a)
	}
	if err := be.svc.ReconcileIsolated(ctx, ops); err != nil {
		t.Fatal(err)
	}
	if a := record(t, be, b); a.JobState != domain.JobDone.String() || a.CleanupStatus != domain.CleanupVerified {
		t.Fatalf("record after reconcile %+v", a)
	}
	if ops.uploads[b.MemberJobID] != "isolated/"+b.MemberJobID+"@"+reconDigest {
		t.Fatalf("reconciled upload %v", ops.uploads)
	}
}

// Committed success + verified receipt + failed teardown: done with cleanup failed, node
// quarantined (nothing advertised) until a verified teardown lifts it.
func TestRunIsolatedOfflineDoneWithFailedCleanupQuarantines(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, ex := reconEnv(t)
	b := execClaim(t, be, "q1")
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
	steps := twoSteps()[1:]
	run := service.IsolatedRun{Launcher: &fakeLauncher{b: b}, Ops: ops, Sink: &fakeIsoSink{}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
	ops.teardownOK = false
	if err := be.svc.RunIsolatedOffline(ctx, b.MemberJobID, steps, run); err != nil {
		t.Fatal(err)
	}
	a := record(t, be, b)
	if a.JobState != domain.JobDone.String() || a.CleanupStatus != domain.CleanupFailed || a.SinkReceipt == "" {
		t.Fatalf("record %+v", a)
	}
	if q, _ := ex.IsolatedQuarantined(ctx); !q || caps(t, be) != 0 {
		t.Fatal("failed cleanup did not quarantine")
	}
	ops.teardownOK = true
	if err := be.svc.ReconcileIsolated(ctx, ops); err != nil {
		t.Fatal(err)
	}
	if q, _ := ex.IsolatedQuarantined(ctx); q {
		t.Fatal("verified teardown did not lift the quarantine")
	}
	if a := record(t, be, b); a.JobState != domain.JobDone.String() || a.CleanupStatus != domain.CleanupVerified {
		t.Fatalf("record after recovery %+v", a)
	}
}

// A step that differs from the admitted binding is refused before anything is launched.
func TestRunIsolatedOfflineStepDriftNeverLaunches(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		admitted string // inference endpoint; "" is KATA_OFFLINE
		profile  int32
		endpoint string
	}{
		"offline job, inference step": {"", domain.IsolationProfileKataInference, "main"},
		"offline job, endpoint only":  {"", domain.IsolationProfileKataOffline, "main"},
		"inference job, offline step": {"main", domain.IsolationProfileKataOffline, ""},
		"endpoint A, step B":          {"main", domain.IsolationProfileKataInference, "other"},
	} {
		t.Run(name, func(t *testing.T) {
			be, _ := reconEnv(t)
			var b domain.IsolatedBinding
			if tc.admitted == "" {
				b = execClaim(t, be, "d1")
			} else {
				be = inferenceEnv(t)
				be.svc.SetInferenceCeilings(inferenceCeilings())
				var raw []byte
				b, raw = inferenceReq(be, "d1", tc.admitted)
				if res, err := be.svc.AdmitIsolatedPlacement(context.Background(), "head", b, raw, false, false); err != nil || res.Outcome != domain.AdmitAdmitted {
					t.Fatalf("admit: %+v %v", res, err)
				}
				if err := be.svc.PreExecuteIsolated(context.Background(), b.MemberJobID); err != nil {
					t.Fatal(err)
				}
			}
			// The first step matches; only the second drifts.
			steps := twoSteps()
			steps[0].Profile, steps[0].InferenceEndpoint = b.Isolation.Profile, b.Isolation.InferenceEndpoint
			steps[1].Profile, steps[1].InferenceEndpoint = tc.profile, tc.endpoint
			l := &fakeLauncher{b: b}
			run := service.IsolatedRun{Launcher: l, Ops: &fakeOps{teardownOK: true, uploads: map[string]string{}},
				Sink: &fakeIsoSink{}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
			err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, steps, run)
			if !errors.Is(err, domain.ErrIsolatedFenceRefused) || len(l.launched) != 0 {
				t.Fatalf("drift: err %v, launched %v", err, l.launched)
			}
		})
	}
}

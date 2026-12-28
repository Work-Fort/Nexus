package service_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const reconDigest = "abababababababababababababababababababababababababababababababab"

type fakeOps struct {
	mu         sync.Mutex
	teardownOK bool
	orphanErr  error
	uploadErr  error
	uploads    map[string]string
	torn       []string
	discarded  []string
	discardErr error
	cleanErr   error
	cleaned    [][2]string // staged keys CleanStaged was asked to keep, probed by cleanProbe
	cleanProbe [][2]string
	cleanRuns  int

	netnsCleanRuns int
	netnsCleanErr  error
	netnsKeep      func(gen string) bool
}

func (f *fakeOps) CleanStaged(_ context.Context, keep func(id, gen string) bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanRuns++
	for _, k := range f.cleanProbe {
		if keep(k[0], k[1]) {
			f.cleaned = append(f.cleaned, k)
		}
	}
	return f.cleanErr
}

func (f *fakeOps) CleanNetNSState(_ context.Context, keep func(gen string) bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netnsCleanRuns++
	f.netnsKeep = keep
	return f.netnsCleanErr
}

func (f *fakeOps) Teardown(_ context.Context, id, _ string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.torn = append(f.torn, id)
	return f.teardownOK, nil
}

func (f *fakeOps) ReconcileUpload(_ context.Context, id, _, key, digest string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.uploadErr != nil {
		return "", f.uploadErr
	}
	f.uploads[id] = key + "@" + digest
	return validReceipt, nil
}

func (f *fakeOps) DiscardStaged(_ context.Context, id, gen string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.discarded = append(f.discarded, id+"/"+gen)
	return f.discardErr
}

func (f *fakeOps) CleanOrphans(context.Context) error { return f.orphanErr }

func reconEnv(t *testing.T) (*buildEnv, domain.IsolatedExecutor) {
	t.Helper()
	be := newBuildEnv(t, 24)
	be.cfg.MachineName = "member-a"
	be.member()
	be.svc.SetIsolatedCapabilityProbe(func(context.Context, domain.IsolationReq) (bool, string) { return true, "" })
	be.svc.SetIsolatedCapabilityAdvertiser(func(context.Context) []domain.IsolatedCapability {
		return []domain.IsolatedCapability{{Profile: domain.IsolationProfileKataOffline, Token: "isolation.v1.kata_offline",
			VMM: "qemu", VsockNetnsVerified: true}}
	})
	ex, ok := be.store.(domain.IsolatedExecutor)
	if !ok {
		t.Fatal("store is not an isolated executor")
	}
	return be, ex
}

func reconClaim(t *testing.T, be *buildEnv, ex domain.IsolatedExecutor, headJob string, release bool) domain.IsolatedBinding {
	t.Helper()
	ctx := context.Background()
	b, raw := isoReq(be, "head", headJob, 1, 1)
	if res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false); err != nil || res.Outcome != domain.AdmitAdmitted {
		t.Fatalf("admit %s: %+v %v", headJob, res, err)
	}
	if err := be.svc.PreExecuteIsolated(ctx, b.MemberJobID); err != nil {
		t.Fatal(err)
	}
	gen := "g-" + headJob
	if err := ex.BeginIsolatedSandbox(ctx, b.MemberJobID, gen); err != nil {
		t.Fatal(err)
	}
	if release {
		if err := ex.AppendIsolatedEvidence(ctx, b.MemberJobID, passedEvidenceGen(b, gen), hypervisor); err != nil {
			t.Fatal(err)
		}
		if err := ex.ReleaseIsolatedWorkload(ctx, b.MemberJobID, gen, func() bool { return true }); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func caps(t *testing.T, be *buildEnv) int {
	t.Helper()
	_, c, err := be.svc.IsolatedCapabilities(context.Background(), "head")
	if err != nil {
		t.Fatal(err)
	}
	return len(c)
}

// Restart: an unreleased and a released job with unknown outcome fail as daemon_restarted (not
// before execution, never re-pending); a committed success finishes done through its upload.
func TestReconcileIsolatedRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, ex := reconEnv(t)
	pre := reconClaim(t, be, ex, "r1", false)
	post := reconClaim(t, be, ex, "r2", true)
	won := reconClaim(t, be, ex, "r3", true)
	if err := ex.CommitIsolatedFinalSuccess(ctx, won.MemberJobID, "g-r3", "sink/r3", reconDigest); err != nil {
		t.Fatal(err)
	}
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
	if err := be.svc.ReconcileIsolated(ctx, ops); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	for _, b := range []domain.IsolatedBinding{pre, post} {
		r, err := be.svc.ResolveOrFenceIsolated(ctx, "head", b)
		if err != nil || r.Attempt.JobState != domain.JobFailed.String() || r.Attempt.ErrorCode != domain.CodeDaemonRestarted ||
			r.Attempt.FailedPreExecution || r.Attempt.CleanupStatus != domain.CleanupVerified {
			t.Fatalf("%s after restart: %+v %v", b.MemberJobID, r, err)
		}
	}
	r, err := be.svc.ResolveOrFenceIsolated(ctx, "head", won)
	if err != nil || r.Outcome != domain.ResolveAdmittedCompleted || r.Attempt.SinkReceipt == "" {
		t.Fatalf("committed success after restart: %+v %v", r, err)
	}
	if ops.uploads[won.MemberJobID] != "sink/r3@"+reconDigest {
		t.Fatalf("upload not reconciled by sink key and digest: %v", ops.uploads)
	}
	if caps(t, be) != 1 {
		t.Fatal("clean reconciliation left the node quarantined")
	}
}

// A failed teardown finishes the job with cleanup failed and quarantines the node; a later
// verified teardown lifts it through the monotonic cleanup update.
func TestReconcileIsolatedFailedTeardownQuarantines(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, ex := reconEnv(t)
	b := reconClaim(t, be, ex, "t1", true)
	ops := &fakeOps{teardownOK: false, uploads: map[string]string{}}
	if err := be.svc.ReconcileIsolated(ctx, ops); err == nil {
		t.Fatal("failed teardown reported success")
	}
	if caps(t, be) != 0 {
		t.Fatal("advertised with a failed teardown")
	}
	r, _ := be.svc.ResolveOrFenceIsolated(ctx, "head", b)
	if r.Attempt.JobState != domain.JobFailed.String() || r.Attempt.CleanupStatus != domain.CleanupFailed {
		t.Fatalf("record: %+v", r.Attempt)
	}
	if q, _ := ex.IsolatedQuarantined(ctx); !q {
		t.Fatal("ledger not quarantined")
	}
	ops.teardownOK = true
	if err := be.svc.ReconcileIsolated(ctx, ops); err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if q, _ := ex.IsolatedQuarantined(ctx); q {
		t.Fatal("verified teardown did not lift the ledger quarantine")
	}
}

// An orphan cleanup failure quarantines the node: nothing is advertised.
func TestReconcileIsolatedOrphanFailureQuarantines(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, _ := reconEnv(t)
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}, orphanErr: errors.New("mount busy")}
	if err := be.svc.ReconcileIsolated(ctx, ops); err == nil {
		t.Fatal("orphan failure reported success")
	}
	if caps(t, be) != 0 {
		t.Fatal("advertised after orphan cleanup failed")
	}
}

// Without a sandbox backend, a node with nothing to reconcile starts clean; one with an
// isolated row left to reconcile is quarantined.
func TestReconcileIsolatedNoBackend(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, _ := reconEnv(t)
	if err := be.svc.ReconcileIsolated(ctx, nil); err != nil {
		t.Fatalf("empty ledger without backend: %v", err)
	}
	if caps(t, be) == 0 {
		t.Fatal("empty ledger without backend quarantined the node")
	}
	execClaim(t, be, "n1")
	if err := be.svc.ReconcileIsolated(ctx, nil); err == nil {
		t.Fatal("row without backend reported success")
	}
	if caps(t, be) != 0 {
		t.Fatal("advertised with an unreconciled row and no backend")
	}
}

// Durable child netns state is kept for running rows and rows whose cleanup failed, and a
// failed state cleanup quarantines the node.
func TestReconcileIsolatedNetNSStateKeepSet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, ex := reconEnv(t)
	reconClaim(t, be, ex, "hj-run", false)
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
	if err := be.svc.ReconcileIsolated(ctx, ops); err != nil {
		t.Fatal(err)
	}
	// the unreleased row was finished failed/daemon_restarted with verified cleanup: not kept
	if ops.netnsCleanRuns != 1 || ops.netnsKeep == nil || ops.netnsKeep("g-hj-run") {
		t.Fatalf("runs %d, finished row kept", ops.netnsCleanRuns)
	}
	// a teardown that keeps failing leaves a cleanup-failed row whose state is kept
	reconClaim(t, be, ex, "hj-fail", true)
	ops = &fakeOps{teardownOK: false, uploads: map[string]string{}}
	if err := be.svc.ReconcileIsolated(ctx, ops); err == nil {
		t.Fatal("failed teardown reported success")
	}
	if !ops.netnsKeep("g-hj-fail") || ops.netnsKeep("g-hj-run") {
		t.Fatal("cleanup-failed generation not kept, or finished one kept")
	}
	// a failed state cleanup quarantines even with clean rows
	be2, _ := reconEnv(t)
	ops = &fakeOps{teardownOK: true, uploads: map[string]string{}, netnsCleanErr: errors.New("EIO")}
	if err := be2.svc.ReconcileIsolated(ctx, ops); err == nil {
		t.Fatal("netns state cleanup failure reported success")
	}
	if caps(t, be2) != 0 {
		t.Fatal("advertised after netns state cleanup failed")
	}
}

// Startup reconciliation durably revokes every inference channel grant left active by the
// prior daemon lifetime, before any row is reconciled.
func TestReconcileIsolatedRevokesStaleChannelGrants(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be := inferenceEnv(t)
	be.svc.SetInferenceCeilings(inferenceCeilings())
	ex := be.store.(domain.IsolatedExecutor)
	b, raw := inferenceReq(be, "r1", "main")
	if res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false); err != nil || res.Outcome != domain.AdmitAdmitted {
		t.Fatalf("admit: %+v %v", res, err)
	}
	if err := be.svc.PreExecuteIsolated(ctx, b.MemberJobID); err != nil {
		t.Fatal(err)
	}
	if err := ex.BeginIsolatedSandbox(ctx, b.MemberJobID, "g-r1"); err != nil {
		t.Fatal(err)
	}
	gs, ok := be.store.(domain.ChannelGrantStore)
	if !ok {
		t.Fatal("store is not a channel grant store")
	}
	g := domain.ChannelGrant{SandboxGeneration: "g-r1", MemberJobID: b.MemberJobID, Attempt: int(b.Attempt),
		Endpoint: "main", Route: "/v1/chat/completions", Models: []string{"m1"}, MaxTokens: 10,
		RequestBudget: 1, TokenBudget: 10, MaxConcurrency: 1}
	if err := gs.CreateChannelGrant(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := ex.AppendIsolatedEvidence(ctx, b.MemberJobID, inferenceEvidence(b, "g-r1", "main"), hypervisor); err != nil {
		t.Fatal(err)
	}
	if err := ex.ReleaseIsolatedWorkload(ctx, b.MemberJobID, "g-r1", func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := gs.CheckChannelGrant(ctx, b.MemberJobID, "g-r1", int(b.Attempt), true); err != nil {
		t.Fatalf("grant before restart: %v", err)
	}
	if err := be.svc.ReconcileIsolated(ctx, &fakeOps{teardownOK: true, uploads: map[string]string{}}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got, err := gs.CheckChannelGrant(ctx, b.MemberJobID, "g-r1", int(b.Attempt), false)
	if !errors.Is(err, domain.ErrChannelGrantRevoked) || got.State != domain.ChannelGrantRevoked || got.Reason != "daemon restart" {
		t.Fatalf("stale grant survived restart: %+v %v", got, err)
	}
}

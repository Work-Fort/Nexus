package service_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// Malformed step plans are refused before anything is launched, and no generation is torn down.
func TestRunIsolatedOfflineRejectsBadPlans(t *testing.T) {
	t.Parallel()
	two := func(f0, f1 bool) []service.IsolatedOfflineStep {
		s := twoSteps()
		s[0].Final, s[1].Final = f0, f1
		return s
	}
	for name, steps := range map[string][]service.IsolatedOfflineStep{
		"empty":           nil,
		"two finals":      two(true, true),
		"final not last":  two(true, false),
		"no final at all": two(false, false),
	} {
		be, _ := reconEnv(t)
		b := execClaim(t, be, "p1")
		l := &fakeLauncher{b: b}
		ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
		run := service.IsolatedRun{Launcher: l, Ops: ops, Sink: &fakeIsoSink{}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
		if err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, steps, run); !errors.Is(err, service.ErrIsolatedStepPlan) {
			t.Fatalf("%s: %v", name, err)
		}
		if len(l.launched) != 0 || len(ops.torn) != 0 {
			t.Fatalf("%s: launched %v torn %v", name, l.launched, ops.torn)
		}
		if a := record(t, be, b); a.JobState != domain.JobFailed.String() {
			t.Fatalf("%s: %+v", name, a)
		}
	}
}

// After the Gate 2 claim, a latched quarantine refuses launch/release even under a permissive
// policy, and the job never finishes done.
func TestRunIsolatedOfflineQuarantineLatchBeatsPolicy(t *testing.T) {
	t.Parallel()
	be, _ := reconEnv(t)
	b := execClaim(t, be, "q1")
	be.svc.QuarantineIsolated("test latch")
	l := &fakeLauncher{b: b}
	run := service.IsolatedRun{Launcher: l, Ops: &fakeOps{teardownOK: true, uploads: map[string]string{}},
		Sink: &fakeIsoSink{}, PolicyAllows: func() bool { return true }, NewGeneration: seqGen()}
	if err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, twoSteps(), run); err == nil {
		t.Fatal("quarantined run succeeded")
	}
	if len(l.released) != 0 || len(l.launched) != 0 {
		t.Fatalf("launched %v released %v", l.launched, l.released)
	}
	if a := record(t, be, b); a.JobState == domain.JobDone.String() {
		t.Fatalf("finished done while quarantined: %+v", a)
	}
}

// A failed cleanup row in the ledger (DB quarantine) also refuses release under a permissive
// policy, latched only mid-run (after the step was launched and verified).
func TestRunIsolatedOfflineDBQuarantineBeatsPolicy(t *testing.T) {
	t.Parallel()
	be, ex := reconEnv(t)
	b := execClaim(t, be, "q2")
	other := reconClaim(t, be, ex, "q3", false)
	l := &fakeLauncher{b: b}
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
	sb := &hookLauncher{fakeLauncher: l, afterLaunch: func() {
		if err := ex.(domain.IsolatedLedger).FinishIsolated(context.Background(), other.MemberJobID, domain.JobFailed.String(), "x", false, domain.CleanupFailed); err != nil {
			t.Error(err)
		}
	}}
	run := service.IsolatedRun{Launcher: sb, Ops: ops, Sink: &fakeIsoSink{}, PolicyAllows: func() bool { return true }, NewGeneration: seqGen()}
	if err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, twoSteps(), run); !errors.Is(err, domain.ErrIsolatedFenceRefused) {
		t.Fatalf("release under DB quarantine: %v", err)
	}
	if len(l.released) != 0 {
		t.Fatalf("released %v", l.released)
	}
	if a := record(t, be, b); a.JobState == domain.JobDone.String() {
		t.Fatalf("finished done while quarantined: %+v", a)
	}
}

type hookLauncher struct {
	*fakeLauncher
	afterLaunch func()
}

func (h *hookLauncher) Launch(ctx context.Context, id, gen string, st service.IsolatedOfflineStep, tok string) (service.IsolatedSandbox, error) {
	sb, err := h.fakeLauncher.Launch(ctx, id, gen, st, tok)
	if h.afterLaunch != nil {
		h.afterLaunch()
	}
	return sb, err
}

// blockingLauncher launches sandboxes whose Wait blocks until Kill (or ctx) and whose Kill is
// safe from any goroutine.
type blockingLauncher struct {
	b       domain.IsolatedBinding
	waiting chan struct{}
	killed  atomic.Int32
	kill    chan struct{}
}

type blockingSandbox struct {
	l   *blockingLauncher
	gen string
	tok string
}

func (l *blockingLauncher) Launch(_ context.Context, _, gen string, _ service.IsolatedOfflineStep, tok string) (service.IsolatedSandbox, error) {
	return &blockingSandbox{l: l, gen: gen, tok: tok}, nil
}
func (s *blockingSandbox) Verify(context.Context) (string, string, error) {
	return passedEvidenceGen(s.l.b, s.gen), hypervisor, nil
}
func (s *blockingSandbox) Release(context.Context, string) error { return nil }
func (s *blockingSandbox) Wait(context.Context) error {
	close(s.l.waiting)
	<-s.l.kill // only Kill unblocks: proves the cancel reached the sandbox, not just ctx
	return errors.New("killed")
}
func (s *blockingSandbox) Kill(context.Context) error {
	if s.l.killed.Add(1) == 1 {
		close(s.l.kill)
	}
	return nil
}
func (s *blockingSandbox) Output(context.Context) (string, error) { return reconDigest, nil }

// Service.CancelIsolated interrupts the exact active run while its Wait blocks: the sandbox is
// killed, torn down, and the job finishes cancelled (may have run).
func TestServiceCancelIsolatedInterruptsActiveRun(t *testing.T) {
	t.Parallel()
	be, _ := reconEnv(t)
	b := execClaim(t, be, "k1")
	l := &blockingLauncher{b: b, waiting: make(chan struct{}), kill: make(chan struct{})}
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
	steps := twoSteps()[1:]
	run := service.IsolatedRun{Launcher: l, Ops: ops, Sink: &fakeIsoSink{}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
	done := make(chan error, 1)
	go func() { done <- be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, steps, run) }()
	select {
	case <-l.waiting:
	case <-time.After(10 * time.Second):
		t.Fatal("workload never waited")
	}
	res, err := be.svc.CancelIsolated(context.Background(), "head", b)
	if err != nil || res.Outcome != domain.CancelRequested {
		t.Fatalf("cancel: %+v %v", res, err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled run reported success")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancel did not interrupt the blocking wait")
	}
	if l.killed.Load() == 0 {
		t.Fatal("sandbox not killed")
	}
	ops.mu.Lock()
	torn := len(ops.torn)
	ops.mu.Unlock()
	if torn == 0 {
		t.Fatal("no teardown")
	}
	if a := record(t, be, b); a.JobState != domain.JobCancelled.String() || a.FailedPreExecution || a.ErrorCode != "" {
		t.Fatalf("record %+v", a)
	}
}

// Service.CancelIsolated after the final success intent answers ALREADY_COMPLETED, interrupts
// nothing, and the job finishes done.
func TestServiceCancelIsolatedAfterCommitCompletes(t *testing.T) {
	t.Parallel()
	be, _ := reconEnv(t)
	b := execClaim(t, be, "k2")
	var res *domain.IsolatedCancelResult
	var cerr error
	sink := &fakeIsoSink{before: func() { res, cerr = be.svc.CancelIsolated(context.Background(), "head", b) }}
	l := &fakeLauncher{b: b}
	run := service.IsolatedRun{Launcher: l, Ops: &fakeOps{teardownOK: true, uploads: map[string]string{}},
		Sink: sink, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
	if err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, twoSteps(), run); err != nil {
		t.Fatal(err)
	}
	if cerr != nil || res == nil || res.Outcome != domain.CancelAlreadyCompleted {
		t.Fatalf("late cancel: %+v %v", res, cerr)
	}
	if a := record(t, be, b); a.JobState != domain.JobDone.String() {
		t.Fatalf("record %+v", a)
	}
}

// An upload failure tears runtime resources down immediately (staged output kept: no discard),
// leaves the committed job running, and restart reconciliation uploads and finishes it done.
func TestRunIsolatedOfflineUploadFailureTearsDownNow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, _ := reconEnv(t)
	b := execClaim(t, be, "u2")
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
	run := service.IsolatedRun{Launcher: &fakeLauncher{b: b}, Ops: ops, Sink: &fakeIsoSink{err: errors.New("sink down")},
		PolicyAllows: allowPolicy, NewGeneration: seqGen()}
	if err := be.svc.RunIsolatedOffline(ctx, b.MemberJobID, twoSteps(), run); err == nil {
		t.Fatal("upload failure reported success")
	}
	if len(ops.torn) != 2 || len(ops.discarded) != 0 { // step 1 teardown + immediate final teardown
		t.Fatalf("torn %v discarded %v", ops.torn, ops.discarded)
	}
	if a := record(t, be, b); a.JobState != domain.JobRunning.String() {
		t.Fatalf("record %+v", a)
	}
	// Restart 1: sink still down -> stays running, staged output kept.
	ops.uploadErr = errors.New("sink down")
	if err := be.svc.ReconcileIsolated(ctx, ops); err == nil {
		t.Fatal("reconcile with the sink down succeeded")
	}
	if a := record(t, be, b); a.JobState != domain.JobRunning.String() || len(ops.discarded) != 0 {
		t.Fatalf("restart 1: %+v discarded %v", a, ops.discarded)
	}
	// Restart 2: sink back -> done, staged output discarded only now.
	ops.uploadErr = nil
	if err := be.svc.ReconcileIsolated(ctx, ops); err != nil {
		t.Fatal(err)
	}
	if a := record(t, be, b); a.JobState != domain.JobDone.String() || len(ops.discarded) != 1 {
		t.Fatalf("restart 2: %+v discarded %v", a, ops.discarded)
	}
}

// Crash after the receipt was recorded, before done: reconciliation reuses the persisted
// receipt without re-uploading.
func TestReconcileIsolatedReusesPersistedReceipt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, ex := reconEnv(t)
	b := reconClaim(t, be, ex, "rr", true)
	if err := ex.CommitIsolatedFinalSuccess(ctx, b.MemberJobID, "g-rr", "sink/rr", reconDigest); err != nil {
		t.Fatal(err)
	}
	if err := ex.RecordIsolatedSinkReceipt(ctx, b.MemberJobID, validReceipt); err != nil {
		t.Fatal(err)
	}
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}, uploadErr: errors.New("must not upload")}
	if err := be.svc.ReconcileIsolated(ctx, ops); err != nil {
		t.Fatal(err)
	}
	if a := record(t, be, b); a.JobState != domain.JobDone.String() || len(ops.uploads) != 0 {
		t.Fatalf("record %+v uploads %v", a, ops.uploads)
	}
}

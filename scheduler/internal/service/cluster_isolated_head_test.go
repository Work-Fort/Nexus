package service_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// fakeIsoPeers answers like members; per-member scripted answers.
type fakeIsoPeers struct {
	mu       sync.Mutex
	caps     map[string][]domain.IsolatedCapability
	capsErr  error
	admit    func(member string, b domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error)
	resolve  func(member string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error)
	cancel   func(member string, b domain.IsolatedBinding) (*domain.IsolatedCancelResult, error)
	admits   int
	cancels  int
	beforeAd func()
	raws     [][]byte
}

func (f *fakeIsoPeers) Capabilities(_ context.Context, m string) ([]domain.IsolatedCapability, error) {
	if f.capsErr != nil {
		return nil, f.capsErr
	}
	return f.caps[m], nil
}

func (f *fakeIsoPeers) AdmitIsolated(_ context.Context, m string, b domain.IsolatedBinding, raw []byte) (*domain.IsolatedAdmitResult, error) {
	f.mu.Lock()
	f.admits++
	f.raws = append(f.raws, append([]byte(nil), raw...))
	f.mu.Unlock()
	if f.beforeAd != nil {
		f.beforeAd()
	}
	return f.admit(m, b)
}

func (f *fakeIsoPeers) ResolveOrFenceIsolated(_ context.Context, m string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
	return f.resolve(m, b)
}

func (f *fakeIsoPeers) CancelIsolated(_ context.Context, m string, b domain.IsolatedBinding) (*domain.IsolatedCancelResult, error) {
	f.mu.Lock()
	f.cancels++
	f.mu.Unlock()
	return f.cancel(m, b)
}

var isoP1 = domain.IsolationReq{Profile: 1}

func headFixture(t *testing.T, retries int, role string) (service.IsolatedHeadStore, *fakeIsoPeers, *service.IsolatedHeadCoordinator, []byte) {
	t.Helper()
	s, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	raw := []byte(`{"id":"hj","isolation":{"profile":1}}`)
	in := domain.IsolatedHeadIntent{HeadJob: "hj", HeadGeneration: 1, Version: 1, RetriesLeft: retries}
	if err := s.CreateIsolatedHeadJob(context.Background(), "hj", raw, isoP1, in); err != nil {
		t.Fatal(err)
	}
	f := &fakeIsoPeers{caps: map[string][]domain.IsolatedCapability{"a": {offlineCap}, "b": {offlineCap}}}
	return s, f, service.NewIsolatedHeadCoordinator(s, f, "head", func() string { return role }), raw
}

var offlineCap = domain.IsolatedCapability{Profile: domain.IsolationProfileKataOffline, Token: "isolation.v1.kata_offline",
	VMM: "qemu", VsockNetnsVerified: true}

func admitWith(status domain.IsolatedAttemptStatus, outcome domain.AdmitIsolatedOutcome) func(string, domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
	return func(_ string, b domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
		a := &domain.StoredIsolatedAttempt{Binding: b, Status: status}
		if status == domain.IsolatedAdmitted {
			a.JobState = "pending"
		}
		return &domain.IsolatedAdmitResult{Outcome: outcome, Attempt: a}, nil
	}
}

func TestIsolatedHeadCapabilityGate(t *testing.T) {
	ctx := context.Background()
	for name, mut := range map[string]func(f *fakeIsoPeers){
		"error":    func(f *fakeIsoPeers) { f.capsErr = errors.New("404") },
		"empty":    func(f *fakeIsoPeers) { f.caps["a"] = nil },
		"mismatch": func(f *fakeIsoPeers) { f.caps["a"] = []domain.IsolatedCapability{{Profile: 2}} },
	} {
		t.Run(name, func(t *testing.T) {
			s, f, c, raw := headFixture(t, 1, "head")
			mut(f)
			f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
			if _, err := c.Dispatch(ctx, "hj", "a", raw, isoP1); !errors.Is(err, service.ErrIsolatedNoCapability) {
				t.Fatalf("err = %v", err)
			}
			if f.admits != 0 {
				t.Fatal("dispatched without capability")
			}
			in, _ := s.IsolatedHeadIntent(ctx, "hj")
			if in.Attempt != 0 {
				t.Fatalf("intent changed: %+v", in)
			}
		})
	}
}

func TestIsolatedHeadAutoRoleRefused(t *testing.T) {
	_, f, c, raw := headFixture(t, 1, "auto")
	f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
	ctx := context.Background()
	if _, err := c.Dispatch(ctx, "hj", "a", raw, isoP1); !errors.Is(err, domain.ErrIsolatedAutoHead) {
		t.Fatalf("dispatch: %v", err)
	}
	if _, err := c.Requeue(ctx, "hj"); !errors.Is(err, domain.ErrIsolatedAutoHead) {
		t.Fatalf("requeue: %v", err)
	}
	if f.admits != 0 {
		t.Fatal("sent under auto role")
	}
}

// Member A fails (admitted, cleanup verified, pre-execution) with no retries left; member B then
// fences; the history still holds A's failure, so no further dispatch.
func TestIsolatedHeadBudgetSurvivesFenceOnOtherMember(t *testing.T) {
	ctx := context.Background()
	s, f, c, raw := headFixture(t, 0, "head")
	f.admit = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
		return &domain.IsolatedAdmitResult{Outcome: domain.AdmitAlreadyAdmitted, Attempt: &domain.StoredIsolatedAttempt{
			Binding: b, Status: domain.IsolatedAdmitted, JobState: "failed", FailedPreExecution: true, CleanupStatus: domain.CleanupVerified,
			ErrorCode: domain.CodeIsolationUnavailable}}, nil
	}
	if _, err := c.Dispatch(ctx, "hj", "a", raw, isoP1); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Dispatch(ctx, "hj", "b", raw, isoP1); !errors.Is(err, service.ErrIsolatedDispatchDenied) {
		t.Fatalf("second dispatch: %v", err)
	}
	// a fence on B for a further attempt recorded in history does not reset A's failure
	in, _ := s.IsolatedHeadIntent(ctx, "hj")
	fb := domain.IsolatedBinding{Head: "head", HeadJob: "hj", HeadGeneration: 1, Member: "b", Attempt: 2,
		MemberJobID: domain.IsolatedMemberJobID("head", "hj", 1, 2)}
	_ = s.RecordIsolatedHistory(ctx, domain.IsolatedHistoryEntry{Binding: fb, Outcome: "FENCED_NEVER_ADMITTED",
		Resolved: &domain.StoredIsolatedAttempt{Binding: fb, Status: domain.IsolatedFencedNeverAdmitted}})
	hist, _ := s.IsolatedHistory(ctx, "hj", 1)
	if err := service.AuthorizeIsolatedDispatch(in, hist); !errors.Is(err, service.ErrIsolatedDispatchDenied) {
		t.Fatalf("authorize after B's fence: %v", err)
	}
	if f.admits != 1 {
		t.Fatalf("admits = %d, want 1", f.admits)
	}
}

func TestIsolatedHeadOperatorCancelThenFenceNoDispatch(t *testing.T) {
	ctx := context.Background()
	_, f, c, raw := headFixture(t, 3, "head")
	f.admit = func(string, domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
		return nil, errors.New("timeout")
	}
	f.resolve = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
		return &domain.IsolatedResolveResult{Outcome: domain.ResolveFencedNeverAdmitted,
			Attempt: &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted}}, nil
	}
	f.cancel = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedCancelResult, error) {
		return &domain.IsolatedCancelResult{Outcome: domain.CancelFencedNeverAdmitted,
			Attempt: &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted}}, nil
	}
	if _, err := c.Dispatch(ctx, "hj", "a", raw, isoP1); err == nil {
		t.Fatal("ambiguous admit reported success")
	}
	if _, err := c.Cancel(ctx, "hj"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resolve(ctx, "hj"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Dispatch(ctx, "hj", "b", raw, isoP1); !errors.Is(err, service.ErrIsolatedDispatchDenied) {
		t.Fatalf("dispatch after cancel+fence: %v", err)
	}
	if f.admits != 1 {
		t.Fatalf("admits = %d", f.admits)
	}
}

func TestIsolatedHeadMemberCancelledNoRetry(t *testing.T) {
	ctx := context.Background()
	_, f, c, raw := headFixture(t, 5, "head")
	f.admit = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
		return &domain.IsolatedAdmitResult{Outcome: domain.AdmitAlreadyAdmitted, Attempt: &domain.StoredIsolatedAttempt{
			Binding: b, Status: domain.IsolatedAdmitted, JobState: "cancelled", CleanupStatus: domain.CleanupVerified}}, nil
	}
	if _, err := c.Dispatch(ctx, "hj", "a", raw, isoP1); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Dispatch(ctx, "hj", "b", raw, isoP1); !errors.Is(err, service.ErrIsolatedDispatchDenied) {
		t.Fatalf("retry after member cancel: %v", err)
	}
}

func TestIsolatedHeadAmbiguousKeepsUncertain(t *testing.T) {
	ctx := context.Background()
	s, f, c, raw := headFixture(t, 3, "head")
	f.admit = func(string, domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
		return nil, errors.New("503")
	}
	f.resolve = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
		// typed answer with an unknown other attempt: rejected, stays uncertain
		other := b
		other.Attempt = 9
		return &domain.IsolatedResolveResult{Outcome: domain.ResolveFencedNeverAdmitted,
			Attempt:       &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted},
			OtherAttempts: []domain.StoredIsolatedAttempt{{Binding: other, Status: domain.IsolatedAdmitted, JobState: "done"}}}, nil
	}
	_, _ = c.Dispatch(ctx, "hj", "a", raw, isoP1)
	if _, err := c.Resolve(ctx, "hj"); !errors.Is(err, service.ErrIsolatedAnswerRejected) {
		t.Fatalf("resolve: %v", err)
	}
	in, _ := s.IsolatedHeadIntent(ctx, "hj")
	if !in.Uncertain {
		t.Fatal("uncertainty cleared")
	}
	if _, err := c.Dispatch(ctx, "hj", "b", raw, isoP1); !errors.Is(err, domain.ErrIsolatedUnresolved) {
		t.Fatalf("dispatch while uncertain: %v", err)
	}
	if _, err := c.Requeue(ctx, "hj"); !errors.Is(err, domain.ErrIsolatedUnresolved) {
		t.Fatalf("requeue while uncertain: %v", err)
	}
	// a fenced record carrying admitted-only fields is contradictory
	f.resolve = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
		return &domain.IsolatedResolveResult{Outcome: domain.ResolveFencedNeverAdmitted,
			Attempt: &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted, SinkReceipt: "{}"}}, nil
	}
	if _, err := c.Resolve(ctx, "hj"); !errors.Is(err, service.ErrIsolatedAnswerRejected) {
		t.Fatalf("contradictory fence: %v", err)
	}
}

// Concurrent cancel vs dispatch: each decision is a CAS on the intent, so either the dispatch
// lands first and the cancel then reaches the dispatched attempt, or the cancel lands first and
// the dispatch is refused. Never a dispatch the cancel did not see.
func TestIsolatedHeadCancelVsDispatchCAS(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		s, f, c, raw := headFixture(t, 1, "head")
		f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
		f.cancel = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedCancelResult, error) {
			return &domain.IsolatedCancelResult{Outcome: domain.CancelRequested,
				Attempt: &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "running"}}, nil
		}
		var wg sync.WaitGroup
		var cancelErr error
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = c.Dispatch(ctx, "hj", "a", raw, isoP1) }()
		go func() { defer wg.Done(); _, cancelErr = c.Cancel(ctx, "hj") }()
		wg.Wait()
		in, _ := s.IsolatedHeadIntent(ctx, "hj")
		if cancelErr != nil && !errors.Is(cancelErr, domain.ErrIsolatedCASConflict) {
			t.Fatalf("cancel: %v", cancelErr)
		}
		if in.CancelRequested && f.admits > 0 && f.cancels == 0 && in.Binding != nil {
			// cancel CAS'd without a binding, and a dispatch still went out afterwards
			t.Fatalf("dispatch after cancel: %+v admits=%d", in, f.admits)
		}
		if f.admits > 1 {
			t.Fatalf("admits = %d", f.admits)
		}
	}
}

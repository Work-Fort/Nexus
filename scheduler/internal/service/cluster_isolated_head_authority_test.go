package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// Only the static head may dispatch: a role that changes away from "head" (member, empty,
// unknown, auto) refuses every head operation with zero sends.
func TestIsolatedHeadRoleTransitionsRefused(t *testing.T) {
	ctx := context.Background()
	for _, role := range []string{"member", "", "unknown", "auto"} {
		t.Run(role, func(t *testing.T) {
			s, f, _, raw := headFixture(t, 1, "head")
			cur := "head"
			c := service.NewIsolatedHeadCoordinator(s, f, "head", func() string { return cur })
			f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
			cur = role
			if _, err := c.Dispatch(ctx, "hj", "a", raw, isoP1); err == nil {
				t.Fatal("dispatch allowed")
			}
			if _, err := c.Resolve(ctx, "hj"); err == nil {
				t.Fatal("resolve allowed")
			}
			if _, err := c.Cancel(ctx, "hj"); err == nil {
				t.Fatal("cancel allowed")
			}
			if _, err := c.Requeue(ctx, "hj"); err == nil {
				t.Fatal("requeue allowed")
			}
			if f.admits != 0 || f.cancels != 0 {
				t.Fatalf("sends: admits %d cancels %d", f.admits, f.cancels)
			}
		})
	}
	for _, role := range []string{"member", "", "unknown", "HEAD", "auto"} {
		if err := domain.RequireStaticHead(role); err == nil {
			t.Fatalf("RequireStaticHead(%q) allowed", role)
		}
	}
	if err := domain.RequireStaticHead(domain.ClusterHead); err != nil {
		t.Fatal(err)
	}
}

// A retry that carries a changed payload or isolation profile is refused before any send; the
// head dispatches only the persisted head job.
func TestIsolatedHeadImmutableInput(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		raw []byte
		iso domain.IsolationReq
	}{
		"changed payload": {raw: []byte(`{"id":"hj","isolation":{"profile":1},"command":["rm"]}`), iso: isoP1},
		"changed profile": {iso: domain.IsolationReq{Profile: 2, InferenceEndpoint: "llm"}},
		"changed vmm":     {iso: domain.IsolationReq{Profile: 1, RequiredVMM: "firecracker"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, f, c, raw := headFixture(t, 1, "head")
			f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
			r := raw
			if tc.raw != nil {
				r = tc.raw
			}
			if _, err := c.Dispatch(ctx, "hj", "a", r, tc.iso); !errors.Is(err, domain.ErrIsolatedInputChanged) || f.admits != 0 {
				t.Fatalf("err = %v, admits %d", err, f.admits)
			}
		})
	}
	// nil raw: the persisted job is used
	_, f, c, _ := headFixture(t, 1, "head")
	f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
	if _, err := c.Dispatch(ctx, "hj", "a", nil, isoP1); err != nil || f.admits != 1 {
		t.Fatalf("err = %v admits %d", err, f.admits)
	}
}

// Member A's recorded failure exhausts the budget; Member B reporting A's attempt as fenced, or
// A regressing its own failure to fenced, is rejected with zero history mutation and no restored
// budget.
func TestIsolatedHeadHistoryOwnershipAndMonotonic(t *testing.T) {
	ctx := context.Background()
	s, f, c, raw := headFixture(t, 1, "head")
	failedAttempt := func(b domain.IsolatedBinding) *domain.StoredIsolatedAttempt {
		return &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "failed", FailedPreExecution: true,
			CleanupStatus: domain.CleanupVerified, ErrorCode: domain.CodeIsolationUnavailable}
	}
	f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
	inA, err := c.Dispatch(ctx, "hj", "a", raw, isoP1)
	if err != nil {
		t.Fatal(err)
	}
	f.resolve = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
		return &domain.IsolatedResolveResult{Outcome: domain.ResolveAdmittedTerminal, Attempt: failedAttempt(b)}, nil
	}
	if _, err := c.Resolve(ctx, "hj"); err != nil {
		t.Fatal(err)
	}
	bindA := *inA.Binding
	fencedA := domain.StoredIsolatedAttempt{Binding: bindA, Status: domain.IsolatedFencedNeverAdmitted}

	// B's attempt 2 (allowed: 1 failure, 1 retry) is admitted and reports A's attempt as fenced.
	f.admit = func(m string, b domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
		r, _ := admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)(m, b)
		r.OtherAttempts = []domain.StoredIsolatedAttempt{fencedA}
		return r, nil
	}
	if _, err := c.Dispatch(ctx, "hj", "b", raw, isoP1); !errors.Is(err, service.ErrIsolatedAnswerRejected) {
		t.Fatalf("cross-member report accepted: %v", err)
	}
	hist, _ := s.IsolatedHistory(ctx, "hj", 1)
	if len(hist) != 2 || hist[0].Resolved == nil || hist[0].Resolved.Status != domain.IsolatedAdmitted || hist[1].Resolved != nil {
		t.Fatalf("history mutated: %+v", hist)
	}

	// direct checks: ownership and regression
	if err := service.ValidateOtherAttempts(hist, &hist[1].Binding, "b", []domain.StoredIsolatedAttempt{fencedA}); !errors.Is(err, service.ErrIsolatedAnswerRejected) {
		t.Fatalf("ownership: %v", err)
	}
	if err := service.ValidateOtherAttempts(hist, &hist[1].Binding, "a", []domain.StoredIsolatedAttempt{fencedA}); !errors.Is(err, service.ErrIsolatedAnswerRejected) {
		t.Fatalf("regression by owner: %v", err)
	}
	if err := s.RecordIsolatedHistory(ctx, domain.IsolatedHistoryEntry{Binding: bindA, Outcome: "reported", Resolved: &fencedA}); !errors.Is(err, domain.ErrIsolatedHistoryRegression) {
		t.Fatalf("store accepted regression: %v", err)
	}
	if err := s.RecordIsolatedHistory(ctx, domain.IsolatedHistoryEntry{Binding: bindA}); !errors.Is(err, domain.ErrIsolatedHistoryRegression) {
		t.Fatalf("store dropped a resolution: %v", err)
	}
	after, _ := s.IsolatedHistory(ctx, "hj", 1)
	if after[0].Resolved == nil || after[0].Resolved.Status != domain.IsolatedAdmitted || after[0].Resolved.ErrorCode != domain.CodeIsolationUnavailable {
		t.Fatalf("history mutated: %+v", after[0])
	}

	// B's attempt is still uncertain: no further dispatch, no budget restored.
	admits := f.admits
	f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
	if _, err := c.Dispatch(ctx, "hj", "a", raw, isoP1); err == nil || f.admits != admits {
		t.Fatalf("further dispatch: %v admits %d->%d", err, admits, f.admits)
	}
	in, _ := s.IsolatedHeadIntent(ctx, "hj")
	if err := service.AuthorizeIsolatedDispatch(domain.IsolatedHeadIntent{HeadJob: "hj", HeadGeneration: 1, RetriesLeft: in.RetriesLeft},
		[]domain.IsolatedHistoryEntry{after[0], {Binding: after[1].Binding, Resolved: failedAttempt(after[1].Binding)}}); !errors.Is(err, service.ErrIsolatedDispatchDenied) {
		t.Fatalf("budget restored: %v", err)
	}
}

func TestIsolatedHistoryMonotonic(t *testing.T) {
	b := domain.IsolatedBinding{Head: "h", HeadJob: "j", HeadGeneration: 1, Member: "a", Attempt: 1, MemberJobID: "m"}
	failed := domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "failed", ErrorCode: "x",
		FailedPreExecution: true, CleanupStatus: domain.CleanupVerified}
	fenced := domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted}
	running := domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "running"}
	mut := func(f func(*domain.StoredIsolatedAttempt)) *domain.StoredIsolatedAttempt {
		c := failed
		f(&c)
		return &c
	}
	bad := map[string][2]*domain.StoredIsolatedAttempt{
		"fenced to admitted": {&fenced, &running},
		"admitted to fenced": {&running, &fenced},
		"terminal to live":   {&failed, &running},
		"terminal switch":    {&failed, mut(func(a *domain.StoredIsolatedAttempt) { a.JobState = "cancelled" })},
		"cleanup cleared":    {&failed, mut(func(a *domain.StoredIsolatedAttempt) { a.CleanupStatus = "" })},
		"error code changed": {&failed, mut(func(a *domain.StoredIsolatedAttempt) { a.ErrorCode = "" })},
		"pre-exec cleared":   {&failed, mut(func(a *domain.StoredIsolatedAttempt) { a.FailedPreExecution = false })},
		"receipt added":      {&failed, mut(func(a *domain.StoredIsolatedAttempt) { a.SinkReceipt = "{}" })},
		"evidence added":     {&failed, mut(func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = "{}" })},
		"hypervisor added":   {&failed, mut(func(a *domain.StoredIsolatedAttempt) { a.VerifiedHypervisor = "qemu" })},
		"resolution dropped": {&failed, nil},
	}
	for name, tc := range bad {
		if err := domain.IsolatedHistoryMonotonic(tc[0], tc[1]); !errors.Is(err, domain.ErrIsolatedHistoryRegression) {
			t.Errorf("%s: %v", name, err)
		}
	}
	pending := mut(func(a *domain.StoredIsolatedAttempt) { a.CleanupStatus = domain.CleanupPending })
	for name, tc := range map[string][2]*domain.StoredIsolatedAttempt{
		"first":            {nil, &failed},
		"live to terminal": {&running, &failed},
		"cleanup verified": {pending, &failed},
		"same":             {&failed, &failed},
	} {
		if err := domain.IsolatedHistoryMonotonic(tc[0], tc[1]); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// Dispatch sends the raw job rewritten to the attempt's member job id, and the binding's digest
// is the digest of exactly those bytes (the member's Gate 1 requires both).
func TestIsolatedHeadDispatchRewritesMemberJobID(t *testing.T) {
	ctx := context.Background()
	_, f, c, raw := headFixture(t, 1, "head")
	f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
	in, err := c.Dispatch(ctx, "hj", "a", raw, isoP1)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.raws) != 1 {
		t.Fatalf("admits: %d", len(f.raws))
	}
	sent := f.raws[0]
	var m map[string]json.RawMessage
	if err := json.Unmarshal(sent, &m); err != nil {
		t.Fatal(err)
	}
	var id string
	_ = json.Unmarshal(m["id"], &id)
	want := domain.IsolatedMemberJobID("head", "hj", 1, 1)
	if id != want || in.Binding.MemberJobID != want {
		t.Fatalf("raw id %q, binding %q, want %q", id, in.Binding.MemberJobID, want)
	}
	if domain.JobDigest(sent) != in.Binding.JobDigest {
		t.Fatal("binding digest is not the digest of the sent raw job")
	}
	if err := domain.ValidateIsolatedBinding(*in.Binding, sent, "a"); err != nil {
		t.Fatalf("member Gate 1 would refuse the dispatched job: %v", err)
	}
}

// Capability discovery is checked on every field, not only the profile.
func TestIsolatedHeadCapabilityFields(t *testing.T) {
	ctx := context.Background()
	for name, cp := range map[string]domain.IsolatedCapability{
		"wrong token":        {Profile: 1, Token: "isolation.v1.kata_inference", VMM: "qemu", VsockNetnsVerified: true},
		"no token":           {Profile: 1, VMM: "qemu", VsockNetnsVerified: true},
		"vsock not verified": {Profile: 1, Token: "isolation.v1.kata_offline", VMM: "qemu"},
		"no vmm":             {Profile: 1, Token: "isolation.v1.kata_offline", VsockNetnsVerified: true},
		"offline endpoints":  {Profile: 1, Token: "isolation.v1.kata_offline", VMM: "qemu", VsockNetnsVerified: true, InferenceEndpoints: []string{"e"}},
		"unknown profile":    {Profile: 7, Token: "isolation.v1.kata_offline", VMM: "qemu", VsockNetnsVerified: true},
	} {
		t.Run(name, func(t *testing.T) {
			_, f, c, raw := headFixture(t, 1, "head")
			f.caps["a"] = []domain.IsolatedCapability{cp}
			f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
			if _, err := c.Dispatch(ctx, "hj", "a", raw, isoP1); !errors.Is(err, service.ErrIsolatedNoCapability) || f.admits != 0 {
				t.Fatalf("err = %v, admits %d", err, f.admits)
			}
		})
	}
	inf := domain.IsolatedCapability{Profile: 2, Token: "isolation.v1.kata_inference", VMM: "qemu", VsockNetnsVerified: true, InferenceEndpoints: []string{"llm"}}
	if !inf.Covers(domain.IsolationReq{Profile: 2, InferenceEndpoint: "llm"}) {
		t.Fatal("allowed inference endpoint refused")
	}
	if inf.Covers(domain.IsolationReq{Profile: 2, InferenceEndpoint: "other"}) || inf.Covers(domain.IsolationReq{Profile: 2, InferenceEndpoint: "llm", RequiredVMM: "firecracker"}) {
		t.Fatal("endpoint or VMM not enforced")
	}
}

// An outcome that contradicts the attempt's status leaves the attempt uncertain and writes no
// resolution to the history.
func TestIsolatedHeadOutcomeStatusMismatchStaysUncertain(t *testing.T) {
	ctx := context.Background()
	s, f, c, raw := headFixture(t, 1, "head")
	f.admit = admitWith(domain.IsolatedFencedNeverAdmitted, domain.AdmitAdmitted) // ADMITTED + a fence record
	if _, err := c.Dispatch(ctx, "hj", "a", raw, isoP1); !errors.Is(err, service.ErrIsolatedAnswerRejected) {
		t.Fatalf("err = %v", err)
	}
	in, _ := s.IsolatedHeadIntent(ctx, "hj")
	hist, _ := s.IsolatedHistory(ctx, "hj", 1)
	if !in.Uncertain || len(hist) != 1 || hist[0].Resolved != nil {
		t.Fatalf("intent %+v history %+v", in, hist)
	}
}

// A completion is adopted only with a sink receipt; once adopted nothing more is dispatched.
func TestIsolatedHeadCompletedReceiptAdoption(t *testing.T) {
	ctx := context.Background()
	s, f, c, raw := headFixture(t, 3, "head")
	f.admit = func(string, domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
		return nil, errors.New("timeout")
	}
	_, _ = c.Dispatch(ctx, "hj", "a", raw, isoP1)
	receipt := ""
	f.resolve = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
		return &domain.IsolatedResolveResult{Outcome: domain.ResolveAdmittedCompleted, Attempt: &domain.StoredIsolatedAttempt{
			Binding: b, Status: domain.IsolatedAdmitted, JobState: "done", CleanupStatus: domain.CleanupVerified,
			IsolationEvidence: passedEvidence(b), VerifiedHypervisor: hypervisor, SinkReceipt: receipt}}, nil
	}
	if _, err := c.Resolve(ctx, "hj"); !errors.Is(err, service.ErrIsolatedAnswerRejected) {
		t.Fatalf("completion without receipt: %v", err)
	}
	for _, bad := range []string{`{}`, `{"r":1}`, `{"type":"t","ref":"r","digest":"ABAB"}`} {
		receipt = bad
		if _, err := c.Resolve(ctx, "hj"); !errors.Is(err, service.ErrIsolatedAnswerRejected) {
			t.Fatalf("completion with receipt %s: %v", bad, err)
		}
	}
	receipt = validReceipt
	in, err := c.Resolve(ctx, "hj")
	if err != nil || !in.Completed || in.CompletedAttempt != 1 || in.SinkReceipt != receipt || in.Uncertain {
		t.Fatalf("adopt: %+v %v", in, err)
	}
	stored, _ := s.IsolatedHeadIntent(ctx, "hj")
	if !stored.Completed {
		t.Fatal("completion not persisted")
	}
	if _, err := c.Dispatch(ctx, "hj", "b", raw, isoP1); !errors.Is(err, service.ErrIsolatedDispatchDenied) {
		t.Fatalf("dispatch after completion: %v", err)
	}
}

// Cancel folds the member's typed answer: a fence resolves the attempt; MISMATCH changes nothing.
func TestIsolatedHeadCancelTransitions(t *testing.T) {
	ctx := context.Background()
	t.Run("fenced", func(t *testing.T) {
		s, f, c, raw := headFixture(t, 3, "head")
		f.admit = func(string, domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
			return nil, errors.New("timeout")
		}
		_, _ = c.Dispatch(ctx, "hj", "a", raw, isoP1)
		f.cancel = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedCancelResult, error) {
			return &domain.IsolatedCancelResult{Outcome: domain.CancelFencedNeverAdmitted,
				Attempt: &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted}}, nil
		}
		in, err := c.Cancel(ctx, "hj")
		if err != nil || in.Uncertain || !in.CancelRequested {
			t.Fatalf("%+v %v", in, err)
		}
		hist, _ := s.IsolatedHistory(ctx, "hj", 1)
		if len(hist) != 1 || hist[0].Resolved == nil || hist[0].Resolved.Status != domain.IsolatedFencedNeverAdmitted {
			t.Fatalf("history %+v", hist)
		}
		if _, err := c.Requeue(ctx, "hj"); err != nil {
			t.Fatalf("requeue after resolved cancel: %v", err)
		}
	})
	t.Run("completed", func(t *testing.T) {
		_, f, c, raw := headFixture(t, 3, "head")
		f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
		_, _ = c.Dispatch(ctx, "hj", "a", raw, isoP1)
		f.cancel = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedCancelResult, error) {
			return &domain.IsolatedCancelResult{Outcome: domain.CancelAlreadyCompleted,
				Attempt: &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
					IsolationEvidence: passedEvidence(b), VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt}}, nil
		}
		in, err := c.Cancel(ctx, "hj")
		if err != nil || !in.Completed {
			t.Fatalf("%+v %v", in, err)
		}
	})
	t.Run("mismatch", func(t *testing.T) {
		s, f, c, raw := headFixture(t, 3, "head")
		f.admit = func(string, domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
			return nil, errors.New("timeout")
		}
		_, _ = c.Dispatch(ctx, "hj", "a", raw, isoP1)
		f.cancel = func(string, domain.IsolatedBinding) (*domain.IsolatedCancelResult, error) {
			return &domain.IsolatedCancelResult{Outcome: domain.CancelMismatch}, nil
		}
		if _, err := c.Cancel(ctx, "hj"); !errors.Is(err, service.ErrIsolatedAnswerRejected) {
			t.Fatalf("err = %v", err)
		}
		in, _ := s.IsolatedHeadIntent(ctx, "hj")
		if !in.Uncertain || !in.CancelRequested {
			t.Fatalf("%+v", in)
		}
		// a second cancel does not bump the intent again before sending
		v := in.Version
		_, _ = c.Cancel(ctx, "hj")
		in, _ = s.IsolatedHeadIntent(ctx, "hj")
		if in.Version != v {
			t.Fatalf("version %d -> %d", v, in.Version)
		}
	})
}

// The CAS and its history entries are one transaction: a lost CAS writes no history.
func TestIsolatedHeadCASAndHistoryAtomic(t *testing.T) {
	ctx := context.Background()
	s, _, _, _ := headFixture(t, 1, "head")
	in, _ := s.IsolatedHeadIntent(ctx, "hj")
	stale := in
	stale.Version--
	next := in
	next.Version++
	b := domain.IsolatedBinding{Head: "head", HeadJob: "hj", HeadGeneration: 1, Attempt: 1, Member: "a"}
	if err := s.CASIsolatedHeadIntent(ctx, "hj", stale, next, domain.IsolatedHistoryEntry{Binding: b}); !errors.Is(err, domain.ErrIsolatedCASConflict) {
		t.Fatalf("stale CAS: %v", err)
	}
	if hist, _ := s.IsolatedHistory(ctx, "hj", 1); len(hist) != 0 {
		t.Fatalf("history written by a lost CAS: %+v", hist)
	}
	if err := s.CASIsolatedHeadIntent(ctx, "hj", in, next, domain.IsolatedHistoryEntry{Binding: b}); err != nil {
		t.Fatal(err)
	}
	if hist, _ := s.IsolatedHistory(ctx, "hj", 1); len(hist) != 1 {
		t.Fatalf("history: %+v", hist)
	}
}

// CANCEL_REQUESTED keeps the attempt uncertain (it is still stopping): no dispatch, no requeue,
// until a resolve sees it terminal with verified cleanup.
func TestIsolatedHeadCancelRequestedStaysUncertain(t *testing.T) {
	ctx := context.Background()
	s, f, c, raw := headFixture(t, 3, "head")
	f.admit = admitWith(domain.IsolatedAdmitted, domain.AdmitAdmitted)
	if _, err := c.Dispatch(ctx, "hj", "a", raw, isoP1); err != nil {
		t.Fatal(err)
	}
	f.cancel = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedCancelResult, error) {
		return &domain.IsolatedCancelResult{Outcome: domain.CancelRequested,
			Attempt: &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "running"}}, nil
	}
	in, err := c.Cancel(ctx, "hj")
	if err != nil || !in.Uncertain || !in.CancelRequested {
		t.Fatalf("%+v %v", in, err)
	}
	stored, _ := s.IsolatedHeadIntent(ctx, "hj")
	if !stored.Uncertain {
		t.Fatal("uncertainty not persisted after CANCEL_REQUESTED")
	}
	if _, err := c.Requeue(ctx, "hj"); !errors.Is(err, domain.ErrIsolatedUnresolved) {
		t.Fatalf("requeue while stopping: %v", err)
	}
	if _, err := c.Dispatch(ctx, "hj", "b", raw, isoP1); err == nil || f.admits != 1 {
		t.Fatalf("dispatch while stopping: %v admits=%d", err, f.admits)
	}
	// the member later reports the attempt cancelled with verified cleanup: settled
	f.resolve = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
		return &domain.IsolatedResolveResult{Outcome: domain.ResolveAdmittedTerminal, Attempt: &domain.StoredIsolatedAttempt{
			Binding: b, Status: domain.IsolatedAdmitted, JobState: "cancelled", CleanupStatus: domain.CleanupVerified}}, nil
	}
	if in, err = c.Resolve(ctx, "hj"); err != nil || in.Uncertain {
		t.Fatalf("resolve: %+v %v", in, err)
	}
	if _, err := c.Requeue(ctx, "hj"); err != nil {
		t.Fatalf("requeue after settled cancel: %v", err)
	}
}

// Requeue refuses live, stopping, completed and unverified-cleanup attempts anywhere in the
// generation history, and allows only settled ones.
func TestAuthorizeIsolatedRequeue(t *testing.T) {
	b := func(n uint32) domain.IsolatedBinding {
		return domain.IsolatedBinding{Head: "head", HeadJob: "hj", HeadGeneration: 1, Member: "a", Attempt: n,
			MemberJobID: domain.IsolatedMemberJobID("head", "hj", 1, n)}
	}
	entry := func(outcome, state, cleanup string) domain.IsolatedHistoryEntry {
		return domain.IsolatedHistoryEntry{Binding: b(1), Outcome: outcome, Resolved: &domain.StoredIsolatedAttempt{
			Binding: b(1), Status: domain.IsolatedAdmitted, JobState: state, CleanupStatus: cleanup}}
	}
	fence := domain.IsolatedHistoryEntry{Binding: b(2), Outcome: string(domain.ResolveFencedNeverAdmitted),
		Resolved: &domain.StoredIsolatedAttempt{Binding: b(2), Status: domain.IsolatedFencedNeverAdmitted}}
	in := domain.IsolatedHeadIntent{HeadJob: "hj", HeadGeneration: 1}
	for name, tc := range map[string]struct {
		hist []domain.IsolatedHistoryEntry
		in   domain.IsolatedHeadIntent
		want error
	}{
		"unresolved":              {hist: []domain.IsolatedHistoryEntry{{Binding: b(1)}}, in: in, want: domain.ErrIsolatedUnresolved},
		"uncertain intent":        {in: domain.IsolatedHeadIntent{HeadJob: "hj", Uncertain: true}, want: domain.ErrIsolatedUnresolved},
		"completed intent":        {in: domain.IsolatedHeadIntent{HeadJob: "hj", Completed: true}, want: service.ErrIsolatedRequeueDenied},
		"active":                  {hist: []domain.IsolatedHistoryEntry{entry(string(domain.ResolveAdmittedActive), "running", "")}, in: in, want: service.ErrIsolatedRequeueDenied},
		"pending":                 {hist: []domain.IsolatedHistoryEntry{entry(string(domain.AdmitAdmitted), "pending", "")}, in: in, want: service.ErrIsolatedRequeueDenied},
		"stopping":                {hist: []domain.IsolatedHistoryEntry{entry(string(domain.CancelRequested), "running", "")}, in: in, want: domain.ErrIsolatedUnresolved},
		"stopping, state ended":   {hist: []domain.IsolatedHistoryEntry{entry(string(domain.CancelRequested), "cancelled", domain.CleanupVerified)}, in: in, want: domain.ErrIsolatedUnresolved},
		"completed attempt":       {hist: []domain.IsolatedHistoryEntry{entry(string(domain.ResolveAdmittedCompleted), "done", domain.CleanupVerified)}, in: in, want: service.ErrIsolatedRequeueDenied},
		"failed, cleanup pending": {hist: []domain.IsolatedHistoryEntry{entry(string(domain.ResolveAdmittedTerminal), "failed", domain.CleanupPending)}, in: in, want: service.ErrIsolatedRequeueDenied},
		"cancelled, no cleanup":   {hist: []domain.IsolatedHistoryEntry{entry(string(domain.CancelAlreadyTerminal), "cancelled", "")}, in: in, want: service.ErrIsolatedRequeueDenied},
		"failed, verified":        {hist: []domain.IsolatedHistoryEntry{entry(string(domain.ResolveAdmittedTerminal), "failed", domain.CleanupVerified), fence}, in: in},
		"cancelled, verified":     {hist: []domain.IsolatedHistoryEntry{entry(string(domain.CancelAlreadyTerminal), "cancelled", domain.CleanupVerified)}, in: in},
		"fenced only":             {hist: []domain.IsolatedHistoryEntry{fence}, in: in},
	} {
		t.Run(name, func(t *testing.T) {
			err := service.AuthorizeIsolatedRequeue(tc.in, tc.hist)
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	if _, err := domain.PlanIsolatedRequeue(domain.IsolatedHeadIntent{Completed: true}); !errors.Is(err, domain.ErrIsolatedCompleted) {
		t.Fatalf("plan requeue of a completed intent: %v", err)
	}
}

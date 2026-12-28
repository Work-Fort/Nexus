package domain_test

import (
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Requeue and a new dispatch are refused while the current attempt is uncertain; an ambiguous
// answer never clears it; a fence for N with a completed N-1 never permits a replacement.
func TestIsolatedHeadDecisions(t *testing.T) {
	in := domain.IsolatedHeadIntent{HeadJob: "j", HeadGeneration: 1, Version: 1, RetriesLeft: 2}
	iso := domain.IsolationReq{Profile: 1}
	d1, err := domain.PlanIsolatedDispatch(in, "head", "member-a", "sha256:x", iso)
	if err != nil || !d1.Uncertain || d1.Attempt != 1 || d1.Binding == nil {
		t.Fatalf("first dispatch: %+v %v", d1, err)
	}
	if _, err := domain.PlanIsolatedDispatch(d1, "head", "member-b", "sha256:x", iso); !errors.Is(err, domain.ErrIsolatedUnresolved) {
		t.Fatalf("second target while uncertain: %v", err)
	}
	if _, err := domain.PlanIsolatedRequeue(d1); !errors.Is(err, domain.ErrIsolatedUnresolved) {
		t.Fatalf("requeue while uncertain: %v", err)
	}
	fenced := &domain.StoredIsolatedAttempt{Binding: *d1.Binding, Status: domain.IsolatedFencedNeverAdmitted}
	if out, _ := domain.ApplyIsolatedResolution(d1, domain.AnswerAmbiguous, string(domain.ResolveFencedNeverAdmitted), fenced, nil); !out.Uncertain {
		t.Fatal("an ambiguous answer cleared uncertainty")
	}
	other := *d1.Binding
	other.Member = "member-b"
	if out, _ := domain.ApplyIsolatedResolution(d1, domain.AnswerConclusive, string(domain.ResolveFencedNeverAdmitted),
		&domain.StoredIsolatedAttempt{Binding: other, Status: domain.IsolatedFencedNeverAdmitted}, nil); !out.Uncertain {
		t.Fatal("an answer for another binding cleared uncertainty")
	}
	out, replace := domain.ApplyIsolatedResolution(d1, domain.AnswerConclusive, string(domain.ResolveFencedNeverAdmitted), fenced, nil)
	if out.Uncertain || !replace {
		t.Fatalf("conclusive fence: %+v replace=%v", out, replace)
	}
	d2, err := domain.PlanIsolatedDispatch(out, "head", "member-b", "sha256:x", iso)
	if err != nil || d2.Attempt != 2 {
		t.Fatalf("replacement dispatch: %+v %v", d2, err)
	}
	done := []domain.StoredIsolatedAttempt{{Binding: *d1.Binding, Status: domain.IsolatedAdmitted, JobState: "done"}}
	fenced2 := &domain.StoredIsolatedAttempt{Binding: *d2.Binding, Status: domain.IsolatedFencedNeverAdmitted}
	if _, replace := domain.ApplyIsolatedResolution(d2, domain.AnswerConclusive, string(domain.ResolveFencedNeverAdmitted), fenced2, done); replace {
		t.Fatal("a fence for N replaced over a completed N-1")
	}
	// replay_safe comes from the head's intent, never the member's echo
	term := &domain.StoredIsolatedAttempt{Binding: *d2.Binding, Status: domain.IsolatedAdmitted, JobState: "failed",
		CleanupStatus: domain.CleanupVerified, ReplaySafe: true, ErrorCode: domain.CodeIsolationUnavailable}
	if _, replace := domain.ApplyIsolatedResolution(d2, domain.AnswerConclusive, string(domain.ResolveAdmittedTerminal), term, nil); replace {
		t.Fatal("a member-echoed replay_safe permitted a replacement")
	}
	d2.ReplaySafe = true
	if _, replace := domain.ApplyIsolatedResolution(d2, domain.AnswerConclusive, string(domain.ResolveAdmittedTerminal), term, nil); !replace {
		t.Fatal("head-intent replay_safe with verified cleanup should permit a replacement")
	}
	if err := domain.CheckIsolatedCAS(d2, d1); !errors.Is(err, domain.ErrIsolatedCASConflict) {
		t.Fatalf("stale CAS: %v", err)
	}
	if err := domain.RequireStaticHead("auto"); !errors.Is(err, domain.ErrIsolatedAutoHead) {
		t.Fatal("auto head was not refused")
	}
}

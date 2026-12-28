package sqlite_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

// A colliding member_job_id held by another head is answered MISMATCH without echoing that
// head's attempt.
func TestIsolatedMismatchNeverLeaksAnotherHead(t *testing.T) {
	s := openIsolated(t, filepath.Join(t.TempDir(), "s.db"))
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	other := b
	other.Head = "head-z" // same member_job_id, different head
	ctx := context.Background()
	ar, err := s.AdmitIsolated(ctx, other, raw, false, nil)
	if err != nil || ar.Outcome != domain.AdmitConflictMismatch || ar.Attempt != nil {
		t.Fatalf("admit: %+v %v", ar, err)
	}
	rr, err := s.ResolveOrFenceIsolated(ctx, other)
	if err != nil || rr.Outcome != domain.ResolveMismatch || rr.Attempt != nil {
		t.Fatalf("resolve: %+v %v", rr, err)
	}
	cr, err := s.CancelIsolated(ctx, other)
	if err != nil || cr.Outcome != domain.CancelMismatch || cr.Attempt != nil {
		t.Fatalf("cancel: %+v %v", cr, err)
	}
	// same head, changed payload: the stored record is echoed
	same := b
	same.JobDigest = domain.JobDigest([]byte("x"))
	if rr, _ := s.ResolveOrFenceIsolated(ctx, same); rr.Outcome != domain.ResolveMismatch || rr.Attempt == nil {
		t.Fatalf("same-head mismatch: %+v", rr)
	}
}

func TestIsolatedEvidenceRoundTrip(t *testing.T) {
	s := openIsolated(t, filepath.Join(t.TempDir(), "s.db"))
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	ctx := context.Background()
	ev, rc := sqlite.EvidenceJSON(t, b.MemberJobID, sqlite.Passed), sqlite.ReceiptJSON(t)
	sqlite.Claim(t, s, b.MemberJobID)
	if err := s.RecordIsolatedEvidence(ctx, b.MemberJobID, ev, rc, sqlite.Hypervisor); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishIsolated(ctx, b.MemberJobID, "done", "", false, domain.CleanupVerified); err != nil {
		t.Fatal(err)
	}
	rr := isoResolve(t, s, b, domain.ResolveAdmittedCompleted)
	a := rr.Attempt
	if a.CleanupStatus != domain.CleanupVerified || a.IsolationEvidence != ev || a.SinkReceipt != rc || a.VerifiedHypervisor != sqlite.Hypervisor {
		t.Fatalf("evidence lost: %+v", a)
	}
}

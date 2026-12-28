package sqlite_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

// A final success needs the final step's own generation to be live AND released: an earlier
// released G1 followed by an unreleased G2 is refused, and workload_released stays 1.
func TestIsolatedFinalNeedsReleasedCurrentGeneration(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	id := claimed(t, s, 1).MemberJobID
	mustOK(t, "begin g1", s.BeginIsolatedSandbox(ctx, id, "g1"))
	mustOK(t, "evidence g1", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "g1"), sqlite.Hypervisor))
	mustOK(t, "release g1", s.ReleaseIsolatedWorkload(ctx, id, "g1", allow))
	mustOK(t, "begin g2", s.BeginIsolatedSandbox(ctx, id, "g2"))
	for _, gen := range []string{"g2", "g1"} {
		if err := s.CommitIsolatedFinalSuccess(ctx, id, gen, "sink/"+id, outDigest); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
			t.Fatalf("final success for %s with unreleased live g2: %v", gen, err)
		}
	}
	if n := isoCount(t, s, `SELECT workload_released FROM isolated_jobs WHERE id = ?`, id); n != 1 {
		t.Fatal("historical may-have-run bit cleared")
	}
	mustOK(t, "evidence g2", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "g2"), sqlite.Hypervisor))
	mustOK(t, "release g2", s.ReleaseIsolatedWorkload(ctx, id, "g2", allow))
	mustOK(t, "final g2", s.CommitIsolatedFinalSuccess(ctx, id, "g2", "sink/"+id, outDigest))
}

// The legacy RecordIsolatedEvidence path never touches an executor-fenced row.
func TestIsolatedLegacyEvidenceRefusedOnFencedRow(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	id := claimed(t, s, 1).MemberJobID
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
	ev := sqlite.EvidenceJSON(t, id, sqlite.Passed)
	if err := s.RecordIsolatedEvidence(ctx, id, ev, "", sqlite.Hypervisor); !errors.Is(err, domain.ErrIsolatedEvidenceRewrite) {
		t.Fatalf("legacy evidence write on a begun sandbox: %v", err)
	}
}

// The receipt is immutable (same one idempotent, a different one refused) and a committed final
// success only ever finishes done.
func TestIsolatedReceiptImmutableAndFinalLocksDone(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	id := b.MemberJobID
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "g1"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "g1", allow))
	mustOK(t, "final", s.CommitIsolatedFinalSuccess(ctx, id, "g1", "sink/"+id, outDigest))
	if err := s.FinishIsolated(ctx, id, domain.JobDone.String(), "", false, domain.CleanupVerified); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
		t.Fatalf("done without receipt: %v", err)
	}
	rc := sqlite.ReceiptJSON(t)
	mustOK(t, "receipt", s.RecordIsolatedSinkReceipt(ctx, id, rc))
	mustOK(t, "receipt again", s.RecordIsolatedSinkReceipt(ctx, id, rc))
	other := strings.Replace(rc, "upload-1", "upload-2", 1)
	if err := s.RecordIsolatedSinkReceipt(ctx, id, other); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
		t.Fatalf("different receipt accepted: %v", err)
	}
	for _, st := range []string{domain.JobCancelled.String(), domain.JobFailed.String()} {
		if err := s.FinishIsolated(ctx, id, st, "", false, domain.CleanupVerified); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
			t.Fatalf("finish %s after committed success: %v", st, err)
		}
	}
	mustOK(t, "done", s.FinishIsolated(ctx, id, domain.JobDone.String(), "", false, domain.CleanupVerified))
	a := isoResolve(t, s, b, domain.ResolveAdmittedCompleted).Attempt
	if a.SinkReceipt != rc {
		t.Fatalf("receipt changed: %s", a.SinkReceipt)
	}
}

// A failed cleanup anywhere quarantines admission, claim, begin and release inside their own
// transactions, whatever the caller's policy says.
func TestIsolatedQuarantineEnforcedInTransactions(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	bad := claimed(t, s, 1)
	running := claimed(t, s, 2)
	mustOK(t, "begin running", s.BeginIsolatedSandbox(ctx, running.MemberJobID, "r1"))
	mustOK(t, "evidence running", s.AppendIsolatedEvidence(ctx, running.MemberJobID, evidenceEntry(t, running.MemberJobID, "r1"), sqlite.Hypervisor))
	pend, raw := isoBinding(3)
	isoAdmit(t, s, pend, raw, domain.AdmitAdmitted)
	mustOK(t, "finish bad", s.FinishIsolated(ctx, bad.MemberJobID, domain.JobFailed.String(), "x", false, domain.CleanupFailed))

	if err := s.ReleaseIsolatedWorkload(ctx, running.MemberJobID, "r1", allow); !errors.Is(err, domain.ErrIsolatedFenceRefused) {
		t.Fatalf("release while quarantined: %v", err)
	}
	if err := s.BeginIsolatedSandbox(ctx, running.MemberJobID, "r2"); !errors.Is(err, domain.ErrIsolatedFenceRefused) {
		t.Fatalf("begin while quarantined: %v", err)
	}
	if err := s.PreExecuteIsolated(ctx, pend.MemberJobID, func(domain.IsolationReq) bool { return true }); !errors.Is(err, domain.ErrIsolationUnavailable) {
		t.Fatalf("claim while quarantined: %v", err)
	}
	nb, nraw := isoBinding(4)
	res, err := s.AdmitIsolated(ctx, nb, nraw, false, func() (domain.AdmitIsolatedOutcome, string) { return "", "" })
	if err != nil || res.Outcome != domain.AdmitRefusedCapability {
		t.Fatalf("admit while quarantined: %+v %v", res, err)
	}
	if n := isoCount(t, s, `SELECT workload_released FROM isolated_jobs WHERE id = ?`, running.MemberJobID); n != 0 {
		t.Fatal("released while quarantined")
	}
}
